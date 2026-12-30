use std::future::{Future, poll_fn};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use concord_common::packet::{Take, poll_recv_lent};
use concord_common::serve::InboundCx;
use concord_common::waiters::Ticket;
use concord_common::{
    Address, BoxStream, InboundInfo, PacketBuf, PacketSession, UdpFlow, UdpPayload, UdpReply,
    open_udp_assoc,
};
use concord_quic::Inbox;
use tokio::time::Sleep;

use crate::dgram::{Decoded, Decoder, Encoder, StreamSession};
use crate::quic::InboxSlot;
use crate::util::lock;

/// How long a QUIC UDP session lasts without a datagram either way: sing-quic's `udpTimeout`
/// (`hysteria2/service_packet.go:52`, `tuic/service_packet.go:70`) as mihomo sets it
/// (`listener/sing/sing.go:32`).
pub(super) const UDP_IDLE: Duration = Duration::from_secs(300);

/// Shared handle to an [`IdleSession`] timer so an async writer can renew on write completion.
#[derive(Clone)]
pub(super) struct IdleTimer(Arc<Mutex<Pin<Box<Sleep>>>>);

impl IdleTimer {
    fn new() -> Self {
        IdleTimer(Arc::new(Mutex::new(Box::pin(tokio::time::sleep(UDP_IDLE)))))
    }

    pub(super) fn touch(&self) {
        lock(&self.0)
            .as_mut()
            .reset(tokio::time::Instant::now() + UDP_IDLE);
    }
}

/// Sends replies for one server-side QUIC UDP session (Hysteria2 or TUIC).
pub(super) trait UdpSender: Send + Sync {
    /// As [`PacketSession::poll_send_slice`].
    fn poll_send(
        &self,
        cx: &mut Context<'_>,
        ticket: Option<&mut Ticket>,
        payload: &[u8],
        dst: &Address,
    ) -> Poll<io::Result<()>>;

    fn close(&self) {}
}

/// A server-side QUIC UDP session backed by [`Inbox`] that expires after [`UDP_IDLE`].
pub(super) struct IdleSession<S> {
    sender: S,
    inbox: InboxSlot,
    idle: IdleTimer,
}

impl<S: UdpSender> IdleSession<S> {
    pub(super) fn new(inbox: Inbox, build: impl FnOnce(IdleTimer) -> S) -> Self {
        let idle = IdleTimer::new();
        let sender = build(idle.clone());
        IdleSession {
            sender,
            inbox: InboxSlot::new(inbox),
            idle,
        }
    }
}

impl<S: UdpSender> PacketSession for IdleSession<S> {
    fn poll_send_with(
        &self,
        cx: &mut Context<'_>,
        ticket: Option<&mut Ticket>,
        pkt: &mut PacketBuf,
        dst: &Address,
    ) -> Poll<io::Result<()>> {
        self.poll_send_slice(cx, ticket, &mut None, pkt.as_slice(), dst)
    }

    fn poll_send_slice(
        &self,
        cx: &mut Context<'_>,
        ticket: Option<&mut Ticket>,
        _copy: &mut Option<PacketBuf>,
        payload: &[u8],
        dst: &Address,
    ) -> Poll<io::Result<()>> {
        if self.inbox.is_closed() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        self.sender.poll_send(cx, ticket, payload, dst)
    }

    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut PacketBuf) -> Poll<io::Result<Address>> {
        poll_recv_lent(self, cx, buf)
    }

    fn poll_lend(&self, cx: &mut Context<'_>, take: &mut Take<'_>) -> Poll<io::Result<()>> {
        if let Poll::Ready(received) = self.inbox.poll_lend(cx, Inbox::poll_recv, take) {
            if received.is_ok() {
                self.idle.touch();
            }
            return Poll::Ready(received);
        }
        ready!(lock(&self.idle.0).as_mut().poll(cx));
        self.close();
        Poll::Ready(Err(io::ErrorKind::TimedOut.into()))
    }

    fn close(&self) {
        if self.inbox.close() {
            self.sender.close();
        }
    }
}

/// The datagrams a client sends over one stream, each handed on as a UDP flow whose
/// replies go back over the same stream. Ends when the stream does.
pub(super) async fn serve<E: Encoder, D: Decoder>(
    stream: BoxStream,
    encoder: E,
    decoder: D,
    remote: Address,
    inbound: InboundInfo,
    src: SocketAddr,
    cx: Arc<InboundCx>,
) {
    let session = Arc::new(StreamSession::new(
        stream, encoder, decoder, remote, &cx.tasks,
    ));
    serve_session(session, inbound.over_tcp(), src, cx).await;
}

/// The same for a protocol whose stream is already a packet session.
pub(super) async fn serve_session(
    session: Arc<dyn PacketSession>,
    inbound: InboundInfo,
    src: SocketAddr,
    cx: Arc<InboundCx>,
) {
    let reply: Arc<dyn UdpReply> = Arc::new(SessionReply {
        session: session.clone(),
    });
    let conn = concord_common::next_conn();
    // Dropped, not closed: what the client sent before it ended its stream still goes out.
    let assoc = open_udp_assoc(cx.handler.clone());
    let mut hand_on = |_: &mut Context<'_>, payload: UdpPayload<'_>, dst| {
        let flow = UdpFlow {
            inbound: &inbound,
            src,
            conn,
            dst,
            dscp: 0,
        };
        assoc.handle(flow, payload, &reply);
        Ok(())
    };
    while poll_fn(|poll| session.poll_lend(poll, &mut hand_on))
        .await
        .is_ok()
    {}
    session.close();
}

struct SessionReply {
    session: Arc<dyn PacketSession>,
}

impl UdpReply for SessionReply {
    fn poll_write_back(
        &self,
        cx: &mut Context<'_>,
        ticket: Option<&mut Ticket>,
        payload: &[u8],
        from: &Address,
    ) -> Poll<io::Result<()>> {
        self.session
            .poll_send_slice(cx, ticket, &mut None, payload, from)
    }
}

/// `[2-byte length][payload]` to the destination the request named, as a VLESS UDP
/// request without packet addresses frames its datagrams.
pub(super) struct LengthFrames;

impl Encoder for LengthFrames {
    fn headroom(&self) -> usize {
        2
    }

    fn encode(&self, pkt: &mut PacketBuf, _dst: &Address) -> io::Result<()> {
        let len = u16::try_from(pkt.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "datagram too long"))?;
        pkt.prepend(2).copy_from_slice(&len.to_be_bytes());
        Ok(())
    }
}

impl Decoder for LengthFrames {
    fn decode(&mut self, input: &mut [u8]) -> io::Result<Decoded> {
        let Some(&[hi, lo]) = input.get(..2) else {
            return Ok(Decoded::NeedMore);
        };
        let len = usize::from(u16::from_be_bytes([hi, lo]));
        if input.len() < 2 + len {
            return Ok(Decoded::NeedMore);
        }
        Ok(Decoded::Packet {
            addr: None,
            payload: 2..2 + len,
            consumed: 2 + len,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, reason = "unit tests")]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::task::Waker;

    use bytes::Bytes;
    use concord_common::{FlowHandler, FlowMeta, InboundKind, UdpAssoc};
    use concord_quic::{Fragment, Sessions};
    use tokio::io::AsyncWriteExt as _;

    use super::*;
    use crate::server::quic_testing::inbound_cx;

    #[derive(Clone, Default)]
    struct Assocs {
        handled: Arc<Mutex<Vec<u64>>>,
        closed: Arc<AtomicBool>,
        dropped: Arc<Mutex<Vec<u64>>>,
    }

    struct Assoc(Assocs, AtomicU64);

    impl FlowHandler for Assocs {
        fn handle_tcp(&self, _meta: FlowMeta, _stream: BoxStream) {}

        fn handle_udp(&self, _: UdpFlow<'_>, _: UdpPayload<'_>, _: &Arc<dyn UdpReply>) {
            panic!("a datagram went round its association");
        }

        fn open_udp_assoc(&self) -> Option<Arc<dyn UdpAssoc>> {
            Some(Arc::new(Assoc(self.clone(), AtomicU64::new(0))))
        }
    }

    impl UdpAssoc for Assoc {
        fn handle(&self, flow: UdpFlow<'_>, data: UdpPayload<'_>, _: &Arc<dyn UdpReply>) {
            assert!(matches!(data, UdpPayload::Borrowed(_)), "copied");
            self.1.store(flow.conn, Ordering::SeqCst);
            lock(&self.0.handled).push(flow.conn);
        }

        fn close(&self) {
            self.0.closed.store(true, Ordering::SeqCst);
        }
    }

    impl Drop for Assoc {
        fn drop(&mut self) {
            lock(&self.0.dropped).push(self.1.load(Ordering::SeqCst));
        }
    }

    #[tokio::test]
    async fn a_session_that_ends_lets_go_of_its_own_association_without_closing_it() {
        let assocs = Assocs::default();
        let cx = inbound_cx(Arc::new(assocs.clone()));
        let start = || {
            let (client, server) = tokio::io::duplex(1 << 10);
            let dst = Address::new("1.1.1.1", 53);
            let src = SocketAddr::from(([127, 0, 0, 1], 1));
            let inbound = cx.inbound(InboundKind::Vless, src, None);
            let served = serve(
                Box::new(server),
                LengthFrames,
                LengthFrames,
                dst,
                inbound,
                src,
                cx.clone(),
            );
            (client, tokio::spawn(served))
        };
        let (mut ending, ended) = start();
        let (mut staying, _serving) = start();
        ending.write_all(b"\0\x01a").await.unwrap();
        drop(ending);
        ended.await.unwrap();
        let first = lock(&assocs.handled).clone();
        assert_eq!(first.len(), 1);
        assert_eq!(*lock(&assocs.dropped), first);
        assert!(!assocs.closed.load(Ordering::SeqCst));

        staying.write_all(b"\0\x01b").await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while lock(&assocs.handled).len() < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the other session stopped");
        assert_eq!(*lock(&assocs.dropped), first);
    }

    struct MockSender {
        fail: bool,
        closed: AtomicBool,
        idle: IdleTimer,
    }

    impl MockSender {
        fn failing(idle: IdleTimer) -> Self {
            MockSender {
                fail: true,
                closed: AtomicBool::new(false),
                idle,
            }
        }

        fn succeeding(idle: IdleTimer) -> Self {
            MockSender {
                fail: false,
                closed: AtomicBool::new(false),
                idle,
            }
        }
    }

    impl UdpSender for MockSender {
        fn poll_send(
            &self,
            _cx: &mut Context<'_>,
            _ticket: Option<&mut Ticket>,
            _payload: &[u8],
            _dst: &Address,
        ) -> Poll<io::Result<()>> {
            if self.fail {
                Poll::Ready(Err(io::Error::from(io::ErrorKind::WouldBlock)))
            } else {
                self.idle.touch();
                Poll::Ready(Ok(()))
            }
        }

        fn close(&self) {
            self.closed.store(true, Ordering::Release);
        }
    }

    fn send_once<S: UdpSender>(session: &IdleSession<S>) -> io::Result<()> {
        let mut pkt = PacketBuf::from_slice(b"reply");
        let dst = Address::new("1.1.1.1", 53);
        let mut cx = Context::from_waker(Waker::noop());
        match session.poll_send_with(&mut cx, None, &mut pkt, &dst) {
            Poll::Ready(res) => res,
            Poll::Pending => panic!("IdleSession::poll_send is always Ready"),
        }
    }

    async fn poll_once<F: Future>(fut: &mut Pin<&mut F>) -> Option<F::Output> {
        poll_fn(|cx| match fut.as_mut().poll(cx) {
            Poll::Ready(out) => Poll::Ready(Some(out)),
            Poll::Pending => Poll::Ready(None),
        })
        .await
    }

    #[tokio::test]
    async fn a_quic_datagram_is_lent_from_where_it_arrived() {
        let sessions = Sessions::<Address>::default();
        let (_, inbox) = sessions.register(|_| Some(1)).unwrap();
        let session = IdleSession::new(inbox, MockSender::succeeding);
        for (packet, data) in [(1, &b"one"[..]), (2, b"two")] {
            let part = Fragment {
                packet,
                index: 0,
                total: 1,
                addr: Some(Address::new("1.1.1.1", 53)),
                data: Bytes::from_static(data),
            };
            sessions.deliver(1, part, Some);
        }
        for data in [b"one", b"two"] {
            assert_eq!(crate::testing::recv_in_place(&session).await.0, data);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn failed_send_does_not_extend_idle_timeout() {
        let sessions = Sessions::<Address>::default();
        let (_, inbox) = sessions.register(|_| Some(1)).unwrap();
        let session = IdleSession::new(inbox, MockSender::failing);

        let mut buf = PacketBuf::take();
        let mut recv = std::pin::pin!(poll_fn(|cx| session.poll_recv(cx, &mut buf)));
        assert!(poll_once(&mut recv).await.is_none());

        tokio::time::advance(Duration::from_secs(200)).await;
        assert_eq!(
            send_once(&session).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );

        tokio::time::advance(UDP_IDLE - Duration::from_secs(200)).await;
        let ended = poll_once(&mut recv)
            .await
            .expect("failed send extended idle deadline");
        assert_eq!(ended.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(session.sender.closed.load(Ordering::Acquire));
        assert!(
            sessions
                .register(|taken| (!taken(1)).then_some(1))
                .is_some()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn first_activity_without_read_or_write_expires_at_udp_idle() {
        let sessions = Sessions::<Address>::default();
        let (_, inbox) = sessions.register(|_| Some(2)).unwrap();
        // Deliver only 1 of 2 fragments so inbox stays empty.
        sessions.deliver(
            2,
            Fragment {
                packet: 1,
                index: 0,
                total: 2,
                addr: Some(Address::new("1.1.1.1", 53)),
                data: Bytes::from_static(b"part"),
            },
            Some,
        );
        let session = IdleSession::new(inbox, MockSender::succeeding);

        let mut buf = PacketBuf::take();
        let mut recv = std::pin::pin!(poll_fn(|cx| session.poll_recv(cx, &mut buf)));
        assert!(poll_once(&mut recv).await.is_none());

        tokio::time::advance(UDP_IDLE - Duration::from_secs(1)).await;
        assert!(
            poll_once(&mut recv).await.is_none(),
            "session expired before UDP_IDLE"
        );

        tokio::time::advance(Duration::from_secs(1)).await;
        let ended = poll_once(&mut recv)
            .await
            .expect("first-activity session did not expire at UDP_IDLE");
        assert_eq!(ended.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(session.sender.closed.load(Ordering::Acquire));
        assert!(
            sessions
                .register(|taken| (!taken(2)).then_some(2))
                .is_some()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn download_only_session_stays_alive_across_writes_and_expires_after_last_write() {
        let sessions = Sessions::<Address>::default();
        let (_, inbox) = sessions.register(|_| Some(3)).unwrap();
        sessions.deliver(
            3,
            Fragment {
                packet: 1,
                index: 0,
                total: 1,
                addr: Some(Address::new("1.1.1.1", 53)),
                data: Bytes::from_static(b"req"),
            },
            Some,
        );
        let session = IdleSession::new(inbox, MockSender::succeeding);

        let mut first_buf = PacketBuf::take();
        let first_dst = poll_fn(|cx| session.poll_recv(cx, &mut first_buf))
            .await
            .unwrap();
        assert_eq!(first_dst, Address::new("1.1.1.1", 53));

        // Park poll_recv with no further uplink reads; only downlink sends occur.
        let mut buf = PacketBuf::take();
        let mut recv = std::pin::pin!(poll_fn(|cx| session.poll_recv(cx, &mut buf)));
        assert!(poll_once(&mut recv).await.is_none());

        tokio::time::advance(Duration::from_secs(200)).await;
        send_once(&session).unwrap();

        // Past the initial 300 s deadline: must remain alive because of the t=200 s write.
        tokio::time::advance(Duration::from_secs(150)).await;
        assert!(
            poll_once(&mut recv).await.is_none(),
            "download-only session expired too early"
        );

        // Second successful write at t=400 s extends deadline to t=700 s.
        tokio::time::advance(Duration::from_secs(50)).await;
        send_once(&session).unwrap();

        tokio::time::advance(UDP_IDLE - Duration::from_secs(1)).await;
        assert!(
            poll_once(&mut recv).await.is_none(),
            "expired before UDP_IDLE after last write"
        );

        tokio::time::advance(Duration::from_secs(1)).await;
        let ended = poll_once(&mut recv)
            .await
            .expect("download-only session never expired after last write");
        assert_eq!(ended.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(session.sender.closed.load(Ordering::Acquire));
        assert!(
            sessions
                .register(|taken| (!taken(3)).then_some(3))
                .is_some()
        );
    }
}
