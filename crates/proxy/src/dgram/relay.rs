use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, ready};

use concord_common::packet::HeldDatagram;
use concord_common::waiters::Ticket;
use concord_common::{Address, Datagram, DialCx, PacketBuf, PacketSession};
use concord_platform::{SplitDatagram, UDP_BATCH, UdpBatch};
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;

use super::{Encoder, Opener, ReadHeader, Unframe};
use crate::node::Egress;

pub(crate) struct Watch {
    pub(crate) closed: Arc<AtomicBool>,
    task: JoinHandle<()>,
}

impl Watch {
    pub(crate) fn new(closed: Arc<AtomicBool>, task: JoinHandle<()>) -> Self {
        Watch { closed, task }
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        self.task.abort();
    }
}

enum Carrier {
    Socket(UdpSocket, UdpBatch),
    /// The UDP of a `dialer-proxy`, as mihomo's `ListenPacket` through a proxy dialer.
    Session(Arc<dyn PacketSession>),
}

/// A connected socket keeps its source address. When a send reports it gone (Linux over IPv6
/// does not), `BrokenPipe` has the tunnel retire the session for a new one.
fn retiring(err: io::Error) -> io::Error {
    if concord_platform::is_source_gone(&err) {
        io::Error::new(io::ErrorKind::BrokenPipe, err)
    } else {
        err
    }
}

fn poll_send_connected<T>(
    cx: &mut Context<'_>,
    socket: &UdpSocket,
    mut send: impl FnMut() -> io::Result<T>,
) -> Poll<io::Result<T>> {
    let mut cleared = false;
    loop {
        match send() {
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                ready!(socket.poll_send_ready(cx))?;
            }
            // A pending ICMP error fails the next send, which sends nothing and clears it.
            Err(err) if !cleared && concord_platform::is_icmp_report(&err) => cleared = true,
            sent => return Poll::Ready(sent.map_err(retiring)),
        }
    }
}

/// Talks to one relay, whose packets carry the real destination, over a connected socket.
pub(crate) struct UdpRelay<C> {
    carrier: Carrier,
    relay_addr: Address,
    codec: C,
    closed: Arc<AtomicBool>,
    _watch: Option<Watch>,
}

impl<C: Encoder + Opener> UdpRelay<C> {
    /// Fails when the `dialer-proxy` cannot carry UDP, rather than sending from this host.
    pub(crate) async fn open(
        egress: &Egress,
        cx: &DialCx<'_>,
        relay: SocketAddr,
        codec: C,
        watch: Option<Watch>,
    ) -> io::Result<Self> {
        let carrier = match egress.carrier(cx, relay).await? {
            Some(session) => Carrier::Session(session),
            None => {
                let socket = cx
                    .env
                    .sockets
                    .bind_udp(relay.ip(), &egress.sock_opts(cx.env))?;
                socket.connect(relay).await?;
                Carrier::Socket(socket, UdpBatch::default())
            }
        };
        Ok(Self::with_carrier(carrier, relay, codec, watch))
    }

    fn with_carrier(carrier: Carrier, relay: SocketAddr, codec: C, watch: Option<Watch>) -> Self {
        UdpRelay {
            carrier,
            relay_addr: Address::Socket(relay),
            codec,
            closed: watch
                .as_ref()
                .map_or_else(|| Arc::new(AtomicBool::new(false)), |w| w.closed.clone()),
            _watch: watch,
        }
    }

    fn batch_receiver(&self) -> Option<(&UdpSocket, ReadHeader)> {
        match &self.carrier {
            Carrier::Socket(socket, _) if UdpBatch::RELAY_RECEIVES => {
                Some((socket, self.codec.header_reader()?))
            }
            _ => None,
        }
    }

    /// `payload` as it goes on the wire, with `below` bytes of front room for a carrier that
    /// frames it again.
    fn frame(&self, payload: &[u8], dst: &Address, below: usize) -> io::Result<PacketBuf> {
        let front = self.codec.headroom() + below;
        let mut wire = PacketBuf::with_headroom_for(front, payload.len());
        self.codec.encode_from(&mut wire, dst, payload)?;
        Ok(wire)
    }

    fn poll_send_copied(
        &self,
        cx: &mut Context<'_>,
        socket: &UdpSocket,
        payload: &[u8],
        dst: &Address,
    ) -> Poll<io::Result<()>> {
        ready!(socket.poll_send_ready(cx))?;
        let wire = self.frame(payload, dst, 0)?;
        poll_send_connected(cx, socket, || socket.try_send(wire.as_slice())).map_ok(drop)
    }

    /// Frames `batch` and sends it with one call. A payload the codec leaves unchanged is sent
    /// from where the caller holds it.
    fn poll_send_framed(
        &self,
        cx: &mut Context<'_>,
        socket: &UdpSocket,
        gso: &UdpBatch,
        batch: &[Datagram<'_>],
    ) -> Poll<io::Result<usize>> {
        ready!(socket.poll_send_ready(cx))?;
        let mut heads = PacketBuf::with_headroom(0);
        let mut ends = [0usize; UDP_BATCH];
        let mut sealed = [const { None::<PacketBuf> }; UDP_BATCH];
        let mut count = 0;
        for ((datagram, end), whole) in batch.iter().zip(&mut ends).zip(&mut sealed) {
            let dst = Address::Socket(datagram.dst);
            let framed = match self.codec.prefix() {
                Some(prefix) => prefix(&dst, heads.spare_mut()).map(|len| heads.advance(len)),
                None => self
                    .frame(datagram.payload, &dst, 0)
                    .map(|wire| *whole = Some(wire)),
            };
            match framed {
                Ok(()) => *end = heads.len(),
                Err(err) if count == 0 => return Poll::Ready(Err(err)),
                // Its error is returned once it is the first.
                Err(_) => break,
            }
            count += 1;
        }
        let unfilled = SplitDatagram {
            head: &[],
            body: &[],
        };
        let mut wire = [unfilled; UDP_BATCH];
        let mut start = 0;
        for (((slot, datagram), &end), whole) in wire.iter_mut().zip(batch).zip(&ends).zip(&sealed)
        {
            slot.head = heads.as_slice().get(start..end).unwrap_or_default();
            slot.body = whole.as_ref().map_or(datagram.payload, PacketBuf::as_slice);
            start = end;
        }
        let wire = wire.get(..count).unwrap_or_default();
        poll_send_connected(cx, socket, || gso.send_connected(socket, wire))
    }

    fn poll_send_held(
        &self,
        cx: &mut Context<'_>,
        socket: &UdpSocket,
        gso: &UdpBatch,
        batch: &mut [HeldDatagram],
    ) -> Poll<io::Result<usize>> {
        ready!(socket.poll_send_ready(cx))?;
        let unfilled = SplitDatagram {
            head: &[],
            body: &[],
        };
        let mut wire = [unfilled; UDP_BATCH];
        let mut count = 0;
        for (held, slot) in batch.iter_mut().zip(&mut wire) {
            if !held.framed {
                let dst = Address::Socket(held.dst);
                match self.codec.encode(&mut held.packet, &dst) {
                    Ok(()) => held.framed = true,
                    Err(err) if count == 0 => return Poll::Ready(Err(err)),
                    // Its error is returned once it is the first.
                    Err(_) => break,
                }
            }
            slot.body = held.packet.as_slice();
            count += 1;
        }
        let wire = wire.get(..count).unwrap_or_default();
        if let [one] = wire {
            return poll_send_connected(cx, socket, || socket.try_send(one.body)).map_ok(|_| 1);
        }
        poll_send_connected(cx, socket, || gso.send_connected(socket, wire))
    }

    fn poll_send_one_in_place(
        &self,
        cx: &mut Context<'_>,
        socket: &UdpSocket,
        unframe: Unframe<C>,
        pkt: &mut PacketBuf,
        dst: &Address,
    ) -> Poll<io::Result<()>> {
        ready!(socket.poll_send_ready(cx))?;
        self.codec.encode(pkt, dst)?;
        let sent = poll_send_connected(cx, socket, || socket.try_send(pkt.as_slice()));
        if sent.is_pending() {
            unframe(&self.codec, pkt)?;
        }
        sent.map_ok(drop)
    }
}

impl<C: Encoder + Opener> PacketSession for UdpRelay<C> {
    fn poll_send_with(
        &self,
        cx: &mut Context<'_>,
        ticket: Option<&mut Ticket>,
        pkt: &mut PacketBuf,
        dst: &Address,
    ) -> Poll<io::Result<()>> {
        if self.closed.load(Ordering::Relaxed) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let front = self.codec.headroom_to(dst);
        if let Some(unframe) = self.codec.unframe()
            && pkt.headroom() >= front.min(PacketBuf::DEFAULT_HEADROOM)
        {
            let session = match &self.carrier {
                Carrier::Socket(socket, _) => {
                    return self.poll_send_one_in_place(cx, socket, unframe, pkt, dst);
                }
                Carrier::Session(session) => session,
            };
            self.codec.encode(pkt, dst)?;
            let sent = session.poll_send_with(cx, ticket, pkt, &self.relay_addr);
            if sent.is_pending() {
                unframe(&self.codec, pkt)?;
            }
            return sent;
        }
        self.poll_send_slice(cx, ticket, &mut None, pkt.as_slice(), dst)
    }

    fn poll_send_slice(
        &self,
        cx: &mut Context<'_>,
        ticket: Option<&mut Ticket>,
        copy: &mut Option<PacketBuf>,
        payload: &[u8],
        dst: &Address,
    ) -> Poll<io::Result<()>> {
        if self.closed.load(Ordering::Relaxed) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        match &self.carrier {
            Carrier::Socket(socket, _) => self.poll_send_copied(cx, socket, payload, dst),
            Carrier::Session(session) => {
                let mut wire = self.frame(payload, dst, session.headroom())?;
                let sent = session.poll_send_with(cx, ticket, &mut wire, &self.relay_addr);
                if sent.is_pending()
                    && let Some(unframe) = self.codec.unframe()
                    && unframe(&self.codec, &mut wire).is_ok()
                {
                    *copy = Some(wire);
                }
                sent
            }
        }
    }

    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut PacketBuf) -> Poll<io::Result<Address>> {
        loop {
            if self.closed.load(Ordering::Relaxed) {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            match &self.carrier {
                Carrier::Socket(socket, _) => {
                    let mut read = ReadBuf::new(buf.spare_mut());
                    match ready!(socket.poll_recv(cx, &mut read)) {
                        // An ICMP message about an earlier datagram fails one receive.
                        Err(err) if concord_platform::is_icmp_report(&err) => {
                            tracing::debug!("udp relay unreachable: {err}");
                            continue;
                        }
                        received => received?,
                    }
                    let n = read.filled().len();
                    buf.advance(n);
                }
                Carrier::Session(session) => {
                    ready!(session.poll_recv(cx, buf))?;
                }
            }
            match self.codec.open(buf) {
                Ok(from) => return Poll::Ready(Ok(from)),
                Err(err) => {
                    tracing::debug!("dropped a malformed udp packet: {err}");
                    buf.clear();
                }
            }
        }
    }

    fn recv_batches(&self) -> bool {
        self.batch_receiver().is_some()
    }

    fn poll_recv_batch(
        &self,
        cx: &mut Context<'_>,
        batch: &mut concord_common::RecvBatch,
    ) -> Poll<io::Result<()>> {
        let Some((socket, header)) = self.batch_receiver() else {
            return Poll::Ready(Err(io::ErrorKind::Unsupported.into()));
        };
        if self.closed.load(Ordering::Relaxed) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(socket.poll_recv_ready(cx))?;
        match UdpBatch::recv(socket, batch) {
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                ready!(socket.poll_recv_ready(cx))?;
            }
            Err(err) if concord_platform::is_icmp_report(&err) => {
                tracing::debug!("udp relay unreachable: {err}");
            }
            Err(err) => return Poll::Ready(Err(err)),
            Ok(()) => {
                batch.strip(|datagram| {
                    header(datagram)
                        .inspect_err(|err| tracing::debug!("dropped a malformed udp packet: {err}"))
                        .ok()
                });
                if batch.iter().next().is_some() {
                    return Poll::Ready(Ok(()));
                }
            }
        }
        // The caller must admit the next datagram anew.
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn next_recv_len(&self) -> io::Result<usize> {
        let Some((socket, _)) = self.batch_receiver() else {
            return Err(io::ErrorKind::Unsupported.into());
        };
        // The header is counted too, so a reply is given at least the room it needs.
        UdpBatch::next_len(socket)
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
        if let Carrier::Session(session) = &self.carrier {
            session.close();
        }
    }

    fn batches(&self) -> bool {
        UdpBatch::SENDS_CONNECTED && matches!(self.carrier, Carrier::Socket(..))
    }

    fn poll_send_batch(
        &self,
        cx: &mut Context<'_>,
        batch: &[Datagram<'_>],
    ) -> Poll<io::Result<usize>> {
        if self.closed.load(Ordering::Relaxed) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let Carrier::Socket(socket, gso) = &self.carrier else {
            return Poll::Ready(Err(io::ErrorKind::Unsupported.into()));
        };
        if let [one] = batch
            && self.codec.prefix().is_none()
        {
            let dst = Address::Socket(one.dst);
            return self
                .poll_send_copied(cx, socket, one.payload, &dst)
                .map_ok(|()| 1);
        }
        self.poll_send_framed(cx, socket, gso, batch)
    }

    fn batch_room(&self) -> Option<usize> {
        let in_place = matches!(self.carrier, Carrier::Socket(..))
            && self.codec.prefix().is_none()
            && self.codec.unframe().is_some();
        in_place.then(|| self.codec.headroom())
    }

    fn poll_send_in_place(
        &self,
        cx: &mut Context<'_>,
        batch: &mut [HeldDatagram],
    ) -> Poll<io::Result<usize>> {
        if self.closed.load(Ordering::Relaxed) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let (Carrier::Socket(socket, gso), Some(unframe)) = (&self.carrier, self.codec.unframe())
        else {
            return Poll::Ready(Err(io::ErrorKind::Unsupported.into()));
        };
        let sent = self.poll_send_held(cx, socket, gso, batch);
        if sent.is_pending() {
            for held in batch.iter_mut().filter(|held| held.framed) {
                held.framed = unframe(&self.codec, &mut held.packet)
                    .inspect_err(|err| tracing::debug!("lost a udp packet not sent: {err}"))
                    .is_err();
            }
        }
        sent
    }
}

#[cfg(all(test, unix))]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::disallowed_methods,
    reason = "a test helper"
)]
pub(super) mod refused {
    use std::future::poll_fn;
    use std::io::{Read, Write};
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;
    use std::task::Waker;
    use std::time::Duration;

    use super::*;
    use crate::util::lock;

    struct Recorded<C>(C, Arc<Mutex<Vec<Vec<u8>>>>);

    impl<C: Encoder> Encoder for Recorded<C> {
        fn headroom(&self) -> usize {
            self.0.headroom()
        }

        fn headroom_to(&self, dst: &Address) -> usize {
            self.0.headroom_to(dst)
        }

        fn encode(&self, pkt: &mut PacketBuf, dst: &Address) -> io::Result<()> {
            self.encode_from(pkt, dst, &[])
        }

        fn encode_from(
            &self,
            pkt: &mut PacketBuf,
            dst: &Address,
            payload: &[u8],
        ) -> io::Result<()> {
            self.0.encode_from(pkt, dst, payload)?;
            lock(&self.1).push(pkt.as_slice().to_vec());
            Ok(())
        }

        fn unframe(&self) -> Option<Unframe<Self>> {
            self.0.unframe()?;
            Some(|codec, pkt| codec.0.unframe().unwrap()(&codec.0, pkt))
        }
    }

    impl<C: Opener> Opener for Recorded<C> {
        fn open(&self, pkt: &mut PacketBuf) -> io::Result<Address> {
            self.0.open(pkt)
        }
    }

    /// A carrier that takes as many datagrams as it has room for, and where each one lay.
    #[derive(Default)]
    struct Queue {
        room: AtomicUsize,
        taken: Mutex<Vec<(usize, Vec<u8>)>>,
    }

    impl PacketSession for Queue {
        fn poll_send_with(
            &self,
            _cx: &mut Context<'_>,
            _ticket: Option<&mut Ticket>,
            pkt: &mut PacketBuf,
            _dst: &Address,
        ) -> Poll<io::Result<()>> {
            let room = self.room.load(Ordering::Relaxed);
            if room == 0 {
                return Poll::Pending;
            }
            self.room.store(room - 1, Ordering::Relaxed);
            let wire = pkt.as_slice();
            lock(&self.taken).push((wire.as_ptr().addr(), wire.to_vec()));
            Poll::Ready(Ok(()))
        }

        fn poll_recv(
            &self,
            _cx: &mut Context<'_>,
            _buf: &mut PacketBuf,
        ) -> Poll<io::Result<Address>> {
            Poll::Pending
        }
    }

    /// Sends through a full carrier, then again once it has room: a datagram of the caller's
    /// own, a borrowed one, and one with no room in front.
    fn assert_carried<C: Encoder + Opener>(
        relay: &mut UdpRelay<Recorded<C>>,
        payload: &[u8],
        nonce: usize,
    ) {
        let queue = Arc::new(Queue::default());
        relay.carrier = Carrier::Session(queue.clone());
        let dst = Address::new("203.0.113.9", 443);
        let cx = &mut Context::from_waker(Waker::noop());
        lock(&relay.codec.1).clear();

        let mut pkt = PacketBuf::from_slice(payload);
        let at = pkt.as_slice().as_ptr().addr();
        assert!(relay.poll_send_with(cx, None, &mut pkt, &dst).is_pending());
        assert_eq!(pkt.as_slice(), payload);
        assert_eq!(pkt.as_slice().as_ptr().addr(), at);
        queue.room.store(1, Ordering::Relaxed);
        assert!(matches!(
            relay.poll_send_with(cx, None, &mut pkt, &dst),
            Poll::Ready(Ok(()))
        ));
        {
            let taken = lock(&queue.taken);
            let (start, wire) = &taken[0];
            assert!(
                (*start..start + wire.len()).contains(&at),
                "sent from a copy"
            );
            let sealed = lock(&relay.codec.1);
            assert_eq!(sealed.len(), 2);
            if nonce > 0 {
                assert_ne!(sealed[0][..nonce], sealed[1][..nonce]);
            }
        }

        let mut copy = None;
        assert!(
            relay
                .poll_send_slice(cx, None, &mut copy, payload, &dst)
                .is_pending()
        );
        let mut waiting = copy.expect("a borrowed datagram was not kept");
        assert_eq!(waiting.as_slice(), payload);
        let mut bare = PacketBuf::with_headroom(0);
        bare.extend_from_slice(payload);
        queue.room.store(3, Ordering::Relaxed);
        for sent in [
            relay.poll_send_with(cx, None, &mut waiting, &dst),
            relay.poll_send_slice(cx, None, &mut None, payload, &dst),
            relay.poll_send_with(cx, None, &mut bare, &dst),
        ] {
            assert!(matches!(sent, Poll::Ready(Ok(()))));
        }

        {
            let mut send = std::pin::pin!(concord_common::send_slice(&*relay, payload, &dst));
            assert!(send.as_mut().poll(cx).is_pending());
            queue.room.store(1, Ordering::Relaxed);
            assert!(matches!(send.poll(cx), Poll::Ready(Ok(()))));
        }

        let taken = std::mem::take(&mut *lock(&queue.taken));
        assert_eq!(taken.len(), 5);
        for (_, wire) in taken {
            let mut wire = PacketBuf::from_slice(&wire);
            relay.codec.unframe().unwrap()(&relay.codec, &mut wire).unwrap();
            assert_eq!(wire.as_slice(), payload);
        }
    }

    /// Sends through a relay that a second relay carries, over a carrier that is full every
    /// other time. Each pair is one codec for the relay and one to read what it sent.
    pub(crate) fn assert_two_layers_keep_order<O, I>([outer, far]: [O; 2], [inner, near]: [I; 2])
    where
        O: Encoder + Opener,
        I: Encoder + Opener,
    {
        let at = |port| SocketAddr::from(([192, 0, 2, 1], port));
        let queue = Arc::new(Queue::default());
        let inner = UdpRelay::with_carrier(Carrier::Session(queue.clone()), at(1), inner, None);
        let outer = UdpRelay::with_carrier(Carrier::Session(Arc::new(inner)), at(2), outer, None);
        let dst = Address::Socket(at(443));
        let cx = &mut Context::from_waker(Waker::noop());
        let mut starts = Vec::new();
        for id in 0..6u8 {
            let payload = [id; 1200];
            let mut pkt = PacketBuf::from_slice(&payload);
            starts.push(pkt.as_slice().as_ptr().addr());
            if id % 2 == 0 {
                assert!(outer.poll_send_with(cx, None, &mut pkt, &dst).is_pending());
                assert_eq!(pkt.as_slice(), payload);
                queue.room.store(2, Ordering::Relaxed);
            }
            assert!(matches!(
                outer.poll_send_with(cx, None, &mut pkt, &dst),
                Poll::Ready(Ok(()))
            ));
        }

        let taken = std::mem::take(&mut *lock(&queue.taken));
        assert_eq!(taken.len(), 6);
        for (id, ((start, wire), payload_at)) in (0..6u8).zip(taken.into_iter().zip(starts)) {
            assert!(
                (start..start + wire.len()).contains(&payload_at),
                "copied on the way"
            );
            let mut wire = PacketBuf::from_slice(&wire);
            assert_eq!(near.open(&mut wire).unwrap(), Address::Socket(at(2)));
            assert_eq!(far.open(&mut wire).unwrap(), dst);
            assert_eq!(wire.as_slice(), [id; 1200]);
        }
    }

    /// A socket that is full although it was last seen writable, and its other end.
    async fn full_socket() -> (UdpSocket, UnixStream) {
        // A stream refuses a write by `WouldBlock` on every Unix; macOS drops a full
        // datagram socket's write with `ENOBUFS`.
        let (near, far) = UnixStream::pair().unwrap();
        near.set_nonblocking(true).unwrap();
        far.set_nonblocking(true).unwrap();
        let mut filler = near.try_clone().unwrap();
        let socket = UdpSocket::from_std(OwnedFd::from(near).into()).unwrap();
        socket.writable().await.unwrap();
        for piece in [&[0; 1024][..], &[0]] {
            while filler.write(piece).is_ok() {}
        }
        (socket, far)
    }

    /// Sends through a full socket, then again once it has room, alone and as a batch held for
    /// it. The first `nonce` bytes of the two attempts must differ.
    pub(crate) async fn assert_sealed_anew_in_place<C: Encoder + Opener>(codec: C, nonce: usize) {
        let (socket, mut far) = full_socket().await;
        let sealed = Arc::new(Mutex::new(Vec::new()));
        let mut relay = UdpRelay::with_carrier(
            Carrier::Socket(socket, UdpBatch::default()),
            SocketAddr::from(([127, 0, 0, 1], 1)),
            Recorded(codec, sealed.clone()),
            None,
        );
        let payload: Vec<u8> = (0..100).collect();
        let dst = Address::new("203.0.113.9", 443);
        let mut pkt = PacketBuf::from_slice(&payload);
        let at = pkt.as_slice().as_ptr();
        let cx = &mut Context::from_waker(Waker::noop());
        assert!(relay.poll_send_with(cx, None, &mut pkt, &dst).is_pending());
        assert_eq!(lock(&sealed).len(), 1, "refused before it was sealed");
        assert_eq!(pkt.as_slice(), payload);
        assert_eq!(pkt.as_slice().as_ptr(), at);

        let mut wire = [0; 4096];
        while far.read(&mut wire).is_ok() {}
        let send = poll_fn(|cx| relay.poll_send_with(cx, None, &mut pkt, &dst));
        tokio::time::timeout(Duration::from_secs(5), send)
            .await
            .expect("the refused send was not woken")
            .unwrap();
        let len = far.read(&mut wire).unwrap();
        assert_eq!(pkt.as_slice(), &wire[..len], "sent from another buffer");
        assert!(pkt.as_slice().as_ptr_range().contains(&at));
        {
            let sealed = lock(&sealed);
            assert_eq!(sealed.len(), 2);
            if nonce > 0 {
                assert_ne!(sealed[0][..nonce], sealed[1][..nonce]);
            }
        }
        relay.codec.unframe().unwrap()(&relay.codec, &mut pkt).unwrap();
        assert_eq!(pkt.as_slice(), payload);
        assert_carried(&mut relay, &payload, nonce);
        assert_held_is_restored(relay, &payload, 443).await;
    }

    pub(crate) fn framed<C: Encoder + Opener>(
        codec: C,
        payload: &[u8],
        dst: &Address,
    ) -> PacketBuf {
        let carrier = Carrier::Session(Arc::new(Queue::default()));
        let relay = UdpRelay::with_carrier(carrier, SocketAddr::from(([0; 4], 1)), codec, None);
        relay.frame(payload, dst, 0).unwrap()
    }

    /// Sends a query to port 53 through a full carrier and again once it has room: one the caller
    /// owns, a borrowed one, and one held for a batch.
    pub(crate) async fn assert_query_survives_refusal<C: Encoder + Opener>(codec: C, query: &[u8]) {
        let queue = Arc::new(Queue::default());
        let codec = Recorded(codec, Arc::default());
        let carrier = Carrier::Session(queue.clone());
        let relay = UdpRelay::with_carrier(carrier, SocketAddr::from(([0; 4], 1)), codec, None);
        let dst = Address::new("203.0.113.9", 53);
        let cx = &mut Context::from_waker(Waker::noop());
        let mut owned = PacketBuf::from_slice(query);
        let mut copy = None;
        for _ in 0..2 {
            assert!(
                relay
                    .poll_send_with(cx, None, &mut owned, &dst)
                    .is_pending()
            );
            assert_eq!(owned.as_slice(), query);
        }
        let borrowed = relay.poll_send_slice(cx, None, &mut copy, query, &dst);
        assert!(borrowed.is_pending());
        let mut copy = copy.expect("a borrowed query was not kept");
        assert_eq!(copy.as_slice(), query);
        queue.room.store(2, Ordering::Relaxed);
        for pkt in [&mut owned, &mut copy] {
            let sent = relay.poll_send_with(cx, None, pkt, &dst);
            assert!(matches!(sent, Poll::Ready(Ok(()))));
        }
        let taken = std::mem::take(&mut *lock(&queue.taken));
        assert_eq!(taken.len(), 2);
        for (_, wire) in taken {
            let mut wire = PacketBuf::from_slice(&wire);
            relay.codec.unframe().unwrap()(&relay.codec, &mut wire).unwrap();
            assert_eq!(wire.as_slice(), query);
        }
        {
            let sealed = lock(&relay.codec.1);
            assert!((1..sealed.len()).all(|at| !sealed[at..].contains(&sealed[at - 1])));
        }
        assert_held_is_restored(relay, query, 53).await;
    }

    async fn assert_held_is_restored<C: Encoder + Opener>(
        mut relay: UdpRelay<Recorded<C>>,
        payload: &[u8],
        port: u16,
    ) {
        let (socket, mut far) = full_socket().await;
        relay.carrier = Carrier::Socket(socket, UdpBatch::default());
        let Some(room) = relay.batch_room() else {
            return;
        };
        let mut packet = PacketBuf::with_headroom_for(room, payload.len());
        packet.extend_from_slice(payload);
        let at = packet.as_slice().as_ptr();
        let mut held = [HeldDatagram {
            payload_len: payload.len(),
            packet,
            dst: SocketAddr::from(([203, 0, 113, 9], port)),
            framed: false,
        }];
        let before = lock(&relay.codec.1).len();
        let cx = &mut Context::from_waker(Waker::noop());
        assert!(relay.poll_send_in_place(cx, &mut held).is_pending());
        assert_eq!(lock(&relay.codec.1).len(), before + 1, "never sealed");
        assert!(!held[0].framed);
        assert_eq!(held[0].packet.as_slice(), payload);
        assert_eq!(held[0].packet.as_slice().as_ptr(), at);

        let mut wire = [0; 4096];
        while far.read(&mut wire).is_ok() {}
        let send = poll_fn(|cx| relay.poll_send_in_place(cx, &mut held));
        let sent = tokio::time::timeout(Duration::from_secs(5), send)
            .await
            .expect("the refused batch was not woken");
        assert_eq!(sent.unwrap(), 1);
        let len = far.read(&mut wire).unwrap();
        assert_eq!(held[0].packet.as_slice(), &wire[..len]);
        assert!(held[0].packet.as_slice().as_ptr_range().contains(&at));
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::AtomicU8;
    use std::task::Waker;

    use super::*;
    use crate::dgram::Prefix;
    use crate::testing::{outbound, test_env};
    use crate::util::lock;
    use concord_common::PacketSessionExt as _;
    use concord_common::{Initiator, recv_packet};

    /// Frames with one byte, and reports the room it is given.
    struct Marked(usize);

    impl Encoder for Marked {
        fn headroom(&self) -> usize {
            self.0
        }

        fn encode(&self, pkt: &mut PacketBuf, _dst: &Address) -> io::Result<()> {
            pkt.prepend(1).copy_from_slice(b"+");
            Ok(())
        }
    }

    impl Opener for Marked {
        fn open(&self, _pkt: &mut PacketBuf) -> io::Result<Address> {
            Err(io::ErrorKind::Unsupported.into())
        }
    }

    #[derive(Default)]
    struct Gate {
        blocked: AtomicBool,
        sent: Mutex<Vec<Vec<u8>>>,
    }

    impl PacketSession for Gate {
        fn poll_send_with(
            &self,
            _cx: &mut Context<'_>,
            _ticket: Option<&mut concord_common::waiters::Ticket>,
            pkt: &mut PacketBuf,
            _dst: &Address,
        ) -> Poll<io::Result<()>> {
            if self.blocked.load(Ordering::Relaxed) {
                return Poll::Pending;
            }
            lock(&self.sent).push(pkt.as_slice().to_vec());
            Poll::Ready(Ok(()))
        }

        fn poll_recv(
            &self,
            _cx: &mut Context<'_>,
            _buf: &mut PacketBuf,
        ) -> Poll<io::Result<Address>> {
            Poll::Pending
        }
    }

    #[tokio::test]
    async fn a_dropped_send_withdraws_its_waiter_through_nested_relays() {
        let (mut session, _far) = super::super::stream::tests::unread();
        for port in [1, 2] {
            session = Arc::new(UdpRelay::with_carrier(
                Carrier::Session(session),
                SocketAddr::from(([127, 0, 0, 1], port)),
                Marked(1),
                None,
            ));
        }
        crate::testing::assert_a_dropped_send_withdraws(
            &*session,
            &Address::new("203.0.113.9", 53),
        );
    }

    #[tokio::test]
    async fn every_sender_waiting_on_a_tuic_dialer_proxy_is_woken() {
        use concord_common::Tasks;
        use concord_common::waiters::Ticket;
        use concord_quic::QuicConn;
        use quinn::VarInt;

        use crate::tuic::udp::{Relay, UdpMode, test_packets, test_quic_pair};
        use crate::tuic::wire::Version;

        struct Woken(usize, tokio::sync::mpsc::UnboundedSender<usize>);
        impl std::task::Wake for Woken {
            fn wake(self: Arc<Self>) {
                let _ = self.1.send(self.0);
            }
        }

        let (client, server, client_ep, _server_ep) = test_quic_pair(|t| {
            t.max_concurrent_uni_streams(VarInt::from_u32(1));
            t.stream_receive_window(VarInt::from_u32(512));
        })
        .await;
        let tasks = Tasks::current(Default::default(), Default::default());
        let relay = Relay {
            version: Version::V5,
            mode: UdpMode::UniStream,
            max_packet: 1200,
        };
        let carrier = test_packets(QuicConn::new(client, client_ep, tasks), relay);
        let session = UdpRelay::with_carrier(
            Carrier::Session(carrier),
            SocketAddr::from(([127, 0, 0, 1], 1)),
            Marked(1),
            None,
        );
        let dst = Address::Socket(SocketAddr::from(([127, 0, 0, 1], 53)));
        let cx = &mut Context::from_waker(Waker::noop());
        let mut big = PacketBuf::from_slice(&[0; 4096]);
        assert!(matches!(
            session.poll_send_with(cx, None, &mut big, &dst),
            Poll::Ready(Ok(()))
        ));
        // The writer holds this one against the stream's flow control, so the queue behind it
        // stays full once filled.
        let mut first = server.accept_uni().await.unwrap();
        loop {
            let mut pkt = PacketBuf::from_slice(b"fills");
            match session.poll_send_with(cx, None, &mut pkt, &dst) {
                Poll::Ready(sent) => sent.unwrap(),
                Poll::Pending => break,
            }
        }

        let (woken, mut wakes) = tokio::sync::mpsc::unbounded_channel();
        let mut tickets = [Ticket::default(), Ticket::default()];
        for (id, ticket) in tickets.iter_mut().enumerate() {
            let waker = Waker::from(Arc::new(Woken(id, woken.clone())));
            let mut pkt = PacketBuf::from_slice(b"waits");
            let cx = &mut Context::from_waker(&waker);
            assert!(
                session
                    .poll_send_with(cx, Some(ticket), &mut pkt, &dst)
                    .is_pending()
            );
        }

        let drain = tokio::spawn(async move {
            let _ = first.read_to_end(8192).await;
            while let Ok(mut stream) = server.accept_uni().await {
                let _ = stream.read_to_end(1024).await;
            }
        });
        let mut seen = [false; 2];
        let both = async {
            while seen != [true; 2] {
                if let Some(id) = wakes.recv().await
                    && let Some(one) = seen.get_mut(id)
                {
                    *one = true;
                }
            }
        };
        let timed = tokio::time::timeout(std::time::Duration::from_secs(5), both).await;
        assert!(timed.is_ok(), "woken: {seen:?}");
        drain.abort();
    }

    /// Frames with the time it is called at, as a Shadowsocks 2022 header does.
    struct Stamped(Arc<AtomicU8>);

    impl Encoder for Stamped {
        fn headroom(&self) -> usize {
            1
        }

        fn encode(&self, pkt: &mut PacketBuf, _dst: &Address) -> io::Result<()> {
            pkt.prepend(1).fill(self.0.load(Ordering::Relaxed));
            Ok(())
        }
    }

    impl Opener for Stamped {
        fn open(&self, _pkt: &mut PacketBuf) -> io::Result<Address> {
            Err(io::ErrorKind::Unsupported.into())
        }
    }

    #[test]
    fn a_datagram_waiting_on_its_carrier_is_framed_when_it_leaves() {
        for targeted in [false, true] {
            let clock = Arc::new(AtomicU8::new(1));
            let gate = Arc::new(Gate::default());
            gate.blocked.store(true, Ordering::Relaxed);
            let at = |port| SocketAddr::from(([127, 0, 0, 1], port));
            let inner: Arc<dyn PacketSession> = Arc::new(UdpRelay::with_carrier(
                Carrier::Session(gate.clone()),
                at(1),
                Marked(1),
                None,
            ));
            let relay = UdpRelay::with_carrier(
                Carrier::Session(inner),
                at(2),
                Stamped(clock.clone()),
                None,
            );
            let dst = Address::Socket(at(53));
            let mut pkt = PacketBuf::from_slice(b"waits");
            let mut send = if targeted {
                relay.send_target(&mut pkt, at(53).into())
            } else {
                relay.send(&mut pkt, &dst)
            };
            let cx = &mut Context::from_waker(Waker::noop());
            assert!(send.as_mut().poll(cx).is_pending());
            clock.store(40, Ordering::Relaxed);
            gate.blocked.store(false, Ordering::Relaxed);
            assert!(matches!(send.as_mut().poll(cx), Poll::Ready(Ok(()))));
            assert_eq!(*lock(&gate.sent), [b"+\x28waits".to_vec()]);
        }
    }

    #[test]
    fn a_blocked_datagram_stays_the_callers_while_another_one_is_sent() {
        let gate = Arc::new(Gate::default());
        let relay = UdpRelay::with_carrier(
            Carrier::Session(gate.clone()),
            SocketAddr::from(([127, 0, 0, 1], 1)),
            Marked(1),
            None,
        );
        let dst = Address::new("example.com", 53);
        let cx = &mut Context::from_waker(Waker::noop());
        let mut first = PacketBuf::from_slice(b"aaaa");
        // As long as `first` is once framed.
        let mut second = PacketBuf::from_slice(b"bbbbb");

        gate.blocked.store(true, Ordering::Relaxed);
        assert!(
            relay
                .poll_send_with(cx, None, &mut first, &dst)
                .is_pending()
        );
        assert_eq!(first.as_slice(), b"aaaa");

        gate.blocked.store(false, Ordering::Relaxed);
        assert!(relay.poll_send_with(cx, None, &mut second, &dst).is_ready());
        assert!(relay.poll_send_with(cx, None, &mut first, &dst).is_ready());
        assert_eq!(*lock(&gate.sent), [b"+bbbbb".to_vec(), b"+aaaa".to_vec()]);
    }

    #[test]
    fn a_datagram_that_cannot_be_unsealed_again_is_lost_and_never_sent_sealed() {
        struct Lasting;

        impl Encoder for Lasting {
            fn headroom(&self) -> usize {
                1
            }

            fn encode(&self, pkt: &mut PacketBuf, _dst: &Address) -> io::Result<()> {
                pkt.prepend(1).copy_from_slice(b"+");
                Ok(())
            }

            fn unframe(&self) -> Option<Unframe<Self>> {
                Some(|_, _| Err(io::ErrorKind::InvalidData.into()))
            }
        }

        impl Opener for Lasting {
            fn open(&self, _pkt: &mut PacketBuf) -> io::Result<Address> {
                Err(io::ErrorKind::Unsupported.into())
            }
        }

        let gate = Arc::new(Gate::default());
        gate.blocked.store(true, Ordering::Relaxed);
        let at = SocketAddr::from(([127, 0, 0, 1], 1));
        let relay = UdpRelay::with_carrier(Carrier::Session(gate.clone()), at, Lasting, None);
        let dst = Address::new("example.com", 53);
        let cx = &mut Context::from_waker(Waker::noop());
        let mut lost = PacketBuf::from_slice(b"lost");
        let Poll::Ready(Err(err)) = relay.poll_send_with(cx, None, &mut lost, &dst) else {
            panic!("a sealed datagram was handed back as its payload");
        };
        assert!(!concord_common::packet::is_gone(&err));
        let mut copy = None;
        let borrowed = relay.poll_send_slice(cx, None, &mut copy, b"kept", &dst);
        assert!(borrowed.is_pending());
        assert!(copy.is_none(), "a sealed datagram was left to wait");

        gate.blocked.store(false, Ordering::Relaxed);
        let mut next = PacketBuf::from_slice(b"next");
        assert!(relay.poll_send_with(cx, None, &mut next, &dst).is_ready());
        assert_eq!(*lock(&gate.sent), [b"+next".to_vec()]);
    }

    #[tokio::test]
    #[allow(clippy::disallowed_methods, reason = "a loopback socket")]
    async fn only_a_socket_of_its_own_batches() {
        let at = SocketAddr::from(([127, 0, 0, 1], 1));
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let owned = UdpRelay::with_carrier(
            Carrier::Socket(socket, UdpBatch::default()),
            at,
            Marked(1),
            None,
        );
        let carried = UdpRelay::with_carrier(
            Carrier::Session(Arc::new(Gate::default())),
            at,
            Marked(1),
            None,
        );

        assert_eq!(owned.batches(), UdpBatch::SENDS_CONNECTED);
        assert!(!carried.batches());
    }

    struct Plain;

    impl Encoder for Plain {
        fn headroom(&self) -> usize {
            0
        }

        fn encode(&self, _pkt: &mut PacketBuf, _dst: &Address) -> io::Result<()> {
            Ok(())
        }
    }

    impl Opener for Plain {
        fn open(&self, _pkt: &mut PacketBuf) -> io::Result<Address> {
            Err(io::ErrorKind::Unsupported.into())
        }

        fn header_reader(&self) -> Option<ReadHeader> {
            Some(|data| match data.first() {
                Some(b'+') => Ok((1, Address::new("192.0.2.1", 53))),
                _ => Err(io::ErrorKind::InvalidData.into()),
            })
        }
    }

    #[tokio::test]
    #[allow(clippy::disallowed_methods, reason = "a loopback socket")]
    async fn only_a_socket_of_its_own_with_a_plain_header_receives_in_batches() {
        let at = SocketAddr::from(([127, 0, 0, 1], 1));
        let socket = || async {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            Carrier::Socket(socket, UdpBatch::default())
        };
        let owned = UdpRelay::with_carrier(socket().await, at, Plain, None);
        let sealed = UdpRelay::with_carrier(socket().await, at, Marked(1), None);
        let carried = Carrier::Session(Arc::new(Gate::default()));
        let carried = UdpRelay::with_carrier(carried, at, Plain, None);

        assert_eq!(owned.recv_batches(), cfg!(target_os = "macos"));
        assert!(!sealed.recv_batches());
        assert!(!carried.recv_batches());
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    #[allow(clippy::disallowed_methods, reason = "a preloaded loopback socket")]
    async fn a_filtered_batch_returns_for_admission_before_the_next_receive() {
        #[derive(Default)]
        struct Wake(AtomicBool);
        impl std::task::Wake for Wake {
            fn wake(self: Arc<Self>) {
                self.0.store(true, Ordering::Relaxed);
            }
        }

        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay = connected_relay(&peer, Plain).await;
        let (socket, _) = relay.batch_receiver().unwrap();
        let to = socket.local_addr().unwrap();
        for data in [b"bad".as_slice(), &[b'+'; 2000], b"+last"] {
            peer.send_to(data, to).await.unwrap();
        }
        socket.readable().await.unwrap();

        let wake = Arc::new(Wake::default());
        let waker = Waker::from(wake.clone());
        let cx = &mut Context::from_waker(&waker);
        let mut batch = concord_common::RecvBatch::default();
        assert_eq!(relay.next_recv_len().unwrap(), 3);
        let polled = batch.limited(1, |batch| relay.poll_recv_batch(cx, batch));
        assert!(polled.is_pending());
        assert!(wake.0.load(Ordering::Relaxed));
        assert_eq!(relay.next_recv_len().unwrap(), 2000);
        let polled = batch.limited(1, |batch| relay.poll_recv_batch(cx, batch));
        assert!(matches!(polled, Poll::Ready(Ok(()))));
        assert_eq!(batch.iter().next().unwrap().0.len(), 1999);
        assert_eq!(relay.next_recv_len().unwrap(), 5);
    }

    #[test]
    fn only_a_gone_source_address_retires_the_session() {
        let retired = retiring(io::ErrorKind::AddrNotAvailable.into());
        assert_eq!(retired.kind(), io::ErrorKind::BrokenPipe);
        let kept = retiring(io::ErrorKind::ConnectionRefused.into());
        assert_eq!(kept.kind(), io::ErrorKind::ConnectionRefused);
    }

    /// The node's cipher must frame both directions alike, to make the client's packet a reply.
    #[allow(clippy::disallowed_methods, reason = "loopback sockets")]
    async fn hears_only_its_server(mut node: serde_json::Value) {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stranger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        node["name"] = "n".into();
        node["password"] = "p".into();
        node["udp"] = true.into();
        node["server"] = "127.0.0.1".into();
        node["port"] = server.local_addr().unwrap().port().into();
        let env = test_env();
        let cx = DialCx::new(&env, Initiator::Direct, None);
        let dst = Address::new("203.0.113.9", 53);
        let session = outbound(&node).associate(&cx, &dst).await.unwrap();
        assert!(!session.recv_batches(), "{node}");

        let exchange = async {
            let mut replies = Vec::new();
            let mut wire = [0u8; 2048];
            for payload in [b"stranger", b"fromnode"] {
                let mut packet = PacketBuf::from_slice(payload);
                session.send(&mut packet, &dst).await.unwrap();
                let (n, client) = server.recv_from(&mut wire).await.unwrap();
                replies.push((wire[..n].to_vec(), client.port()));
            }
            let client = |port| SocketAddr::from(([127, 0, 0, 1], port));
            let (reply, port) = &replies[0];
            stranger.send_to(reply, client(*port)).await.unwrap();
            let (reply, port) = &replies[1];
            server.send_to(reply, client(*port)).await.unwrap();
            recv_packet(&*session).await.unwrap().0
        };
        let reply = tokio::time::timeout(std::time::Duration::from_secs(10), exchange);
        assert_eq!(
            reply.await.expect("timed out").as_slice(),
            b"fromnode",
            "{node}"
        );
    }

    #[tokio::test]
    async fn a_shadowsocks_session_hears_only_its_server() {
        for cipher in ["aes-128-gcm", "aes-128-cfb"] {
            hears_only_its_server(serde_json::json!({"type": "ss", "cipher": cipher})).await;
        }
    }

    #[tokio::test]
    async fn an_ssr_session_hears_only_its_server() {
        hears_only_its_server(serde_json::json!({
            "type": "ssr", "cipher": "aes-128-cfb", "protocol": "origin", "obfs": "plain",
        }))
        .await;
    }

    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    #[allow(clippy::disallowed_methods, reason = "a loopback socket")]
    async fn connected_relay<C: Encoder + Opener>(peer: &UdpSocket, codec: C) -> UdpRelay<C> {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let at = peer.local_addr().unwrap();
        socket.connect(at).await.unwrap();
        UdpRelay::with_carrier(
            Carrier::Socket(socket, UdpBatch::default()),
            at,
            codec,
            None,
        )
    }

    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    async fn arrival(peer: &UdpSocket) -> Vec<u8> {
        let mut got = [0u8; 16];
        let received =
            tokio::time::timeout(std::time::Duration::from_secs(10), peer.recv(&mut got));
        let n = received.await.expect("nothing arrived").unwrap();
        got[..n].to_vec()
    }

    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    #[tokio::test]
    #[allow(clippy::disallowed_methods, reason = "a loopback socket pair")]
    async fn a_datagram_that_cannot_be_framed_fails_only_once_it_is_first() {
        /// Refuses to frame for port 9.
        struct Refusing;

        impl Encoder for Refusing {
            fn headroom(&self) -> usize {
                1
            }

            fn encode(&self, pkt: &mut PacketBuf, dst: &Address) -> io::Result<()> {
                if dst.port() == 9 {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                pkt.prepend(1).copy_from_slice(b"+");
                Ok(())
            }
        }

        impl Opener for Refusing {
            fn open(&self, _pkt: &mut PacketBuf) -> io::Result<Address> {
                Err(io::ErrorKind::Unsupported.into())
            }
        }

        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay = connected_relay(&peer, Refusing).await;
        let to = |port| SocketAddr::from(([10, 0, 0, 1], port));
        let batch = [(b"a", 1), (b"b", 9), (b"c", 1)].map(|(payload, port)| Datagram {
            payload,
            dst: to(port),
        });
        let send = |from: usize| {
            let rest = &batch[from..];
            let relay = &relay;
            std::future::poll_fn(move |cx| relay.poll_send_batch(cx, rest))
        };

        assert_eq!(send(0).await.unwrap(), 1);
        assert_eq!(
            send(1).await.unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(arrival(&peer).await, b"+a");
    }

    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    #[tokio::test]
    #[allow(clippy::disallowed_methods, reason = "a loopback socket pair")]
    async fn a_round_of_one_or_several_is_framed_beside_its_payloads() {
        /// Marks which of the two framings a datagram took.
        struct Tagged;

        impl Encoder for Tagged {
            fn headroom(&self) -> usize {
                1
            }

            fn encode(&self, pkt: &mut PacketBuf, _dst: &Address) -> io::Result<()> {
                pkt.prepend(1).copy_from_slice(b"e");
                Ok(())
            }

            fn prefix(&self) -> Option<Prefix> {
                Some(|_, head| {
                    head[0] = b'p';
                    Ok(1)
                })
            }
        }

        impl Opener for Tagged {
            fn open(&self, _pkt: &mut PacketBuf) -> io::Result<Address> {
                Err(io::ErrorKind::Unsupported.into())
            }
        }

        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay = connected_relay(&peer, Tagged).await;
        let dst = SocketAddr::from(([10, 0, 0, 1], 1));
        let batch = [b"x", b"y", b"z"].map(|payload| Datagram { payload, dst });
        let send = |round| {
            let relay = &relay;
            std::future::poll_fn(move |cx| relay.poll_send_batch(cx, round))
        };

        assert_eq!(send(&batch[..2]).await.unwrap(), 2);
        assert_eq!(send(&batch[2..]).await.unwrap(), 1);
        for expected in [b"px", b"py", b"pz"] {
            assert_eq!(arrival(&peer).await, expected);
        }
        relay.close();
        assert_eq!(
            send(&batch[..]).await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    }

    #[test]
    fn a_datagram_near_the_udp_limit_passes_two_relays_whole() {
        let gate = Arc::new(Gate::default());
        let at = SocketAddr::from(([127, 0, 0, 1], 1));
        // The room a SOCKS5 relay asks for.
        let relay = |carrier| UdpRelay::with_carrier(carrier, at, Marked(262), None);
        let inner = Arc::new(relay(Carrier::Session(gate.clone())));
        let outer = relay(Carrier::Session(inner));
        let payload = vec![7u8; 65_400];
        let mut packet = PacketBuf::with_headroom(outer.headroom());
        packet.extend_from_slice(&payload);

        let cx = &mut Context::from_waker(Waker::noop());
        let dst = Address::new("example.com", 53);
        assert!(outer.poll_send_with(cx, None, &mut packet, &dst).is_ready());
        let borrowed = std::pin::pin!(concord_common::send_slice(&outer, &payload, &dst));
        assert!(borrowed.poll(cx).is_ready());
        let whole = [b"++".as_slice(), &payload].concat();
        assert!(*lock(&gate.sent) == [whole.clone(), whole]);
    }
}
