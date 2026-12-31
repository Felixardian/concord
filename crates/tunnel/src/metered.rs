use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};

use concord_common::packet::{PacketBuf, PacketSession, UdpTarget};
use concord_common::stream_buffer::{ReadBufferOptions, StreamBuffer};
use concord_common::sync::lock;
use concord_common::waiters::Ticket;
use concord_common::{Address, BoxRead, BoxStream, BoxWrite, Stream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::sync::WaitForCancellationFutureOwned;

use crate::table::Registration;

/// A stream, or one of its halves, whose bytes count for the connection it belongs to and which
/// ends when that connection is closed.
pub(crate) struct Metered<T> {
    inner: T,
    registration: Arc<Registration>,
    cancelled: Pin<Box<WaitForCancellationFutureOwned>>,
}

impl Metered<BoxStream> {
    pub(crate) fn new(inner: BoxStream, registration: Registration) -> Self {
        Metered::over(inner, Arc::new(registration))
    }
}

impl<T> Metered<T> {
    fn over(inner: T, registration: Arc<Registration>) -> Self {
        let cancel = registration.tracked().record.cancel.clone();
        Metered {
            inner,
            registration,
            cancelled: Box::pin(cancel.cancelled_owned()),
        }
    }

    fn check_closed(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        match self.cancelled.as_mut().poll(cx) {
            Poll::Ready(()) => Err(io::Error::from(io::ErrorKind::ConnectionAborted)),
            Poll::Pending => Ok(()),
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Metered<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.check_closed(cx)?;
        let before = buf.filled().len();
        ready!(Pin::new(&mut this.inner).poll_read(cx, buf))?;
        let bytes = buf.filled().len().saturating_sub(before) as u64;
        if bytes > 0 {
            this.registration.tracked().downloaded(bytes);
        }
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Metered<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.check_closed(cx)?;
        let written = ready!(Pin::new(&mut this.inner).poll_write(cx, buf))?;
        this.registration.tracked().uploaded(written as u64);
        Poll::Ready(Ok(written))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl Stream for Metered<BoxStream> {
    concord_common::stream_policy!(inner;
        forward: read_requirements, write_requirements, peer_addr, write_closed;
        own: into_split, poll_read_buffer, poll_write_buffer;
        default: tcp, needs_handshake, direct, into_tcp);

    fn poll_read_buffer(
        &mut self,
        cx: &mut Context<'_>,
        options: ReadBufferOptions,
    ) -> Poll<io::Result<StreamBuffer>> {
        self.check_closed(cx)?;
        let buffer = ready!(self.inner.poll_read_buffer(cx, options))?;
        if !buffer.is_empty() {
            self.registration.tracked().downloaded(buffer.len() as u64);
        }
        Poll::Ready(Ok(buffer))
    }

    fn poll_write_buffer(
        &mut self,
        cx: &mut Context<'_>,
        buffer: &mut StreamBuffer,
    ) -> Poll<io::Result<usize>> {
        self.check_closed(cx)?;
        let written = ready!(self.inner.poll_write_buffer(cx, buffer))?;
        self.registration.tracked().uploaded(written as u64);
        Poll::Ready(Ok(written))
    }

    fn into_split(self: Box<Self>) -> (BoxRead, BoxWrite) {
        let (read, write) = self.inner.into_split();
        let write = Metered::over(write, self.registration.clone());
        let read = Metered {
            inner: read,
            registration: self.registration,
            cancelled: self.cancelled,
        };
        (Box::new(read), Box::new(write))
    }
}

pub(crate) struct MeteredSession {
    inner: Arc<dyn PacketSession>,
    registration: Registration,
    /// Sends to the original target must keep the address and exit permission chosen together.
    aimed: (Address, UdpTarget<Address>),
    cancelled: Mutex<Pin<Box<WaitForCancellationFutureOwned>>>,
}

impl MeteredSession {
    pub(crate) fn new(
        inner: Arc<dyn PacketSession>,
        registration: Registration,
        aimed: (Address, UdpTarget<Address>),
    ) -> Self {
        let cancel = registration.tracked().record.cancel.clone();
        MeteredSession {
            inner,
            registration,
            aimed,
            cancelled: Mutex::new(Box::pin(cancel.cancelled_owned())),
        }
    }

    fn check_closed(&self) -> io::Result<()> {
        if self.registration.tracked().record.is_closed() {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        Ok(())
    }
}

impl PacketSession for MeteredSession {
    fn poll_send_with(
        &self,
        cx: &mut Context<'_>,
        ticket: Option<&mut Ticket>,
        pkt: &mut PacketBuf,
        dst: &Address,
    ) -> Poll<io::Result<()>> {
        self.check_closed()?;
        let bytes = pkt.len() as u64;
        let (original, target) = &self.aimed;
        let sent = ready!(if dst != original {
            self.inner.poll_send_with(cx, ticket, pkt, dst)
        } else if let Address::Socket(addr) = target.addr {
            let exit = target.exit;
            self.inner
                .poll_target_with(cx, ticket, pkt, UdpTarget { addr, exit })
        } else {
            self.inner.poll_send_with(cx, ticket, pkt, &target.addr)
        });
        if sent.is_ok() {
            self.registration.tracked().uploaded(bytes);
        }
        Poll::Ready(sent)
    }

    fn poll_send_slice(
        &self,
        cx: &mut Context<'_>,
        ticket: Option<&mut Ticket>,
        copy: &mut Option<PacketBuf>,
        payload: &[u8],
        dst: &Address,
    ) -> Poll<io::Result<()>> {
        self.check_closed()?;
        let (original, target) = &self.aimed;
        let sent = ready!(if dst != original {
            self.inner.poll_send_slice(cx, ticket, copy, payload, dst)
        } else if let Address::Socket(addr) = target.addr {
            let exit = target.exit;
            self.inner
                .poll_target_slice(cx, ticket, copy, payload, UdpTarget { addr, exit })
        } else {
            self.inner
                .poll_send_slice(cx, ticket, copy, payload, &target.addr)
        });
        if sent.is_ok() {
            self.registration.tracked().uploaded(payload.len() as u64);
        }
        Poll::Ready(sent)
    }

    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut PacketBuf) -> Poll<io::Result<Address>> {
        self.check_closed()?;
        let Poll::Ready(received) = self.inner.poll_recv(cx, buf) else {
            ready!(lock(&self.cancelled).as_mut().poll(cx));
            return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
        };
        if received.is_ok() {
            self.registration.tracked().downloaded(buf.len() as u64);
        }
        Poll::Ready(received)
    }

    fn headroom(&self) -> usize {
        self.inner.headroom()
    }

    fn has_one_destination(&self) -> bool {
        self.inner.has_one_destination()
    }

    fn close(&self) {
        self.inner.close();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use concord_common::{
        FlowMeta, InboundInfo, InboundKind, Network, NullSink, PacketSessionExt as _,
    };

    use super::*;
    use crate::flow::FlowState;
    use crate::table::ConnTable;

    /// A send that never completes: it keeps a waker without a ticket until a wake that
    /// never comes.
    #[derive(Default)]
    struct Kept(concord_common::waiters::Waiters);

    impl PacketSession for Kept {
        fn poll_send_with(
            &self,
            cx: &mut Context<'_>,
            ticket: Option<&mut Ticket>,
            _pkt: &mut PacketBuf,
            _dst: &Address,
        ) -> Poll<io::Result<()>> {
            self.0.register(ticket, cx.waker());
            Poll::Pending
        }

        fn poll_recv(
            &self,
            _cx: &mut Context<'_>,
            _buf: &mut PacketBuf,
        ) -> Poll<io::Result<Address>> {
            Poll::Pending
        }
    }

    fn metered(
        table: &Arc<ConnTable>,
        inner: Arc<dyn PacketSession>,
        aimed: (Address, UdpTarget<Address>),
    ) -> MeteredSession {
        let state = FlowState::new(FlowMeta {
            dscp: 0,
            network: Network::Udp,
            inbound: InboundInfo::new(InboundKind::Inner),
            src: std::net::SocketAddr::from(([0, 0, 0, 0], 0)),
            dst: aimed.0.clone(),
        });
        let record = Arc::new(concord_common::ConnRecord::new(
            state.conn_meta(String::new()),
            Box::new([]),
            Box::new([]),
            Arc::from(""),
            Arc::from(""),
            false,
            0,
        ));
        MeteredSession::new(inner, table.register(record, 0), aimed)
    }

    /// Refuses its first two polls, then keeps where each payload lay and went, with the exit
    /// permission that came along.
    #[derive(Default)]
    struct Refusing {
        polls: AtomicUsize,
        taken: Mutex<Vec<(usize, Address, Option<bool>)>>,
    }

    impl Refusing {
        fn take(&self, payload: &[u8], dst: Address, exit: Option<bool>) -> Poll<io::Result<()>> {
            if self.polls.fetch_add(1, Ordering::Relaxed) < 2 {
                return Poll::Pending;
            }
            let at = payload.as_ptr().addr();
            lock(&self.taken).push((at, dst, exit));
            Poll::Ready(Ok(()))
        }
    }

    impl PacketSession for Refusing {
        fn poll_send_with(
            &self,
            _cx: &mut Context<'_>,
            _ticket: Option<&mut Ticket>,
            pkt: &mut PacketBuf,
            dst: &Address,
        ) -> Poll<io::Result<()>> {
            self.take(pkt.as_slice(), dst.clone(), None)
        }

        fn poll_send_slice(
            &self,
            _cx: &mut Context<'_>,
            _ticket: Option<&mut Ticket>,
            _copy: &mut Option<PacketBuf>,
            payload: &[u8],
            dst: &Address,
        ) -> Poll<io::Result<()>> {
            self.take(payload, dst.clone(), None)
        }

        fn poll_target_slice(
            &self,
            _cx: &mut Context<'_>,
            _ticket: Option<&mut Ticket>,
            _copy: &mut Option<PacketBuf>,
            payload: &[u8],
            target: UdpTarget,
        ) -> Poll<io::Result<()>> {
            self.take(payload, Address::Socket(target.addr), Some(target.exit))
        }

        fn poll_recv(&self, _: &mut Context<'_>, _: &mut PacketBuf) -> Poll<io::Result<Address>> {
            Poll::Pending
        }
    }

    #[tokio::test]
    async fn a_borrowed_datagram_keeps_its_target_and_exit_and_counts_once() {
        let table = ConnTable::new(Arc::new(NullSink), crate::test_tasks());
        let asked = Address::new("example.com", 53);
        let routed = Address::new("192.0.2.1", 53);
        let named = Address::new("other.example", 53);
        let other = Address::new("192.0.2.2", 53);
        for (addr, dst, expected) in [
            (&routed, &asked, (&routed, true)),
            (&named, &asked, (&named, false)),
            (&routed, &other, (&other, false)),
        ] {
            for exit in [false, true] {
                let inner = Arc::new(Refusing::default());
                let target = UdpTarget {
                    addr: addr.clone(),
                    exit,
                };
                let session = metered(&table, inner.clone(), (asked.clone(), target));
                let payload = b"query";
                let mut send = std::pin::pin!(concord_common::send_slice(&session, payload, dst));
                let cx = &mut Context::from_waker(std::task::Waker::noop());
                assert!(send.as_mut().poll(cx).is_pending());
                assert!(matches!(send.poll(cx), Poll::Ready(Ok(()))));
                let (to, admitted) = expected;
                assert_eq!(
                    *lock(&inner.taken),
                    [(
                        payload.as_ptr().addr(),
                        to.clone(),
                        admitted.then_some(exit)
                    )]
                );
                let record = &session.registration.tracked().record;
                let sent = record.upload.load(Ordering::Relaxed);
                assert_eq!(sent, payload.len() as u64);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn closing_the_connection_ends_a_waiting_receive_and_refuses_later_sends() {
        let table = ConnTable::new(Arc::new(NullSink), crate::test_tasks());
        let server = Address::new("192.0.2.1", 853);
        let target = UdpTarget {
            addr: server.clone(),
            exit: false,
        };
        let session = metered(&table, Arc::new(Kept::default()), (server.clone(), target));
        let session = Arc::new(session);
        let patience = std::time::Duration::from_secs(60);

        // A task of its own, so that nothing but the close wakes it.
        let receiving = session.clone();
        let receive = tokio::spawn(async move {
            let mut buf = PacketBuf::from_slice(b"");
            std::future::poll_fn(|cx| receiving.poll_recv(cx, &mut buf)).await
        });
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        session.registration.tracked().record.close();
        let received = tokio::time::timeout(patience, receive).await;
        let ended = received
            .expect("the receive waits on")
            .unwrap()
            .unwrap_err();
        assert_eq!(ended.kind(), io::ErrorKind::ConnectionAborted);

        let mut pkt = PacketBuf::from_slice(b"query");
        let sent = tokio::time::timeout(patience, session.send(&mut pkt, &server)).await;
        let refused = sent.expect("the send waits on").unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::ConnectionAborted);
    }

    #[tokio::test]
    async fn a_dropped_send_withdraws_its_waiter_through_the_meter() {
        struct Unwoken;
        #[allow(
            clippy::manual_noop_waker,
            reason = "the test counts who holds the waker"
        )]
        impl std::task::Wake for Unwoken {
            fn wake(self: Arc<Self>) {}
        }

        let table = ConnTable::new(Arc::new(NullSink), crate::test_tasks());
        let socket = Address::new("192.0.2.1", 53);
        let named = Address::new("example.com", 53);
        for (aimed, dst) in [
            (socket.clone(), socket.clone()),
            (named.clone(), named.clone()),
            (socket, named),
        ] {
            let target = UdpTarget {
                addr: aimed.clone(),
                exit: false,
            };
            let session = metered(&table, Arc::new(Kept::default()), (aimed, target));
            let waiter = Arc::new(Unwoken);
            let waker = std::task::Waker::from(waiter.clone());
            let mut pkt = PacketBuf::from_slice(b"waits");
            let mut send = session.send(&mut pkt, &dst);
            assert!(
                send.as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            assert!(Arc::strong_count(&waiter) > 2);
            drop((send, waker));
            assert_eq!(Arc::strong_count(&waiter), 1);
        }
    }
}
