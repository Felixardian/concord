use concord_common::packet::{Take, poll_recv_lent};
use concord_common::waiters::Ticket;

use super::*;

/// A session that lends what it received and sends from a slice.
#[derive(Default)]
struct Lender {
    arrived: Mutex<VecDeque<Vec<u8>>>,
    stall_once: AtomicBool,
    sent: Mutex<Vec<Vec<u8>>>,
}

impl PacketSession for Lender {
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
        _ticket: Option<&mut Ticket>,
        _copy: &mut Option<PacketBuf>,
        payload: &[u8],
        _dst: &Address,
    ) -> Poll<io::Result<()>> {
        if self.stall_once.swap(false, Ordering::Relaxed) {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        lock(&self.sent).push(payload.to_vec());
        Poll::Ready(Ok(()))
    }

    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut PacketBuf) -> Poll<io::Result<Address>> {
        poll_recv_lent(self, cx, buf)
    }

    fn poll_lend(&self, cx: &mut Context<'_>, take: &mut Take<'_>) -> Poll<io::Result<()>> {
        let mut arrived = lock(&self.arrived);
        let Some(data) = arrived.front() else {
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        };
        if take(cx, UdpPayload::Borrowed(data), target()).is_err() {
            return Poll::Pending;
        }
        arrived.pop_front();
        Poll::Ready(Ok(()))
    }

    fn close(&self) {}
}

/// Records where each write-back found its payload, and is not ready for the second.
#[derive(Default)]
struct Slow(Mutex<Vec<(usize, Vec<u8>)>>);

impl UdpReply for Slow {
    fn poll_write_back(
        &self,
        cx: &mut Context<'_>,
        _ticket: Option<&mut Ticket>,
        payload: &[u8],
        _from: &Address,
    ) -> Poll<io::Result<()>> {
        let mut calls = lock(&self.0);
        calls.push((payload.as_ptr().addr(), payload.to_vec()));
        if calls.len() == 2 {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn a_reply_the_client_is_not_ready_for_waits_in_the_session_and_goes_out_once() {
    let (_tunnel, inner) = inner();
    let arrived: VecDeque<_> = [&b"a"[..], b"bb", b"ccc"].map(<[u8]>::to_vec).into();
    let [a, b, c] = [0, 1, 2].map(|at| (arrived[at].as_ptr().addr(), arrived[at].clone()));
    let wire = Arc::new(Lender {
        arrived: Mutex::new(arrived),
        ..Lender::default()
    });
    let client = Arc::new(Slow::default());
    let session = session_with(&inner, wire, client.clone());

    let received = receive_loop(inner.clone(), session.clone());
    timeout(Duration::from_secs(5), received)
        .await
        .expect("the reply was not tried again");
    assert_eq!(*lock(&client.0), [a, b.clone(), b, c]);
    let record = &session.registration.tracked().record;
    assert_eq!(record.download.load(Ordering::Relaxed), 6);
}

#[tokio::test]
async fn a_borrowed_datagram_the_session_is_not_ready_for_goes_out_unchanged() {
    let (_tunnel, inner) = inner();
    let wire = Arc::new(Lender {
        stall_once: AtomicBool::new(true),
        ..Lender::default()
    });
    let session = session_with(&inner, wire.clone(), Arc::new(Slow::default()));
    // The inbound reads the next datagram into the same buffer.
    let mut buffer = *b"first";
    send(&inner, &session, UdpPayload::Borrowed(&buffer), &target());
    assert!(lock(&wire.sent).is_empty());
    buffer = *b"later";
    send(&inner, &session, UdpPayload::Borrowed(&buffer), &target());
    timeout(Duration::from_secs(5), async {
        while lock(&wire.sent).len() < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the waiting datagram was not sent");
    assert_eq!(*lock(&wire.sent), [b"first".to_vec(), b"later".to_vec()]);
}
