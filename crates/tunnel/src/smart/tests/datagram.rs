use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Waker};

use concord_common::sync::lock;
use concord_common::{InboundInfo, InboundKind, PacketBuf, UdpFlow, UdpPayload, UdpReply};
use concord_group::Touch;

use super::*;
use crate::sniff::opens_quic;

const SERVER: &str = "192.0.2.1:443";

/// Takes datagrams and answers once `answers` is set.
#[derive(Default)]
struct Server {
    answers: AtomicBool,
    waker: Mutex<Option<Waker>>,
}

impl Server {
    fn answer(&self) {
        self.answers.store(true, Ordering::SeqCst);
        if let Some(waker) = lock(&self.waker).take() {
            waker.wake();
        }
    }
}

impl PacketSession for Server {
    fn poll_send_with(
        &self,
        _: &mut Context<'_>,
        _: Option<&mut concord_common::waiters::Ticket>,
        _: &mut PacketBuf,
        _: &Address,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_recv(&self, cx: &mut Context<'_>, packet: &mut PacketBuf) -> Poll<io::Result<Address>> {
        *lock(&self.waker) = Some(cx.waker().clone());
        if self.answers.swap(false, Ordering::SeqCst) {
            packet.extend_from_slice(b"reply");
            return Poll::Ready(Ok(Address::Socket(SERVER.parse().unwrap())));
        }
        Poll::Pending
    }
}

struct Client;

impl UdpReply for Client {
    fn poll_write_back(
        &self,
        _: &mut Context<'_>,
        _: Option<&mut concord_common::waiters::Ticket>,
        _: &[u8],
        _: &Address,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Where the next flow to the server goes, 3 s after one that opened with `first` and was answered after
/// `reply` milliseconds or never.
async fn next_exit(first: &[u8], reply: Option<u64>) -> String {
    let wire = Arc::new(Server::default());
    let gate = GateOutbound::arc(false, [wire.clone() as Arc<dyn PacketSession>]);
    let (tunnel, runtime) = smart_tunnel_over(gate, None, "").await;
    let inbound = InboundInfo::new(InboundKind::Socks5);
    let mut meta = crate::inner::inner_flow(
        &Address::Socket(SERVER.parse().unwrap()),
        Network::Udp,
        None,
    )
    .meta;
    meta.inbound = inbound.clone();
    let flow = UdpFlow {
        inbound: &inbound,
        src: "127.0.0.1:5000".parse().unwrap(),
        conn: 0,
        dst: meta.dst.clone(),
        dscp: 0,
    };
    let client: Arc<dyn UdpReply> = Arc::new(Client);
    crate::udp::handle(tunnel.inner(), flow, UdpPayload::Borrowed(first), &client);
    tokio::time::sleep(Duration::from_millis(reply.unwrap_or_default())).await;
    if reply.is_some() {
        wire.answer();
    }
    tokio::time::sleep(Duration::from_millis(3001)).await;
    let group = runtime.outbounds.group("s").unwrap();
    let _ = runtime.outbounds.resolve("s", &meta, None, Touch::Yes);
    tokio::time::sleep(Duration::from_secs(1)).await;
    group.now(&meta)
}

fn initial() -> Vec<u8> {
    let mut datagram = vec![0xc3, 0, 0, 0, 1, 8];
    datagram.extend([7; 8]);
    let (source, token, len) = (0, 0, 1182_u16 | 0x4000);
    datagram.extend([source, token]);
    datagram.extend(len.to_be_bytes());
    datagram.resize(1200, 0);
    datagram
}

/// As long as a client's first one, and with its first bits.
fn not_quic() -> Vec<u8> {
    vec![0xc3; 1200]
}

#[tokio::test(start_paused = true)]
async fn a_quic_flow_without_a_reply_moves_its_site() {
    assert_eq!(next_exit(&initial(), None).await, "backup");
}

#[tokio::test(start_paused = true)]
async fn a_quic_flow_that_was_answered_stays() {
    assert_eq!(next_exit(&initial(), Some(100)).await, "DIRECT");
}

#[tokio::test(start_paused = true)]
async fn datagrams_that_expect_no_reply_are_not_judged() {
    assert_eq!(next_exit(b"telemetry", None).await, "DIRECT");
    assert_eq!(next_exit(&not_quic(), None).await, "DIRECT");
}

#[test]
fn a_quic_client_opens_with_an_initial_packet() {
    assert!(opens_quic(&initial()));
    assert!(!opens_quic(&not_quic()));
    assert!(!opens_quic(&initial()[..1199]));
    for first in [0x40, 0x80, 0x16, 0x00, 0xe3, 0xf3] {
        let mut datagram = initial();
        datagram[0] = first;
        assert!(!opens_quic(&datagram), "{first:#x}");
    }
    assert!(!opens_quic(b""));
    let short = [0xc0, 0, 0, 0, 1, 1, 1, 0, 0, 0];
    assert!(!opens_quic(&short), "a client fills 1200 bytes");
}
