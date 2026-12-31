use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use concord_common::packet::PacketSession;
use concord_common::sync::lock;
use concord_common::{
    Address, Answer, BoxStream, DialCx, FlowHandler as _, FlowMeta, InboundInfo, InboundKind,
    IpVersion, Network, NullSink, Outbound, OutboundInfo, OutboundKind, Special, Stream,
};
use concord_net::LoopbackGuard;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::Notify;
use tokio::time::{Instant, sleep, timeout};

use super::FIRST_BYTES_WINDOW;
use crate::runtime::Tunnel;
use crate::table::ConnTable;
use crate::udp::tests::lifecycle::test_runtime;

const DIAL: Duration = Duration::from_millis(10);
/// What the timer's millisecond ticks may add.
const TICKS: Duration = Duration::from_millis(5);
const MAIL: [u16; 7] = [25, 110, 143, 465, 587, 993, 995];

#[derive(Default)]
struct Wire {
    writes: Mutex<Vec<(Instant, Vec<u8>)>>,
    wrote: Notify,
}

/// A node's stream that holds its header until it is first written or read, as a lazy protocol does.
struct Lazy {
    wire: Arc<Wire>,
    held: bool,
}

impl Lazy {
    fn send(&mut self, data: &[u8]) {
        let mut sent = Vec::new();
        if std::mem::take(&mut self.held) {
            sent.extend_from_slice(b"header ");
        }
        sent.extend_from_slice(data);
        lock(&self.wire.writes).push((Instant::now(), sent));
        self.wire.wrote.notify_one();
    }
}

impl AsyncRead for Lazy {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.held {
            this.send(b"");
        }
        Poll::Pending
    }
}

impl AsyncWrite for Lazy {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().send(data);
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl Stream for Lazy {
    concord_common::stream_policy!(own: needs_handshake;
        default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer, tcp, peer_addr, direct, into_tcp, into_split, write_closed);

    fn needs_handshake(&self) -> bool {
        self.held
    }
}

struct Node {
    info: OutboundInfo,
    wire: Arc<Wire>,
}

#[async_trait::async_trait]
impl Outbound for Node {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    async fn connect(&self, _cx: &DialCx<'_>, _dst: &Address) -> io::Result<BoxStream> {
        sleep(DIAL).await;
        Ok(Box::new(Lazy {
            wire: self.wire.clone(),
            held: true,
        }))
    }

    async fn associate(
        &self,
        _cx: &DialCx<'_>,
        _hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

struct NeverRefused;

impl Answer for NeverRefused {
    fn refuse(&self, err: &io::Error) {
        panic!("the flow was refused: {err}");
    }

    fn answer_through(&self, _: concord_common::AnswerGate) {}
}

struct Flow {
    _tunnel: Tunnel,
    client: DuplexStream,
    wire: Arc<Wire>,
    accepted: Instant,
}

impl Flow {
    /// A client that has said nothing yet, on an inbound that answers it once connected or does not.
    fn open(port: u16, answering: bool) -> Self {
        let table = ConnTable::new(Arc::new(NullSink), crate::test_tasks());
        let tunnel =
            Tunnel::with_udp_flows(table, LoopbackGuard::new(false), crate::test_tasks(), None);
        let wire = Arc::new(Wire::default());
        let node = Arc::new(Node {
            info: OutboundInfo {
                name: Arc::from("DIRECT"),
                kind: OutboundKind::Direct,
                addr: Arc::from(""),
                udp: false,
                provider: None,
                ip_version: IpVersion::Dual,
            },
            wire: wire.clone(),
        });
        let _runtime = test_runtime(&tunnel, tunnel.inner(), node);
        let mut inbound = InboundInfo::new(InboundKind::Socks5);
        inbound.special = Some(Arc::new(Special {
            proxy: Some(Arc::from("DIRECT")),
            rules: None,
        }));
        let meta = FlowMeta {
            dscp: 0,
            network: Network::Tcp,
            inbound,
            src: SocketAddr::from(([127, 0, 0, 1], 40000)),
            dst: Address::new("192.0.2.1", port),
        };
        let (client, far) = tokio::io::duplex(64);
        let accepted = Instant::now();
        if answering {
            tunnel.handle_tcp_answering(
                meta,
                Box::new(far),
                Box::new(NeverRefused),
                Default::default(),
            );
        } else {
            tunnel.handle_tcp(meta, Box::new(far));
        }
        Flow {
            _tunnel: tunnel,
            client,
            wire,
            accepted,
        }
    }

    /// When the first write reached the node, counted from accepting the client, and what it held.
    async fn first_write(&self) -> (Duration, String) {
        timeout(Duration::from_secs(5), self.wire.wrote.notified())
            .await
            .expect("nothing reached the node");
        let (at, sent) = lock(&self.wire.writes)[0].clone();
        (at - self.accepted, String::from_utf8(sent).unwrap())
    }

    async fn everything_sent(&self) -> Vec<u8> {
        sleep(FIRST_BYTES_WINDOW * 2).await;
        lock(&self.wire.writes)
            .iter()
            .flat_map(|(_, sent)| sent.clone())
            .collect()
    }
}

#[tokio::test(start_paused = true)]
async fn a_mail_port_gets_the_header_as_soon_as_the_node_is_reached() {
    for port in MAIL {
        for answering in [false, true] {
            let (at, sent) = Flow::open(port, answering).first_write().await;
            assert_eq!(sent, "header ", "port {port}, answering {answering}");
            assert!(
                (DIAL..DIAL + TICKS).contains(&at),
                "port {port}, answering {answering}: sent after {at:?}"
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn another_port_holds_the_header_until_the_client_speaks_or_the_window_ends() {
    let speaks = Duration::from_millis(50);
    for port in [443, 21] {
        for answering in [false, true] {
            let (at, sent) = Flow::open(port, answering).first_write().await;
            assert_eq!(sent, "header ", "port {port}, answering {answering}");
            assert!(
                (FIRST_BYTES_WINDOW..FIRST_BYTES_WINDOW + TICKS).contains(&at),
                "port {port}, answering {answering}: sent after {at:?}"
            );

            let mut flow = Flow::open(port, answering);
            sleep(speaks).await;
            flow.client.write_all(b"hello").await.unwrap();
            let (at, sent) = flow.first_write().await;
            assert_eq!(sent, "header hello", "port {port}, answering {answering}");
            assert!(
                (speaks..speaks + TICKS).contains(&at),
                "port {port}, answering {answering}: sent after {at:?}"
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_mail_client_that_speaks_during_the_dial_is_sent_once_with_the_header() {
    for answering in [false, true] {
        let mut flow = Flow::open(993, answering);
        sleep(DIAL / 2).await;
        flow.client.write_all(b"hello").await.unwrap();
        let (_, sent) = flow.first_write().await;
        assert_eq!(sent, "header hello", "answering {answering}");
        assert_eq!(flow.everything_sent().await, b"header hello");
    }
}
