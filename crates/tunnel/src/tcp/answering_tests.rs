use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use concord_common::packet::PacketSession;
use concord_common::sync::lock;
use concord_common::{
    Address, Answer, AnswerGate, BoxStream, DialCx, FlowHandler as _, FlowMeta, InboundInfo,
    InboundKind, IpVersion, Network, NullSink, Outbound, OutboundInfo, OutboundKind, Special,
    Stream,
};
use concord_net::LoopbackGuard;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::Notify;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use crate::runtime::Tunnel;
use crate::table::ConnTable;
use crate::udp::tests::lifecycle::test_runtime;

const WITHIN: Duration = Duration::from_secs(5);

/// A DIRECT node whose dial waits for `open`, then fails with `fail` or hands out a pipe.
pub(super) struct Held {
    info: OutboundInfo,
    pub(super) entered: Notify,
    pub(super) open: Notify,
    fail: Option<io::ErrorKind>,
    pub(super) far: Mutex<Option<DuplexStream>>,
}

impl Held {
    pub(super) fn arc(fail: Option<io::ErrorKind>) -> Arc<Self> {
        Arc::new(Held {
            info: OutboundInfo {
                name: Arc::from("DIRECT"),
                kind: OutboundKind::Direct,
                addr: Arc::from(""),
                udp: false,
                provider: None,
                ip_version: IpVersion::Dual,
            },
            entered: Notify::new(),
            open: Notify::new(),
            fail,
            far: Mutex::new(None),
        })
    }
}

#[async_trait::async_trait]
impl Outbound for Held {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    async fn connect(&self, _cx: &DialCx<'_>, _dst: &Address) -> io::Result<BoxStream> {
        self.entered.notify_one();
        self.open.notified().await;
        if let Some(kind) = self.fail {
            return Err(io::Error::new(kind, "held"));
        }
        let (near, far) = tokio::io::duplex(64);
        *lock(&self.far) = Some(far);
        Ok(Box::new(near))
    }

    async fn associate(
        &self,
        _cx: &DialCx<'_>,
        _hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// Ends the flow it is dialed for and connects, all in one poll, as when another thread closes the
/// connections while the dial completes.
struct EndsItsFlow {
    info: OutboundInfo,
    end: Box<dyn Fn() + Send + Sync>,
}

#[async_trait::async_trait]
impl Outbound for EndsItsFlow {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    async fn connect(&self, _cx: &DialCx<'_>, _dst: &Address) -> io::Result<BoxStream> {
        (self.end)();
        Ok(Box::new(tokio::io::duplex(64).0))
    }

    async fn associate(
        &self,
        _cx: &DialCx<'_>,
        _hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// The client's stream, noting each read and flush the tunnel makes on it while the client may be
/// answered.
struct Watched {
    inner: DuplexStream,
    seen: Arc<Mutex<Vec<&'static str>>>,
    refused: Arc<Refused>,
}

impl Watched {
    fn note(&self, what: &'static str) -> io::Result<()> {
        let mut noted = Err(io::ErrorKind::ConnectionAborted.into());
        let gate = self.refused.gate.get().expect("no gate");
        gate(&mut || {
            lock(&self.seen).push(what);
            noted = Ok(());
        });
        noted
    }
}

impl AsyncRead for Watched {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.note("read")?;
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Watched {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.note("flush")?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        lock(&this.seen).push("shutdown");
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl Stream for Watched {
    concord_common::stream_policy!(default: all);
}

#[derive(Default)]
struct Refused {
    kind: Mutex<Option<io::ErrorKind>>,
    done: Notify,
    gate: OnceLock<AnswerGate>,
}

struct Recorder(Arc<Refused>);

impl Answer for Recorder {
    fn refuse(&self, err: &io::Error) {
        *lock(&self.0.kind) = Some(err.kind());
        self.0.done.notify_one();
    }

    fn answer_through(&self, gate: AnswerGate) {
        assert!(self.0.gate.set(gate).is_ok());
    }
}

struct Flow<O> {
    tunnel: Tunnel,
    held: Arc<O>,
    client: DuplexStream,
    seen: Arc<Mutex<Vec<&'static str>>>,
    refused: Arc<Refused>,
}

fn table() -> Arc<ConnTable> {
    ConnTable::new(Arc::new(NullSink), crate::test_tasks())
}

fn answering(fail: Option<io::ErrorKind>) -> Flow<Held> {
    answering_through(Held::arc(fail), table(), CancellationToken::new())
}

fn answering_through<O: Outbound + 'static>(
    held: Arc<O>,
    table: Arc<ConnTable>,
    scope: CancellationToken,
) -> Flow<O> {
    let tunnel =
        Tunnel::with_udp_flows(table, LoopbackGuard::new(false), crate::test_tasks(), None);
    let _runtime = test_runtime(&tunnel, tunnel.inner(), held.clone());
    let mut inbound = InboundInfo::new(InboundKind::Socks5);
    inbound.special = Some(Arc::new(Special {
        proxy: Some(Arc::from("DIRECT")),
        rules: None,
    }));
    let meta = FlowMeta {
        dscp: 0,
        network: Network::Tcp,
        inbound,
        src: std::net::SocketAddr::from(([127, 0, 0, 1], 40000)),
        dst: Address::new("192.0.2.1", 80),
    };
    let (client, far) = tokio::io::duplex(64);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let refused = Arc::new(Refused::default());
    let stream = Watched {
        inner: far,
        seen: seen.clone(),
        refused: refused.clone(),
    };
    tunnel.handle_tcp_answering(
        meta,
        Box::new(stream),
        Box::new(Recorder(refused.clone())),
        scope,
    );
    Flow {
        tunnel,
        held,
        client,
        seen,
        refused,
    }
}

#[tokio::test]
async fn an_answering_flow_is_not_read_while_it_dials_and_is_flushed_once_connected() {
    let mut flow = answering(None);
    flow.client.write_all(b"early").await.unwrap();
    timeout(WITHIN, flow.held.entered.notified()).await.unwrap();
    tokio::time::sleep(super::FIRST_BYTES_WINDOW * 2).await;
    assert!(lock(&flow.seen).is_empty(), "{:?}", lock(&flow.seen));

    flow.held.open.notify_one();
    let mut far = timeout(WITHIN, async {
        loop {
            if let Some(far) = lock(&flow.held.far).take() {
                return far;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let mut early = [0; 5];
    timeout(WITHIN, far.read_exact(&mut early))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&early, b"early");
    assert_eq!(lock(&flow.seen).first(), Some(&"flush"));
    assert!(lock(&flow.refused.kind).is_none());
    drop(flow.tunnel);
}

#[tokio::test]
async fn close_all_prevents_a_ready_dial_from_answering_the_client() {
    let mut flow = answering(None);
    timeout(WITHIN, flow.held.entered.notified()).await.unwrap();

    // On this single-thread runtime both are ready before the dial is polled again.
    flow.tunnel.table().close_all();
    flow.held.open.notify_one();

    let mut byte = [0];
    let n = timeout(WITHIN, flow.client.read(&mut byte))
        .await
        .expect("the cancelled client stayed open")
        .unwrap();
    assert_eq!(n, 0);
    assert!(lock(&flow.seen).is_empty(), "{:?}", lock(&flow.seen));
}

#[tokio::test]
async fn a_flow_ended_in_the_poll_that_connects_it_is_not_answered() {
    let (closed, scope) = (table(), CancellationToken::new());
    let ends: [Box<dyn Fn() + Send + Sync>; 2] = [
        Box::new({
            let closed = closed.clone();
            move || closed.close_all()
        }),
        Box::new({
            let scope = scope.clone();
            move || scope.cancel()
        }),
    ];
    for end in ends {
        let info = Held::arc(None).info.clone();
        let node = Arc::new(EndsItsFlow { info, end });
        let mut flow = answering_through(node, closed.clone(), scope.clone());
        let mut rest = Vec::new();
        timeout(WITHIN, flow.client.read_to_end(&mut rest))
            .await
            .expect("the ended client stayed open")
            .unwrap();
        assert!(lock(&flow.seen).is_empty(), "{:?}", lock(&flow.seen));
        assert_eq!(flow.tunnel.table().len(), 0);
    }
}

#[test]
fn close_all_waits_for_an_answer_under_way_and_allows_none_after() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let _entered = runtime.enter();
    let table = table();
    let closing = table.closing();
    let (closed, returned) = std::sync::mpsc::channel();
    table.unless_closed(&closing, || {
        let table = table.clone();
        std::thread::spawn(move || {
            table.close_all();
            closed.send(()).unwrap();
        });
        let early = returned.recv_timeout(Duration::from_millis(200));
        assert!(early.is_err(), "close_all returned mid-answer");
    });
    returned.recv_timeout(WITHIN).unwrap();
    table.unless_closed(&closing, || panic!("answered after close_all"));
}

#[tokio::test]
async fn an_answering_flow_that_cannot_connect_is_refused_with_the_dial_error_and_shut_down() {
    let mut flow = answering(Some(io::ErrorKind::ConnectionRefused));
    flow.held.open.notify_one();
    timeout(WITHIN, flow.refused.done.notified()).await.unwrap();
    assert_eq!(
        *lock(&flow.refused.kind),
        Some(io::ErrorKind::ConnectionRefused)
    );
    let mut rest = Vec::new();
    timeout(WITHIN, flow.client.read_to_end(&mut rest))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(*lock(&flow.seen), ["shutdown"]);
    drop(flow.tunnel);
}
