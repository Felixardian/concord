use std::io::{self, IoSlice};
use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use concord_common::sync::lock;
use concord_common::waiters::{Ticket, Waiters};
use concord_common::{
    Address, BoxStream, DialCx, DialEnv, HostResolver, Initiator, IpVersion, LookupIps, NodeDialer,
    Outbound, PacketBuf, PacketSession, Stream,
};
use easytier_core::host::dns::{DnsQuery, DnsResolver as _};
use easytier_core::socket::SocketContext;
use easytier_core::socket::tcp::{VirtualTcpListener as _, VirtualTcpSocket as _};
use easytier_core::socket::udp::VirtualUdpSocket as _;
use futures_util::future::LocalBoxFuture;
use futures_util::stream::FuturesUnordered;
use futures_util::{FutureExt as _, StreamExt as _, TryFutureExt as _};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio::runtime::Handle;
use tokio::sync::{Notify, oneshot};
use tokio::time::{Instant, sleep, timeout};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::super::generation::{Generation, outcome};
use super::super::host::Host;
use super::super::sockets::{Listener, Tcp, Udp, VIA_PATHS};
use super::super::underlay::Reach;
use super::{node_def, opts};
use crate::node::Egress;
use crate::testing::Tracked;

const PATIENCE: Duration = Duration::from_secs(5);
const JOINING: Duration = Duration::from_secs(60);

#[derive(Default)]
struct Front {
    entered: Notify,
    dial: Mutex<Option<oneshot::Receiver<BoxStream>>>,
    session: Mutex<Option<Arc<dyn PacketSession>>>,
    associations: AtomicUsize,
}

#[async_trait::async_trait]
impl NodeDialer for Front {
    async fn dial_via(&self, _: &str, _: &DialCx<'_>, _: &Address) -> io::Result<BoxStream> {
        let answer = lock(&self.dial)
            .take()
            .ok_or(io::ErrorKind::ConnectionRefused)?;
        self.entered.notify_one();
        answer
            .await
            .map_err(|_| io::ErrorKind::ConnectionAborted.into())
    }

    async fn associate_via(
        &self,
        _: &str,
        _: &DialCx<'_>,
        _: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        self.associations.fetch_add(1, Ordering::SeqCst);
        lock(&self.session)
            .clone()
            .ok_or_else(|| io::ErrorKind::Unsupported.into())
    }
}

fn reach(front: &Arc<Front>) -> Arc<Reach> {
    let env = crate::testing::test_env_with(front.clone());
    let def = node_def(json!({"dialer-proxy": "front"}));
    Arc::new(Reach::new(Egress::new(&def.name, &def.common), &env, None))
}

fn peer(port: u16) -> SocketAddr {
    SocketAddr::new([192, 0, 2, 7].into(), port)
}

fn udp(front: &Arc<Front>, tracked: &Tracked) -> (Udp, CancellationToken) {
    let over = CancellationToken::new();
    let local = "127.0.0.1:0".parse().unwrap();
    let socket = Udp::bind(reach(front), over.clone(), &tracked.tasks, local).unwrap();
    (socket, over)
}

async fn over(front: &Arc<Front>, stream: BoxStream) -> (Tcp, CancellationToken) {
    let (give, dial) = oneshot::channel();
    assert!(give.send(stream).is_ok());
    *lock(&front.dial) = Some(dial);
    let over = CancellationToken::new();
    let tcp = Tcp::connect(&reach(front), &over, peer(1)).await;
    (tcp.unwrap(), over)
}

/// Polls `waiting` until it has nothing more to do but wait.
async fn waits(mut waiting: Pin<&mut impl Future>) {
    let polled = timeout(Duration::from_millis(50), waiting.as_mut()).await;
    assert!(polled.is_err(), "it did not wait");
}

#[tokio::test]
async fn a_datagram_to_the_joined_network_is_refused_where_it_is_sent() {
    let tracked = Tracked::new();
    let socket = Udp::bind(
        Arc::new(super::reach(json!({}))),
        CancellationToken::new(),
        &tracked.tasks,
        "0.0.0.0:0".parse().unwrap(),
    )
    .unwrap();
    let receiver = crate::testing::test_env()
        .sockets
        .bind_udp_at("127.0.0.1:0".parse().unwrap(), &Default::default())
        .unwrap();
    let free = receiver.local_addr().unwrap();
    let held = SocketAddr::new([127, 0, 0, 2].into(), free.port());
    let refused = socket.send_to(b"x", held).await.unwrap_err();
    assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(socket.send_to(b"x", free).await.unwrap(), 1);
    let received = timeout(PATIENCE, receiver.recv(&mut [0; 4])).await;
    assert_eq!(received.unwrap().unwrap(), 1);
}

#[tokio::test]
async fn a_carrier_that_cannot_open_fails_the_send_that_waited_for_it() {
    let front = Arc::new(Front::default());
    let tracked = Tracked::new();
    let (socket, _over) = udp(&front, &tracked);
    let sent = timeout(PATIENCE, socket.send_to(b"x", peer(1))).await;
    assert!(sent.unwrap().is_err());
    assert_eq!(front.associations.load(Ordering::SeqCst), 1);
}

/// Takes no datagram for port 1 and every other.
#[derive(Default)]
struct Full {
    senders: Waiters,
    broken: AtomicBool,
    ended: AtomicBool,
    reader: Mutex<Option<Waker>>,
}

impl PacketSession for Full {
    fn poll_send_with(
        &self,
        cx: &mut Context<'_>,
        ticket: Option<&mut Ticket>,
        _: &mut PacketBuf,
        to: &Address,
    ) -> Poll<io::Result<()>> {
        if self.broken.load(Ordering::SeqCst) {
            return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
        }
        if to.port() != 1 {
            return Poll::Ready(Ok(()));
        }
        self.senders.register(ticket, cx.waker());
        Poll::Pending
    }

    fn poll_recv(&self, cx: &mut Context<'_>, _: &mut PacketBuf) -> Poll<io::Result<Address>> {
        *lock(&self.reader) = Some(cx.waker().clone());
        if self.ended.load(Ordering::SeqCst) {
            return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
        }
        Poll::Pending
    }
}

fn full(front: &Front) -> Arc<Full> {
    let session = Arc::new(Full::default());
    *lock(&front.session) = Some(session.clone());
    session
}

#[tokio::test]
async fn a_send_waiting_on_a_carrier_that_stops_receiving_fails() {
    let front = Arc::new(Front::default());
    let session = full(&front);
    let tracked = Tracked::new();
    let (socket, _over) = udp(&front, &tracked);
    let mut sending = pin!(socket.send_to(b"x", peer(1)));
    waits(sending.as_mut()).await;

    session.ended.store(true, Ordering::SeqCst);
    if let Some(reader) = lock(&session.reader).take() {
        reader.wake();
    }
    assert!(timeout(PATIENCE, sending).await.unwrap().is_err());
    assert_eq!(front.associations.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_send_to_one_destination_does_not_hold_up_another() {
    let front = Arc::new(Front::default());
    let session = full(&front);
    let tracked = Tracked::new();
    let (socket, _over) = udp(&front, &tracked);
    {
        let mut stuck = pin!(socket.send_to(b"x", peer(1)));
        waits(stuck.as_mut()).await;
        let other = timeout(PATIENCE, socket.send_to(b"x", peer(2))).await;
        assert_eq!(other.unwrap().unwrap(), 1);
        assert!(stuck.as_mut().now_or_never().is_none());
    }
    assert_eq!(
        session.senders.take().len(),
        0,
        "a dropped send still waits"
    );
}

#[tokio::test]
async fn an_evicted_destination_fails_its_waiting_send() {
    let front = Arc::new(Front::default());
    full(&front);
    let tracked = Tracked::new();
    let (socket, _over) = udp(&front, &tracked);
    let mut stuck = pin!(socket.send_to(b"x", peer(1)));
    waits(stuck.as_mut()).await;
    for port in (2..).take(VIA_PATHS) {
        socket.send_to(b"x", peer(port)).await.unwrap();
    }
    assert!(timeout(PATIENCE, stuck).await.unwrap().is_err());
}

#[tokio::test]
async fn a_failed_send_fails_the_others_and_the_next_opens_a_session_anew() {
    let front = Arc::new(Front::default());
    let session = full(&front);
    let tracked = Tracked::new();
    let (socket, _over) = udp(&front, &tracked);
    let mut stuck = pin!(socket.send_to(b"x", peer(1)));
    waits(stuck.as_mut()).await;
    session.broken.store(true, Ordering::SeqCst);
    assert!(socket.send_to(b"x", peer(1)).await.is_err());
    assert!(timeout(PATIENCE, stuck).await.unwrap().is_err());

    full(&front);
    let mut again = pin!(socket.send_to(b"x", peer(1)));
    waits(again.as_mut()).await;
    assert_eq!(front.associations.load(Ordering::SeqCst), 2);
}

/// Records its writes, answers a half-close as told, and says when it is dropped.
#[derive(Default)]
struct Script {
    writes: Mutex<Vec<usize>>,
    half_close: Mutex<Option<io::Result<()>>>,
    dropped: AtomicBool,
}

struct Scripted(Arc<Script>);

impl Drop for Scripted {
    fn drop(&mut self) {
        self.0.dropped.store(true, Ordering::SeqCst);
    }
}

impl AsyncRead for Scripted {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncWrite for Scripted {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        lock(&self.0.writes).push(data.len());
        Poll::Ready(Ok(data.len()))
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        data: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let len = data.iter().map(|part| part.len()).sum();
        lock(&self.0.writes).push(len);
        Poll::Ready(Ok(len))
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        match lock(&self.0.half_close).take() {
            Some(answer) => Poll::Ready(answer),
            None => Poll::Pending,
        }
    }
}

impl Stream for Scripted {}

#[tokio::test]
async fn packets_queued_together_leave_in_one_write() {
    let script = Arc::new(Script::default());
    let stream = Box::new(Scripted(script.clone()));
    let (tcp, _over) = over(&Arc::default(), stream).await;
    let (_reader, mut writer) = tcp.into_split();
    assert!(writer.is_write_vectored());
    let packets = [IoSlice::new(&[0; 1400]); 4];
    assert_eq!(writer.write_vectored(&packets).await.unwrap(), 5600);
    assert_eq!(*lock(&script.writes), [5600]);
}

#[tokio::test]
async fn a_half_close_ends_with_the_transports_answer() {
    let script = Arc::new(Script::default());
    let stream = Box::new(Scripted(script.clone()));
    let (mut tcp, _over) = over(&Arc::default(), stream).await;
    waits(pin!(tcp.shutdown())).await;
    *lock(&script.half_close) = Some(Err(io::ErrorKind::BrokenPipe.into()));
    let refused = tcp.shutdown().await.unwrap_err();
    assert_eq!(refused.kind(), io::ErrorKind::BrokenPipe);
    *lock(&script.half_close) = Some(Ok(()));
    tcp.shutdown().await.unwrap();
}

#[tokio::test]
async fn ending_a_run_fails_every_socket_the_node_still_holds() {
    let aborted = |err: io::Error| assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
    let front = Arc::new(Front::default());
    full(&front);
    let tracked = Tracked::new();
    let script = Arc::new(Script::default());
    let (mut tcp, over) = over(&front, Box::new(Scripted(script.clone()))).await;
    let device = Arc::new(super::reach(json!({})));
    let local = "127.0.0.1:0".parse().unwrap();
    let listener = Listener {
        socket: device.listen(local, false).unwrap(),
        over: over.clone(),
    };
    let direct = Udp::bind(device, over.clone(), &tracked.tasks, local).unwrap();
    let carried = Udp::bind(reach(&front), over.clone(), &tracked.tasks, local).unwrap();
    {
        let (mut one, mut two) = ([0; 8], [0; 8]);
        let mut buf = [0; 8];
        // Polls only what was woken, so a wake that is missing shows.
        let mut waiting: FuturesUnordered<LocalBoxFuture<'_, io::Result<()>>> = [
            tcp.read(&mut buf).map_ok(drop).boxed_local(),
            direct.recv_from(&mut one).map_ok(drop).boxed_local(),
            carried.recv_from(&mut two).map_ok(drop).boxed_local(),
            carried.send_to(b"x", peer(1)).map_ok(drop).boxed_local(),
        ]
        .into_iter()
        .collect();
        waits(pin!(waiting.next())).await;
        let mut accepting = pin!(listener.accept());
        waits(accepting.as_mut()).await;

        over.cancel();
        let woken = async {
            while let Some(ended) = waiting.next().await {
                aborted(ended.unwrap_err());
            }
        };
        timeout(PATIENCE, woken)
            .await
            .expect("a socket still waits");
        waits(accepting).await;
    }
    aborted(tcp.write(b"x").await.unwrap_err());
    assert!(script.dropped.load(Ordering::SeqCst));
    aborted(direct.send_to(b"x", peer(1)).await.unwrap_err());
    assert!(
        tracked.ended_within(PATIENCE).await,
        "a carrier outlived its run"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_accept_loop_that_ignores_errors_can_be_aborted_once_its_run_has_ended() {
    let tracked = Tracked::new();
    let over = CancellationToken::new();
    let listener = Listener {
        socket: super::reach(json!({}))
            .listen("127.0.0.1:0".parse().unwrap(), false)
            .unwrap(),
        over: over.clone(),
    };
    let (turns, let_go) = (
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicBool::new(false)),
    );
    let accepting = tracked.tasks.spawn({
        let (turns, let_go) = (turns.clone(), let_go.clone());
        async move {
            while !let_go.load(Ordering::SeqCst) {
                turns.fetch_add(1, Ordering::SeqCst);
                let _ = listener.accept().await;
            }
        }
    });
    while turns.load(Ordering::SeqCst) == 0 {
        sleep(Duration::from_millis(1)).await;
    }
    over.cancel();
    sleep(Duration::from_millis(50)).await;
    accepting.abort();
    let ended = timeout(PATIENCE, accepting).await;
    // A loop that cannot be aborted would keep the runtime from shutting down.
    let_go.store(true, Ordering::SeqCst);
    let ended = ended.expect("the loop holds its thread");
    assert!(ended.unwrap_err().is_cancelled());
    assert_eq!(turns.load(Ordering::SeqCst), 1);
}

fn started(
    front: &Arc<Front>,
    tracked: &Tracked,
    node: Value,
) -> (
    Arc<Generation>,
    impl Future<Output = Result<Uuid, Arc<str>>> + use<>,
) {
    let egress = Egress::new("lone", &node_def(json!({})).common);
    let spec = super::super::spec(&opts(node), "lone", egress, None, &tracked.ctx());
    Generation::start(reach(front), &spec)
}

fn lone() -> Value {
    json!({
        "name": "lone", "type": "easytier", "network-name": "smoke", "network-secret": "s",
        "peers": ["tcp://127.0.0.1:1"],
    })
}

#[tokio::test]
async fn a_dial_waiting_for_an_address_ends_with_its_run() {
    let tracked = Tracked::new();
    let (node, _up) = started(&Arc::default(), &tracked, lone());
    let env = crate::testing::test_env();
    let cx = DialCx::new(&env, Initiator::Proxy, None);
    let mut waiting = pin!(super::super::addressed(&node, &cx));
    waits(waiting.as_mut()).await;
    node.revoke();
    let err = timeout(PATIENCE, waiting)
        .await
        .expect("the dial outlived its run")
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::AddrNotAvailable);
}

#[tokio::test]
#[allow(
    clippy::disallowed_methods,
    reason = "one half of a loopback connection"
)]
async fn a_dial_pending_when_its_run_ends_leaves_no_connection() {
    let front = Arc::new(Front::default());
    let (give, dial) = oneshot::channel();
    *lock(&front.dial) = Some(dial);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let carried = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (mut far, _) = listener.accept().await.unwrap();

    let reach = reach(&front);
    let over = CancellationToken::new();
    let mut dialing = pin!(Tcp::connect(&reach, &over, peer(1)));
    waits(dialing.as_mut()).await;
    timeout(PATIENCE, front.entered.notified())
        .await
        .expect("the dial never reached the dialer-proxy");

    over.cancel();
    drop(give.send(Box::new(carried)));
    assert!(timeout(PATIENCE, dialing).await.unwrap().is_err());
    let read = timeout(PATIENCE, far.read(&mut [0; 1]))
        .await
        .expect("the connection outlived its run");
    assert!(matches!(read, Ok(0) | Err(_)));
}

fn listening(port: u16) -> Value {
    json!({
        "name": "far", "type": "easytier", "network-name": "smoke", "network-secret": "s",
        "hostname": "far", "ipv4": "10.144.144.1/24", "disable-p2p": true,
        "listeners": [format!("tcp://127.0.0.1:{port}")],
    })
}

fn free_port() -> u16 {
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    free.local_addr().unwrap().port()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stopping_a_node_ends_every_task_it_started() {
    let tracked = Tracked::new();
    let alive = || Handle::current().metrics().num_alive_tasks();
    let before = alive();
    let (node, up) = started(&Arc::default(), &tracked, lone());
    timeout(PATIENCE, up).await.unwrap().unwrap();
    assert!(alive() > before + 2, "the node runs no tasks of its own");

    assert!(node.stop().await);
    assert!(node.is_live(), "the sockets were closed before the stop");
    node.revoke();
    assert!(tracked.ended_within(PATIENCE).await);
    let give_up = Instant::now() + PATIENCE;
    while alive() > before {
        assert!(Instant::now() < give_up, "{} tasks are left", alive());
        sleep(Duration::from_millis(10)).await;
    }
}

/// What a connection's peer says once it is muted is not heard, and when it was closed after that.
#[derive(Default)]
struct Muted {
    muted: AtomicBool,
    closed: Mutex<Option<Instant>>,
}

/// Dials for real.
struct Muting(Arc<Muted>);

struct Mutable(BoxStream, Arc<Muted>);

impl Drop for Mutable {
    fn drop(&mut self) {
        if self.1.muted.load(Ordering::SeqCst) {
            lock(&self.1.closed).get_or_insert_with(Instant::now);
        }
    }
}

#[async_trait::async_trait]
impl NodeDialer for Muting {
    async fn dial_via(&self, _: &str, cx: &DialCx<'_>, to: &Address) -> io::Result<BoxStream> {
        let Address::Socket(to) = to else {
            return Err(io::ErrorKind::Unsupported.into());
        };
        let opts = Default::default();
        let io = cx.env.sockets.connect_endpoint(*to, &opts).await?;
        Ok(Box::new(Mutable(io, self.0.clone())))
    }

    async fn associate_via(
        &self,
        _: &str,
        _: &DialCx<'_>,
        _: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

impl AsyncRead for Mutable {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.1.muted.load(Ordering::SeqCst) {
            return Poll::Pending;
        }
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for Mutable {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl Stream for Mutable {}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_closed_node_waits_for_its_peers_word_before_its_sockets_close() {
    let port = free_port();
    let tracked = Tracked::new();
    let env = crate::testing::test_env();
    let ctx = tracked.ctx();
    ctx.underlay.bind(&env);
    let build = |node: Value, ctx| -> Arc<dyn Outbound> {
        let def = node_def(node);
        crate::build_outbound(&def, ctx).unwrap()
    };
    let far = build(listening(port), &ctx);
    let link = Arc::new(Muted::default());
    let near_env = crate::testing::test_env_with(Arc::new(Muting(link.clone())));
    let near_ctx = tracked.ctx();
    near_ctx.underlay.bind(&near_env);
    let near = build(
        json!({"dialer-proxy": "front", "peers": [format!("tcp://127.0.0.1:{port}")]}),
        &near_ctx,
    );
    let cx = DialCx::new(&env, Initiator::Proxy, None);
    far.resolve_udp(&cx, "far").await.unwrap().unwrap();
    let near_cx = DialCx::new(&near_env, Initiator::Proxy, None);
    let give_up = Instant::now() + JOINING;
    while near
        .resolve_udp(&near_cx, "far.et.net")
        .await
        .unwrap()
        .is_err()
    {
        assert!(Instant::now() < give_up, "the node never joined");
        sleep(Duration::from_millis(100)).await;
    }
    link.muted.store(true, Ordering::SeqCst);
    let left = Instant::now();
    drop(near);
    // easytier-core gives a peer one second to acknowledge that the node withdrew its routes.
    let give_up = left + PATIENCE;
    while lock(&link.closed).is_none() {
        assert!(Instant::now() < give_up, "the connection outlived its node");
        sleep(Duration::from_millis(10)).await;
    }
    let waited = lock(&link.closed).unwrap() - left;
    assert!(waited > Duration::from_millis(500), "cut after {waited:?}");
    drop(far);
    assert!(tracked.ended_within(Duration::from_secs(20)).await);
}

#[tokio::test]
async fn a_panic_as_the_instance_is_built_ends_the_run() {
    let ended = outcome(async { panic!("inside") }).await;
    let ended: Result<(), Arc<str>> = ended;
    assert_eq!(ended, Err("the EasyTier instance panicked".into()));
}

struct Unanswered;

#[async_trait::async_trait]
impl HostResolver for Unanswered {
    async fn lookup(&self, _: &str, _: IpVersion, _: Initiator) -> io::Result<LookupIps> {
        std::future::pending().await
    }
}

#[tokio::test]
async fn a_name_being_looked_up_when_its_run_ends_fails() {
    let tracked = Tracked::new();
    let env = DialEnv {
        resolver: Arc::new(Unanswered),
        ..crate::testing::test_env()
    };
    let def = node_def(json!({}));
    let over = CancellationToken::new();
    let host = Host {
        reach: Arc::new(Reach::new(Egress::new(&def.name, &def.common), &env, None)),
        over: over.clone(),
        tasks: tracked.tasks.clone(),
    };
    let query = DnsQuery::new("peer.example", SocketContext::default());
    let mut asking: FuturesUnordered<_> = [host.resolve(query)].into_iter().collect();
    waits(pin!(asking.next())).await;
    over.cancel();
    let answered = timeout(PATIENCE, asking.next()).await;
    let err = answered.expect("the lookup outlived its run").unwrap();
    let err = err.unwrap_err().downcast::<io::Error>().unwrap();
    assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
}
