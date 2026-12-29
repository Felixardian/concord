#![allow(
    clippy::disallowed_methods,
    reason = "connections to loopback DNS servers for tests"
)]

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;

use concord_common::sync::lock;
use concord_common::waiters::Ticket;
use concord_common::{Address, BoxStream, Initiator, PacketBuf, PacketSession};
use concord_config::hosts::HostsConfig;
use hickory_proto::op::Message;
use hickory_proto::rr::RecordType;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::shared_dial::serve_https;
use super::support::*;
use crate::client::ClientRef;
use crate::dialer::Cx;
use crate::resolver::DNS_TIMEOUT;
use crate::{Resolver, UpstreamDialer, UpstreamLookup, UpstreamTunnel, msg};

/// Many queries at once on one connection.
const SHARED: [&str; 3] = ["h2", "h3", "doq"];
/// One query at a time, with the other connections idle.
const SOLO: [&str; 2] = ["h1", "dot"];
const LISTEN: &str = "127.0.0.1:5399";

/// What a server sends over one connection. Muted, it waits and nothing is lost.
struct Link {
    open: AtomicBool,
    waiting: Mutex<Vec<Waker>>,
}

impl Link {
    fn poll_open(&self, cx: &mut Context<'_>) -> Poll<()> {
        let mut waiting = lock(&self.waiting);
        if self.open.load(Ordering::SeqCst) {
            return Poll::Ready(());
        }
        waiting.push(cx.waker().clone());
        Poll::Pending
    }

    fn set(&self, open: bool) {
        let mut waiting = lock(&self.waiting);
        self.open.store(open, Ordering::SeqCst);
        waiting.drain(..).for_each(Waker::wake);
    }
}

/// `node`, over which every connection is a [`Link`] of its own.
struct Path {
    server: OnceLock<SocketAddr>,
    udp: Arc<UdpDialer>,
    links: Mutex<Vec<Arc<Link>>>,
    new_are_open: AtomicBool,
}

impl Path {
    fn link(&self) -> Arc<Link> {
        let link = Arc::new(Link {
            open: AtomicBool::new(self.new_are_open.load(Ordering::SeqCst)),
            waiting: Mutex::default(),
        });
        lock(&self.links).push(link.clone());
        link
    }

    fn dials(&self) -> usize {
        lock(&self.links).len()
    }

    fn set_all(&self, open: bool) {
        lock(&self.links).iter().for_each(|link| link.set(open));
    }
}

impl UpstreamTunnel for Path {
    fn begin(self: Arc<Self>) -> Arc<dyn UpstreamDialer> {
        self
    }
}

#[async_trait::async_trait]
impl UpstreamDialer for Path {
    fn knows(&self, via: &str) -> bool {
        via == "node"
    }

    async fn connect(
        &self,
        _via: &str,
        _target: &Address,
        _lookup: &dyn UpstreamLookup,
    ) -> io::Result<BoxStream> {
        let link = self.link();
        let (mut down, mut up) = TcpStream::connect(self.server.get().unwrap())
            .await?
            .into_split();
        let (near, far) = tokio::io::duplex(64 * 1024);
        let (mut asked, mut answered) = tokio::io::split(far);
        tokio::spawn(async move {
            let _ = tokio::io::copy(&mut asked, &mut up).await;
        });
        tokio::spawn(async move {
            let mut buf = [0; 4096];
            while let Ok(n @ 1..) = down.read(&mut buf).await {
                std::future::poll_fn(|cx| link.poll_open(cx)).await;
                if answered.write_all(&buf[..n]).await.is_err() {
                    return;
                }
            }
        });
        Ok(Box::new(near))
    }

    async fn bind_udp(&self, via: &str, target: &Address) -> io::Result<Arc<dyn PacketSession>> {
        let link = self.link();
        let session = UpstreamDialer::bind_udp(&*self.udp, via, target).await?;
        Ok(Arc::new(Muted { session, link }))
    }
}

struct Muted {
    session: Arc<dyn PacketSession>,
    link: Arc<Link>,
}

impl PacketSession for Muted {
    fn poll_send_with(
        &self,
        cx: &mut Context<'_>,
        ticket: Option<&mut Ticket>,
        pkt: &mut PacketBuf,
        dst: &Address,
    ) -> Poll<io::Result<()>> {
        self.session.poll_send_with(cx, ticket, pkt, dst)
    }

    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut PacketBuf) -> Poll<io::Result<Address>> {
        ready!(self.link.poll_open(cx));
        self.session.poll_recv(cx, buf)
    }

    fn headroom(&self) -> usize {
        self.session.headroom()
    }
}

struct Rig {
    client: ClientRef,
    path: Arc<Path>,
    asked: Arc<AtomicUsize>,
    _resolver: Arc<Resolver>,
}

/// Asks an upstream whose connections all go silent once it is asked for a name in `stuck`.
async fn rig(protocol: &str) -> Rig {
    rig_asked_as(protocol, None).await
}

/// With `listen`, through the lookups a joined network makes for itself, whose server is
/// `dns.listen`.
async fn rig_asked_as(protocol: &str, listen: Option<&str>) -> Rig {
    let path = Arc::new(Path {
        server: OnceLock::new(),
        udp: UdpDialer::new(&["node"]),
        links: Mutex::default(),
        new_are_open: AtomicBool::new(true),
    });
    let asked = Arc::new(AtomicUsize::new(0));
    let handler: Handler = Arc::new({
        let (path, asked) = (path.clone(), asked.clone());
        let answer = answer_with(Ipv4Addr::new(10, 0, 3, 1));
        move |req| {
            asked.fetch_add(1, Ordering::SeqCst);
            if msg::msg_domain(req).ends_with("stuck") {
                path.set_all(false);
            }
            answer(req)
        }
    });
    let addr = match protocol {
        "h1" => serve_https(false, handler).await,
        "h2" => serve_https(true, handler).await,
        "h3" => serve_h3(handler).await.addr,
        "doq" => serve_quic(handler).await.addr,
        "dot" => serve_tls(handler).await.addr,
        _ => panic!("unknown protocol"),
    };
    path.server.set(addr).unwrap();
    let url = match protocol {
        "h1" | "h2" => format!("https://{addr}/dns-query"),
        "h3" => format!("https://{addr}/dns-query#h3=true"),
        "doq" => format!("quic://{addr}"),
        _ => format!("tls://{addr}"),
    };
    let joint = if url.contains('#') { '&' } else { '#' };
    let upstream = format!("{url}{joint}node&skip-cert-verify=true");
    let mut deps = deps(&Arc::new(Sink::default()));
    deps.dialer = Arc::downgrade(&path) as Weak<dyn UpstreamTunnel>;
    let hosts = HostsConfig::default();
    let (resolver, asked_at) = match listen {
        None => {
            let resolver = Resolver::new(&config(&[upstream]), &hosts, deps).unwrap();
            (resolver, url)
        }
        Some(listen) => {
            let at = format!("udp://{listen}");
            let mut config = super::fake_ip_config(upstream);
            config.proxy_server_nameserver = vec![up(&at)];
            let bound = listen.parse().unwrap();
            let bound: crate::dialer::BoundListener = Arc::new(move || Some(bound));
            deps.own_dialer = Arc::downgrade(&path) as Weak<dyn UpstreamTunnel>;
            deps.mesh = Some(super::mesh::Tailnet::running());
            let resolver = Resolver::replacing(&config, &hosts, deps, None, Some(bound)).unwrap();
            (resolver.own.clone().unwrap(), at)
        }
    };
    let at = asked_at.split('#').next().unwrap();
    let client = resolver.clients.iter().find(|c| c.address() == at).unwrap();
    Rig {
        client: client.clone(),
        path,
        asked,
        _resolver: resolver,
    }
}

impl Rig {
    fn ask(&self, name: &str, within: Duration) -> JoinHandle<io::Result<Message>> {
        let client = self.client.clone();
        let query = msg::build_query(name, RecordType::A).unwrap();
        let cx = Cx {
            initiator: Initiator::App,
            deadline: Instant::now() + within,
        };
        tokio::spawn(async move { client.exchange(&query, cx).await })
    }

    /// Asks and waits until the server has read the query.
    async fn stuck(&self, name: &str, within: Duration) -> JoinHandle<io::Result<Message>> {
        let before = self.asked.load(Ordering::SeqCst);
        let query = self.ask(name, within);
        until(|| self.asked.load(Ordering::SeqCst) > before).await;
        query
    }

    async fn answers(&self, name: &str) {
        let reply = self.ask(name, DNS_TIMEOUT).await.unwrap();
        assert!(reply.is_ok(), "{name}: {reply:?}");
    }

    async fn warm(&self, connections: usize) {
        let warm = (0..connections).map(|_| self.answers("warm.test"));
        futures_util::future::join_all(warm).await;
        assert_eq!(self.path.dials(), connections);
    }
}

async fn until(done: impl Fn() -> bool) {
    tokio::time::timeout(Duration::from_secs(20), async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the server was not asked");
}

pub(super) async fn pass(time: Duration) {
    tokio::time::pause();
    tokio::time::advance(time).await;
    tokio::time::resume();
}

async fn timed_out(query: JoinHandle<io::Result<Message>>) {
    let err = query.await.unwrap().unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
}

#[tokio::test]
async fn a_timeout_moves_the_next_query_and_leaves_the_others_their_connection() {
    for protocol in SHARED {
        let rig = rig(protocol).await;
        rig.warm(1).await;
        let slow = rig.stuck("slow.stuck", DNS_TIMEOUT * 4).await;
        let lost = rig.stuck("lost.stuck", DNS_TIMEOUT).await;
        pass(DNS_TIMEOUT).await;
        timed_out(lost).await;
        rig.answers("next.test").await;
        assert_eq!(rig.path.dials(), 2, "{protocol}");
        rig.path.set_all(true);
        let slow = slow.await.unwrap();
        assert!(slow.is_ok(), "{protocol}: {slow:?}");
        assert_eq!(rig.path.dials(), 2, "{protocol}");
    }
}

#[tokio::test]
async fn a_timeout_clears_the_connections_left_idle_beside_it() {
    for protocol in SOLO {
        let rig = rig(protocol).await;
        rig.warm(2).await;
        let lost = rig.stuck("lost.stuck", DNS_TIMEOUT).await;
        pass(DNS_TIMEOUT).await;
        timed_out(lost).await;
        rig.answers("next.test").await;
        assert_eq!(rig.path.dials(), 3, "{protocol}");
    }
}

#[tokio::test]
async fn a_late_timeout_spares_the_connection_that_answered_since() {
    for protocol in SHARED.into_iter().chain(SOLO) {
        let rig = rig(protocol).await;
        rig.warm(1).await;
        let late = rig.stuck("late.stuck", DNS_TIMEOUT * 2).await;
        if SHARED.contains(&protocol) {
            let lost = rig.stuck("lost.stuck", DNS_TIMEOUT).await;
            pass(DNS_TIMEOUT).await;
            timed_out(lost).await;
        }
        rig.answers("next.test").await;
        assert_eq!(rig.path.dials(), 2, "{protocol}");
        pass(DNS_TIMEOUT * 2).await;
        timed_out(late).await;
        rig.answers("again.test").await;
        assert_eq!(rig.path.dials(), 2, "{protocol}");
    }
}

#[tokio::test]
async fn a_query_dropped_before_its_deadline_evicts_nothing() {
    for protocol in SHARED.into_iter().chain(SOLO) {
        let rig = rig(protocol).await;
        let connections = if SHARED.contains(&protocol) { 1 } else { 2 };
        rig.warm(connections).await;
        let lost = rig.stuck("lost.stuck", DNS_TIMEOUT).await;
        lost.abort();
        assert!(lost.await.unwrap_err().is_cancelled());
        rig.path.set_all(true);
        rig.answers("next.test").await;
        assert_eq!(rig.path.dials(), connections, "{protocol}");
    }
}

#[tokio::test]
async fn a_connection_that_took_most_of_the_deadline_to_dial_is_dialed_again() {
    for protocol in SHARED.into_iter().chain(SOLO) {
        let rig = rig(protocol).await;
        rig.path.new_are_open.store(false, Ordering::SeqCst);
        let lost = rig.ask("lost.stuck", DNS_TIMEOUT);
        until(|| rig.path.dials() == 1).await;
        pass(DNS_TIMEOUT / 2).await;
        rig.path.new_are_open.store(true, Ordering::SeqCst);
        rig.path.set_all(true);
        until(|| rig.asked.load(Ordering::SeqCst) == 1).await;
        pass(DNS_TIMEOUT / 2).await;
        timed_out(lost).await;
        rig.answers("next.test").await;
        assert_eq!(rig.path.dials(), 2, "{protocol}");
    }
}

#[tokio::test]
async fn a_timeout_behind_the_resolvers_own_listener_evicts_too() {
    for protocol in ["doq", "dot"] {
        let rig = rig_asked_as(protocol, Some(LISTEN)).await;
        rig.warm(1).await;
        let lost = rig.stuck("lost.stuck", DNS_TIMEOUT).await;
        pass(DNS_TIMEOUT).await;
        timed_out(lost).await;
        rig.answers("next.test").await;
        assert_eq!(rig.path.dials(), 2, "{protocol}");
    }
}
