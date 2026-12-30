#![allow(
    clippy::disallowed_methods,
    reason = "the harness talks to loopback listeners and sockets directly"
)]

//! What the connections of a node do once nothing refers to it, against Concord's own servers.

use std::collections::BTreeMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use concord_common::packet::{PacketBuf, recv_packet, send_packet};
use concord_common::{
    Address, BoxStream, CoreEvent, CoreOptions, DialCx, DialEnv, EventSink, HostResolver,
    Initiator, IpVersion, LookupIps, NodeDialer, Outbound, PacketSession, SockOpts,
};
use concord_config::{Capabilities, ProxyParse, parse_proxy};
use concord_engine::{Engine, EngineConfig, SetupRequest};
use concord_net::Sockets;
use concord_platform::NativePlatform;
use concord_proxy::{BuildCtx, build_outbound};
use concord_test_support::{eventually, port_to_bind_later, tcp_echo, udp_echo};
use concord_tls::TrustStore;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
const TAIL: usize = 512 * 1024;
/// Long enough for a close to show on loopback.
const SETTLE: Duration = Duration::from_millis(200);

struct Quiet;

impl EventSink for Quiet {
    fn enabled(&self) -> bool {
        false
    }

    fn publish(&self, _: CoreEvent) {}
}

struct Loopback;

#[async_trait]
impl HostResolver for Loopback {
    async fn lookup(&self, _: &str, _: IpVersion, _: Initiator) -> io::Result<LookupIps> {
        let mut found = LookupIps::default();
        found.v4.push(Ipv4Addr::LOCALHOST.into());
        Ok(found)
    }
}

#[async_trait]
impl NodeDialer for Loopback {
    async fn dial_via(&self, _: &str, _: &DialCx<'_>, _: &Address) -> io::Result<BoxStream> {
        Err(io::ErrorKind::Unsupported.into())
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

/// A relay to a server that counts the connections its client has open.
#[derive(Clone, Default)]
struct Front {
    dials: Arc<AtomicUsize>,
    open: Arc<AtomicUsize>,
}

impl Front {
    async fn before(&self, server: u16) -> u16 {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let front = self.clone();
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                front.dials.fetch_add(1, Ordering::SeqCst);
                front.open.fetch_add(1, Ordering::SeqCst);
                let open = front.open.clone();
                tokio::spawn(async move {
                    if let Ok(server) = TcpStream::connect((Ipv4Addr::LOCALHOST, server)).await {
                        let (mut from_client, mut to_client) = client.into_split();
                        let (mut from_server, mut to_server) = server.into_split();
                        let down = tokio::spawn(async move {
                            let _ = tokio::io::copy(&mut from_server, &mut to_client).await;
                        });
                        let _ = tokio::io::copy(&mut from_client, &mut to_server).await;
                        let _ = to_server.shutdown().await;
                        let _ = tokio::time::timeout(Duration::from_secs(5), down).await;
                    }
                    open.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        port
    }

    fn open(&self) -> usize {
        self.open.load(Ordering::SeqCst)
    }

    async fn closed(&self, when: &str) {
        assert!(eventually(|| self.open() == 0).await, "{when}: still open");
    }

    async fn stays(&self, when: &str) {
        tokio::time::sleep(SETTLE).await;
        assert!(self.open() > 0, "{when}: closed");
    }
}

/// Tells how many bytes each connection carried.
async fn sink() -> (SocketAddr, mpsc::UnboundedReceiver<usize>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (counted, counts) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut read = Vec::new();
            let _ = stream.read_to_end(&mut read).await;
            let _ = counted.send(read.len());
        }
    });
    (addr, counts)
}

async fn open(node: &dyn Outbound, env: &DialEnv, target: SocketAddr) -> BoxStream {
    let cx = DialCx::new(env, Initiator::Other, None);
    node.connect(&cx, &Address::Socket(target)).await.unwrap()
}

async fn echo(stream: &mut BoxStream) {
    stream.write_all(b"ping").await.unwrap();
    stream.flush().await.unwrap();
    let mut back = [0; 4];
    stream.read_exact(&mut back).await.unwrap();
    assert_eq!(&back, b"ping");
}

async fn serve(home: &std::path::Path, listener: &str) -> (Arc<Engine>, u16) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    std::fs::write(home.join("server.crt"), cert.cert.pem()).unwrap();
    std::fs::write(home.join("server.key"), cert.signing_key.serialize_pem()).unwrap();
    let (mixed, port) = (port_to_bind_later(), port_to_bind_later());
    let config = format!(
        "mixed-port: {mixed}\nlisteners:\n  - {{name: in, listen: 127.0.0.1, port: {port}, {listener}}}\nrules:\n  - MATCH,DIRECT\n"
    );
    (run(home, &config).await, port)
}

async fn run(home: &std::path::Path, config: &str) -> Arc<Engine> {
    std::fs::write(home.join("config.yaml"), config).unwrap();
    let engine = Engine::new(EngineConfig {
        sink: Arc::new(Quiet),
        host: concord_engine::HostProfile {
            loopback_guard: false,
            ..concord_engine::HostProfile::native()
        },
        platform: Arc::new(NativePlatform::new()),
    });
    engine.init_async(home.to_str().unwrap(), 0).await.unwrap();
    let request = SetupRequest {
        source: concord_engine::ProfileSource::Working,
        selected: BTreeMap::new(),
        options: CoreOptions::default(),
    };
    engine.host_setup(request).await.unwrap();
    engine.start_listeners().await;
    engine
}

async fn build(
    home: &std::path::Path,
    front: &Front,
    port: u16,
    mut node: Value,
) -> Arc<dyn Outbound> {
    node["name"] = "node".into();
    node["server"] = "127.0.0.1".into();
    node["port"] = front.before(port).await.into();
    let ProxyParse::Ok(def) =
        parse_proxy(node.as_object().unwrap(), &Capabilities::full()).unwrap()
    else {
        panic!("{node} was skipped")
    };
    let pem = std::fs::read(home.join("server.crt")).unwrap();
    let tasks = concord_common::Tasks::current(Default::default(), Default::default());
    let ctx = BuildCtx::new(TrustStore::new(&pem, Vec::new()), tasks);
    build_outbound(&def, &ctx).unwrap()
}

fn dial_env() -> DialEnv {
    DialEnv {
        sockets: Arc::new(Sockets::new(Arc::new(NativePlatform::new()))),
        resolver: Arc::new(Loopback),
        nodes: Arc::new(Loopback),
        events: Arc::new(concord_common::NullSink),
        sock_opts: SockOpts::default(),
        tcp_concurrent: false,
        ipv6: true,
        mesh: None,
    }
}

async fn lets_go(listener: &str, node: Value) {
    let home = tempfile::tempdir().unwrap();
    let (_engine, port) = serve(home.path(), listener).await;
    let front = Front::default();
    let node = build(home.path(), &front, port, node).await;
    let env = dial_env();
    let target = tcp_echo().await;
    let idle = node.idle().expect("the node keeps connections");

    echo(&mut open(&*node, &env, target).await).await;
    front.stays("a node in use").await;
    idle.keep(false);
    front.closed("switched away while idle").await;

    let mut stream = open(&*node, &env, target).await;
    echo(&mut stream).await;
    front.stays("a stream is open").await;
    echo(&mut stream).await;
    drop(stream);
    front.closed("the last stream ended").await;

    let mut stream = open(&*node, &env, target).await;
    echo(&mut stream).await;
    let held = idle.hold().expect("a connection is open");
    drop(stream);
    front.stays("a delay test holds it").await;
    drop(held);
    front.closed("the delay test ended").await;

    let (counter, mut counts) = sink().await;
    let mut stream = open(&*node, &env, counter).await;
    stream.write_all(&vec![7; TAIL]).await.unwrap();
    stream.shutdown().await.unwrap();
    drop(stream);
    let counted = tokio::time::timeout(Duration::from_secs(10), counts.recv()).await;
    assert_eq!(counted.expect("the upload never ended"), Some(TAIL));
    front.closed("the upload ended").await;

    let mut stream = open(&*node, &env, target).await;
    echo(&mut stream).await;
    idle.keep(true);
    drop(stream);
    front.stays("switched back").await;
    node.reset_sessions();
    front.closed("the network changed").await;
}

fn tls_listener(rest: &str) -> String {
    format!("certificate: server.crt, private-key: server.key, {rest}")
}

fn trojan(extra: Value) -> Value {
    let mut node =
        json!({"type": "trojan", "password": "pw", "sni": "localhost", "skip-cert-verify": true});
    for (key, value) in extra.as_object().unwrap() {
        node[key] = value.clone();
    }
    node
}

async fn lets_go_over_sing_mux(protocol: &str) {
    lets_go(
        &tls_listener("type: trojan, users: [{password: pw}]"),
        trojan(json!({"smux": {"enabled": true, "protocol": protocol}})),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn smux_lets_go_when_idle() {
    lets_go_over_sing_mux("smux").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn yamux_lets_go_when_idle() {
    lets_go_over_sing_mux("yamux").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2mux_lets_go_when_idle() {
    lets_go_over_sing_mux("h2mux").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_lets_go_when_idle() {
    lets_go(
        &tls_listener("type: trojan, grpc-service-name: tg, users: [{password: pw}]"),
        trojan(json!({"network": "grpc", "grpc-opts": {"grpc-service-name": "tg"}})),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn xhttp_lets_go_when_idle() {
    let reuse = json!({"max-concurrency": "8"});
    lets_go(
        &tls_listener(&format!(
            "type: vless, users: [{{uuid: {UUID}}}], xhttp-config: {{path: /xh, host: localhost, mode: packet-up}}"
        )),
        json!({"type": "vless", "uuid": UUID, "tls": true, "servername": "localhost",
            "skip-cert-verify": true, "network": "xhttp",
            "xhttp-opts": {"path": "/xh", "host": "localhost", "mode": "packet-up", "reuse-settings": reuse}}),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trusttunnel_lets_go_when_idle() {
    lets_go(
        &tls_listener("type: trusttunnel, users: [{username: alice, password: pw}]"),
        json!({"type": "trusttunnel", "username": "alice", "password": "pw", "sni": "localhost",
            "skip-cert-verify": true}),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn naive_lets_go_when_idle() {
    lets_go(
        &tls_listener("type: naive, users: [{username: alice, password: pw}]"),
        json!({"type": "naive", "username": "alice", "password": "pw", "sni": "localhost"}),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn anytls_lets_go_when_idle() {
    lets_go(
        &tls_listener("type: anytls, users: {alice: pw}"),
        json!({"type": "anytls", "password": "pw", "sni": "localhost", "skip-cert-verify": true}),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mieru_lets_go_when_idle() {
    lets_go(
        "type: mieru, transport: TCP, users: {alice: secret}",
        json!({"type": "mieru", "transport": "TCP", "username": "alice", "password": "secret"}),
    )
    .await;
}

fn smux_node() -> (String, Value) {
    (
        tls_listener("type: trojan, users: [{password: pw}]"),
        trojan(json!({"smux": {"enabled": true, "protocol": "smux"}})),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closing_the_idle_spares_a_udp_session() {
    let home = tempfile::tempdir().unwrap();
    let (listener, node) = smux_node();
    let (_engine, port) = serve(home.path(), &listener).await;
    let front = Front::default();
    let node = build(home.path(), &front, port, node).await;
    let (env, target) = (dial_env(), Address::Socket(udp_echo().await));
    let cx = DialCx::new(&env, Initiator::Other, None);
    let idle = node.idle().unwrap();
    let close_idle = || {
        idle.keep(false);
        idle.keep(true);
    };
    let session = node.associate(&cx, &target).await.unwrap();
    for when in ["before", "after"] {
        let mut ping = PacketBuf::from_slice(b"ping");
        send_packet(&*session, &mut ping, &target).await.unwrap();
        let back = tokio::time::timeout(Duration::from_secs(5), recv_packet(&*session)).await;
        let (back, _) = back.unwrap_or_else(|_| panic!("no echo {when}")).unwrap();
        assert_eq!(back.as_slice(), b"ping");
        close_idle();
        front.stays("a UDP session is open").await;
    }
    drop(session);
    front.stays("the session ended").await;
    close_idle();
    front.closed("nothing uses it").await;
}

async fn through(mixed: u16, target: SocketAddr) -> BoxStream {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, mixed))
        .await
        .unwrap();
    let request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut reply = Vec::new();
    while !reply.ends_with(b"\r\n\r\n") {
        reply.push(stream.read_u8().await.unwrap());
    }
    assert!(reply.starts_with(b"HTTP/1.1 200"));
    Box::new(stream)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sleep_closes_the_picked_node_only_while_idle() {
    let homes = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let (listener, mut node) = smux_node();
    let (_server, port) = serve(homes[0].path(), &listener).await;
    let front = Front::default();
    let mixed = port_to_bind_later();
    node["name"] = "node".into();
    node["server"] = "127.0.0.1".into();
    node["port"] = front.before(port).await.into();
    let config = format!(
        "mixed-port: {mixed}\nproxies:\n  - {node}\nproxy-groups:\n  - {{name: pick, type: select, proxies: [node]}}\nrules:\n  - MATCH,pick\n"
    );
    let client = run(homes[1].path(), &config).await;
    let target = tcp_echo().await;

    for round in 1..=2 {
        let mut stream = through(mixed, target).await;
        echo(&mut stream).await;
        assert_eq!(front.dials.load(Ordering::SeqCst), round, "round {round}");
        client.close_idle();
        front.stays("a stream is open").await;
        echo(&mut stream).await;
        drop(stream);
        front.stays("the pick keeps what it used").await;
        // The relay may still be ending.
        let closed = eventually(|| {
            client.close_idle();
            front.open() == 0
        });
        assert!(closed.await, "round {round}: open though idle");
    }
}
