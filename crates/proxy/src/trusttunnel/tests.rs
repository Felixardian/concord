#![allow(
    clippy::disallowed_methods,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "tests use loopback peers and fixed wire shapes"
)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::{Buf, Bytes};
use concord_common::{
    Address, BoxStream, DialCx, Initiator, Outbound, PacketBuf, recv_packet, send_packet,
};
use concord_config::proxy::ProxyKind;
use concord_config::{Capabilities, ProxyParse, parse_proxy};
use concord_tls::TrustStore;
use concord_transport::session_pool::Pooled;
use http::{HeaderMap, Request, Response, StatusCode};
use rustls::pki_types::CertificateDer;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio::time::{Instant, sleep, timeout};

use super::session::Session;
use super::*;
use crate::testing::{Tracked, test_env};

const PATIENCE: Duration = Duration::from_secs(5);
const AUTHORIZATION: &str = "Basic dXNlcjpwYXNz";

#[derive(Default)]
struct Seen {
    connections: AtomicUsize,
    requests: Mutex<Vec<(String, HeaderMap)>>,
}

impl Seen {
    fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    fn note<B>(&self, request: &Request<B>) -> (StatusCode, String) {
        let authority = request.uri().to_string();
        let headers = request.headers().clone();
        let status = if headers["proxy-authorization"] != AUTHORIZATION {
            StatusCode::PROXY_AUTHENTICATION_REQUIRED
        } else if authority.starts_with("refused.") {
            StatusCode::BAD_GATEWAY
        } else {
            StatusCode::OK
        };
        self.requests
            .lock()
            .unwrap()
            .push((authority.clone(), headers));
        (status, authority)
    }
}

/// What the server sends back for the bytes in `pending`: the bytes themselves, or for `_udp2`
/// each whole datagram from where it was sent to.
fn answer(authority: &str, pending: &mut Vec<u8>) -> Bytes {
    if authority != "_udp2" {
        return std::mem::take(pending).into();
    }
    let mut out = Vec::new();
    while pending.len() >= 4 {
        let end = 4 + u32::from_be_bytes(pending[..4].try_into().unwrap()) as usize;
        if pending.len() < end {
            break;
        }
        let frame: Vec<u8> = pending.drain(..end).collect();
        let payload = &frame[41 + usize::from(frame[40])..];
        out.extend(u32::try_from(36 + payload.len()).unwrap().to_be_bytes());
        out.extend(&frame[22..40]);
        out.extend(&frame[4..22]);
        out.extend(payload);
    }
    out.into()
}

async fn serve_h2(io: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin, seen: Arc<Seen>) {
    let Ok(mut conn) = ::h2::server::handshake(io).await else {
        return;
    };
    while let Some(Ok((request, mut respond))) = conn.accept().await {
        let (status, authority) = seen.note(&request);
        let mut recv = request.into_body();
        tokio::spawn(async move {
            let mut pending = Vec::new();
            if authority.starts_with("late.") {
                pending.extend(recv.data().await.unwrap().unwrap());
            }
            let ends = status != StatusCode::OK || authority == "_check";
            let response = Response::builder().status(status).body(()).unwrap();
            let mut send = respond.send_response(response, ends).unwrap();
            if ends {
                return;
            }
            loop {
                let back = answer(&authority, &mut pending);
                if !back.is_empty() {
                    let _ = send.send_data(back, false);
                }
                match recv.data().await {
                    Some(Ok(data)) => {
                        let _ = recv.flow_control().release_capacity(data.len());
                        pending.extend(data);
                    }
                    _ => break,
                }
            }
            let _ = send.send_data(Bytes::new(), true);
        });
        if seen
            .requests
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .0
            .starts_with("goaway.")
        {
            conn.graceful_shutdown();
        }
    }
}

async fn serve_h3(conn: quinn::Connection, seen: Arc<Seen>) {
    let mut h3 = ::h3::server::builder()
        .build::<_, Bytes>(h3_quinn::Connection::new(conn))
        .await
        .unwrap();
    let goaway = Arc::new(Notify::new());
    loop {
        let accepted = tokio::select! {
            accepted = h3.accept() => accepted,
            () = goaway.notified() => {
                h3.shutdown(0).await.unwrap();
                continue;
            }
        };
        let Ok(Some(resolver)) = accepted else {
            return;
        };
        let (seen, goaway) = (seen.clone(), goaway.clone());
        tokio::spawn(async move {
            let (request, mut stream) = resolver.resolve_request().await.unwrap();
            let (status, authority) = seen.note(&request);
            if authority.starts_with("goaway.") {
                goaway.notify_one();
            }
            let mut pending = Vec::new();
            if authority.starts_with("late.") {
                let mut data = stream.recv_data().await.unwrap().unwrap();
                pending.extend(data.copy_to_bytes(data.remaining()));
            }
            let response = Response::builder().status(status).body(()).unwrap();
            stream.send_response(response).await.unwrap();
            if status == StatusCode::OK && authority != "_check" {
                loop {
                    let back = answer(&authority, &mut pending);
                    if !back.is_empty() {
                        let _ = stream.send_data(back).await;
                    }
                    match stream.recv_data().await {
                        Ok(Some(mut data)) => pending.extend(data.copy_to_bytes(data.remaining())),
                        _ => break,
                    }
                }
            }
            let _ = stream.finish().await;
        });
    }
}

/// A server over both carriers on one port, with a certificate for `localhost`.
struct Server {
    port: u16,
    seen: Arc<Seen>,
    cert: CertificateDer<'static>,
    endpoint: quinn::Endpoint,
    tcp: tokio::task::JoinHandle<()>,
}

impl Server {
    /// `alpn` is what the TCP side offers; mihomo's offers nothing.
    async fn start(alpn: &[&[u8]]) -> Server {
        let made = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert = made.cert.der().clone();
        let tls = |alpn: &[&[u8]]| {
            let key = rustls::pki_types::PrivatePkcs8KeyDer::from(made.signing_key.serialize_der());
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let mut tls = rustls::ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert.clone()], key.into())
                .unwrap();
            tls.alpn_protocols = alpn.iter().map(|alpn| alpn.to_vec()).collect();
            Arc::new(tls)
        };
        let quic = quinn::crypto::rustls::QuicServerConfig::try_from(tls(&[b"h3"])).unwrap();
        let config = quinn::ServerConfig::with_crypto(Arc::new(quic));
        // Another test may hold the UDP port of the same number.
        let (listener, addr, endpoint) = loop {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            if let Ok(endpoint) = quinn::Endpoint::server(config.clone(), addr) {
                break (listener, addr, endpoint);
            }
        };
        let seen = Arc::new(Seen::default());

        let (accept, shared) = (endpoint.clone(), seen.clone());
        tokio::spawn(async move {
            while let Some(connecting) = accept.accept().await {
                let shared = shared.clone();
                tokio::spawn(async move {
                    if let Ok(conn) = connecting.await {
                        shared.connections.fetch_add(1, Ordering::SeqCst);
                        serve_h3(conn, shared).await;
                    }
                });
            }
        });
        let (acceptor, shared) = (tokio_rustls::TlsAcceptor::from(tls(alpn)), seen.clone());
        let tcp = tokio::spawn(async move {
            let mut conns = tokio::task::JoinSet::new();
            while let Ok((tcp, _)) = listener.accept().await {
                let (acceptor, shared) = (acceptor.clone(), shared.clone());
                conns.spawn(async move {
                    if let Ok(tls) = acceptor.accept(tcp).await {
                        shared.connections.fetch_add(1, Ordering::SeqCst);
                        serve_h2(tls, shared).await;
                    }
                });
            }
        });
        Server {
            port: addr.port(),
            seen,
            cert,
            endpoint,
            tcp,
        }
    }

    /// Ends every connection.
    fn stop(&self) {
        self.tcp.abort();
        self.endpoint.close(quinn::VarInt::from_u32(0x100), b"");
    }

    fn node(&self, tracked: &Tracked, extra: Value) -> TrustTunnel {
        self.trusting(
            tracked,
            Vec::new(),
            "localhost",
            json!({"skip-cert-verify": true}),
            extra,
        )
    }

    fn trusting(
        &self,
        tracked: &Tracked,
        roots: Vec<CertificateDer<'static>>,
        sni: &str,
        verify: Value,
        extra: Value,
    ) -> TrustTunnel {
        let mut raw = json!({
            "name": "tt", "type": "trusttunnel", "server": "127.0.0.1", "port": self.port,
            "username": "user", "password": "pass", "sni": sni, "udp": true,
        });
        let fields = raw.as_object_mut().unwrap();
        fields.extend(verify.as_object().unwrap().clone());
        fields.extend(extra.as_object().unwrap().clone());
        let ProxyParse::Ok(def) = parse_proxy(fields, &Capabilities::full()).unwrap() else {
            panic!("trusttunnel was quarantined");
        };
        let ProxyKind::TrustTunnel(opts) = &def.kind else {
            unreachable!()
        };
        let ctx = BuildCtx::new(TrustStore::new(b"", roots), tracked.tasks.clone());
        node(&def, opts, &ctx).unwrap()
    }
}

async fn connect(node: &TrustTunnel, host: &str) -> io::Result<BoxStream> {
    let env = test_env();
    let cx = DialCx::new(&env, Initiator::Proxy, None);
    node.connect(&cx, &Address::Domain(host.into(), 443)).await
}

async fn echo(stream: &mut BoxStream, payload: &[u8]) -> io::Result<()> {
    let mut got = vec![0; payload.len()];
    stream.write_all(payload).await?;
    stream.flush().await?;
    stream.read_exact(&mut got).await?;
    assert_eq!(got, payload);
    Ok(())
}

async fn tunnel(node: &TrustTunnel, host: &str, payload: &[u8]) -> io::Result<()> {
    let mut stream = connect(node, host).await?;
    timeout(PATIENCE, echo(&mut stream, payload)).await?
}

#[tokio::test]
async fn tcp_tunnels_share_a_connection_and_end_one_side_at_a_time() {
    let server = Server::start(&[b"h2"]).await;
    for quic in [false, true] {
        let tracked = Tracked::new();
        let node = server.node(&tracked, json!({ "quic": quic }));
        let before = server.seen.connections();
        for size in [1, 5000, 300_000] {
            tunnel(&node, "a.example.com", &vec![7; size])
                .await
                .unwrap();
        }
        let mut stream = connect(&node, "late.example.com").await.unwrap();
        stream.write_all(b"before the answer").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut rest = Vec::new();
        let read = timeout(PATIENCE, stream.read_to_end(&mut rest)).await;
        read.unwrap().unwrap();
        assert_eq!(rest, b"before the answer");
        assert_eq!(server.seen.connections() - before, 1, "quic {quic}");
    }
}

#[tokio::test]
async fn a_server_that_negotiates_no_protocol_is_taken_as_http2() {
    let tracked = Tracked::new();
    let server = Server::start(&[]).await;
    let node = server.node(&tracked, json!({}));
    tunnel(&node, "a.example.com", b"hello").await.unwrap();
}

#[tokio::test]
async fn a_server_that_negotiates_another_protocol_is_refused() {
    let tracked = Tracked::new();
    let server = Server::start(&[b"http/1.1"]).await;
    let node = server.node(&tracked, json!({ "alpn": ["h2", "http/1.1"] }));
    let err = tunnel(&node, "a.example.com", b"hello").await.unwrap_err();
    assert!(err.to_string().contains("did not negotiate h2"), "{err}");
}

#[tokio::test]
async fn an_answer_other_than_200_fails_the_tunnel_and_leaves_the_connection() {
    let server = Server::start(&[b"h2"]).await;
    for quic in [false, true] {
        let tracked = Tracked::new();
        let node = server.node(&tracked, json!({ "quic": quic }));
        let before = server.seen.connections();
        let mut refused = connect(&node, "refused.example.com").await.unwrap();
        let read = timeout(PATIENCE, refused.read(&mut [0; 1])).await.unwrap();
        let err = read.unwrap_err();
        let refusal = CoreError::find(&err);
        assert!(
            matches!(refusal, Some(CoreError::TargetRefused(why)) if why.contains("502")),
            "{err}"
        );
        tunnel(&node, "a.example.com", b"hello").await.unwrap();
        assert_eq!(server.seen.connections() - before, 1, "quic {quic}");

        let wrong = server.node(&tracked, json!({ "quic": quic, "password": "wrong" }));
        let mut refused = connect(&wrong, "a.example.com").await.unwrap();
        let read = timeout(PATIENCE, refused.read(&mut [0; 1])).await.unwrap();
        assert_eq!(read.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    }
}

#[tokio::test]
async fn one_udp_stream_carries_every_destination() {
    let server = Server::start(&[b"h2"]).await;
    for quic in [false, true] {
        let tracked = Tracked::new();
        let node = server.node(&tracked, json!({ "quic": quic }));
        let env = test_env();
        let cx = DialCx::new(&env, Initiator::Proxy, None);
        let first = Address::Socket("192.0.2.1:53".parse().unwrap());
        let session = node.associate(&cx, &first).await.unwrap();
        for (dst, size) in [
            ("192.0.2.1:53", 0),
            ("192.0.2.2:123", 1200),
            ("[2001:db8::1]:443", 60_000),
        ] {
            let dst = Address::Socket(dst.parse().unwrap());
            let payload = vec![9; size];
            let mut pkt = PacketBuf::with_headroom(session.headroom());
            pkt.extend_from_slice(&payload);
            send_packet(&*session, &mut pkt, &dst).await.unwrap();
            let received = timeout(PATIENCE, recv_packet(&*session)).await;
            let (got, from) = received.unwrap().unwrap();
            assert_eq!(from, dst);
            assert_eq!(got.as_slice(), payload);
        }
        let requests = server.seen.requests.lock().unwrap();
        assert_eq!(requests.last().unwrap().0, "_udp2");
    }
}

#[tokio::test]
async fn the_certificate_and_its_name_are_verified_unless_told_not_to() {
    let server = Server::start(&[b"h2"]).await;
    let trusted = || vec![server.cert.clone()];
    let skip = json!({"skip-cert-verify": true});
    for quic in [false, true] {
        for (roots, sni, verify, works) in [
            (trusted(), "localhost", json!({}), true),
            (trusted(), "other.example.com", json!({}), false),
            (Vec::new(), "localhost", json!({}), false),
            (Vec::new(), "other.example.com", skip.clone(), true),
        ] {
            let tracked = Tracked::new();
            let node = server.trusting(&tracked, roots, sni, verify, json!({ "quic": quic }));
            let opened = tunnel(&node, "a.example.com", b"hello").await;
            assert_eq!(opened.is_ok(), works, "quic {quic}, {sni}: {opened:?}");
        }
    }
}

#[tokio::test]
async fn a_reset_closes_every_connection_and_the_next_tunnel_dials_anew() {
    let server = Server::start(&[b"h2"]).await;
    for quic in [false, true] {
        let tracked = Tracked::new();
        let node = server.node(&tracked, json!({ "quic": quic, "health-check": true }));
        let before = server.seen.connections();
        let mut held = connect(&node, "a.example.com").await.unwrap();
        echo(&mut held, b"hello").await.unwrap();
        node.reset_sessions();
        let read = timeout(PATIENCE, held.read(&mut [0; 1])).await.unwrap();
        assert!(matches!(read, Ok(0) | Err(_)));
        drop(held);
        assert!(tracked.ended_within(PATIENCE).await, "quic {quic}");
        tunnel(&node, "a.example.com", b"again").await.unwrap();
        assert_eq!(server.seen.connections() - before, 2);
    }
}

#[tokio::test]
async fn a_node_dropped_or_a_server_gone_leaves_no_task() {
    for quic in [false, true] {
        for health in [false, true] {
            let server = Server::start(&[b"h2"]).await;
            let tracked = Tracked::new();
            let options = json!({ "quic": quic, "health-check": health });
            let node = server.node(&tracked, options.clone());
            tunnel(&node, "a.example.com", b"hello").await.unwrap();
            drop(node);
            assert!(tracked.ended_within(PATIENCE).await, "dropped, {options}");

            let node = server.node(&tracked, options.clone());
            let mut held = connect(&node, "a.example.com").await.unwrap();
            echo(&mut held, b"hello").await.unwrap();
            server.stop();
            let read = timeout(PATIENCE, held.read(&mut [0; 1])).await.unwrap();
            assert!(matches!(read, Ok(0) | Err(_)));
            drop((held, node));
            assert!(
                tracked.ended_within(PATIENCE).await,
                "server gone, {options}"
            );
        }
    }
}

#[tokio::test]
async fn an_idle_node_frees_the_socket_of_a_quic_connection_its_server_closed() {
    let server = Server::start(&[b"h2"]).await;
    let tracked = Tracked::new();
    let node = server.node(&tracked, json!({ "quic": true }));
    tunnel(&node, "a.example.com", b"hello").await.unwrap();
    server.stop();
    assert!(tracked.ended_within(PATIENCE).await);
    drop(node);
}

/// A tunnel over a connection whose server has since sent GOAWAY.
async fn told_to_go(node: &TrustTunnel) -> BoxStream {
    let mut held = connect(node, "goaway.example.com").await.unwrap();
    echo(&mut held, b"hello").await.unwrap();
    sleep(Duration::from_millis(200)).await;
    held
}

#[tokio::test]
async fn a_goaway_moves_new_tunnels_to_another_connection_and_keeps_the_old_one() {
    let server = Server::start(&[b"h2"]).await;
    for quic in [false, true] {
        let tracked = Tracked::new();
        let node = server.node(&tracked, json!({ "quic": quic }));
        let before = server.seen.connections();
        let mut held = told_to_go(&node).await;
        // HTTP/3 learns of it from the first request refused.
        let first = tunnel(&node, "a.example.com", b"hello").await;
        assert!(quic || first.is_ok(), "{first:?}");
        tunnel(&node, "a.example.com", b"hello").await.unwrap();
        assert_eq!(server.seen.connections() - before, 2, "quic {quic}");
        echo(&mut held, b"still here").await.unwrap();
    }
}

#[tokio::test]
async fn a_tunnel_the_picked_connection_refuses_is_opened_on_another() {
    let tracked = Tracked::new();
    let server = Server::start(&[b"h2"]).await;
    let node = server.node(&tracked, json!({ "quic": true }));
    let _held = told_to_go(&node).await;
    tunnel(&node, "a.example.com", b"hello").await.unwrap();
}

#[tokio::test]
async fn a_connection_a_node_dialed_closes_once_idle() {
    let tracked = Tracked::new();
    let server = Server::start(&[b"h2"]).await;
    let node = server.node(&tracked, json!({}));
    tunnel(&node, "a.example.com", b"hello").await.unwrap();
    tokio::time::pause();
    assert!(!tracked.ended_within(Duration::from_secs(25)).await);
    assert!(tracked.ended_within(Duration::from_secs(10)).await);
    drop(node);
}

#[test]
fn a_node_that_sets_no_pool_option_gets_mihomos_defaults() {
    let opts = |max_connections, min_streams, max_streams| TrustTunnelOpts {
        max_connections,
        min_streams,
        max_streams,
        ..TrustTunnelOpts::default()
    };
    for (set, wanted) in [
        ((0, 0, 0), (8, 5, 0)),
        ((0, 0, 6), (0, 0, 6)),
        ((2, 0, 0), (2, 0, 0)),
        ((0, 3, 0), (0, 3, 0)),
    ] {
        let made = limits(&opts(set.0, set.1, set.2));
        let made = (made.max_connections, made.min_streams, made.max_streams);
        assert_eq!(made, wanted);
    }
}

/// A session over memory, so the clock can be paused, and its server's end.
async fn in_memory(tracked: &Tracked) -> (Arc<Session>, DuplexStream) {
    let (near, far) = duplex(1 << 16);
    let session = Session::over_h2(Box::new(near), None, &tracked.tasks, Arc::default()).await;
    (Arc::new(session.unwrap()), far)
}

fn requests() -> Requests {
    Requests::new("user", "pass").unwrap()
}

#[tokio::test(start_paused = true)]
async fn an_http2_connection_closes_thirty_seconds_after_its_last_stream() {
    let tracked = Tracked::new();
    let (session, far) = in_memory(&tracked).await;
    tokio::spawn(serve_h2(far, Arc::default()));
    session.tend(None);
    let target = Address::new("a.example.com", 443);
    let request = requests().tcp(&target).unwrap();
    let mut stream = session
        .clone()
        .open(request, session.reserve())
        .await
        .unwrap();
    for _ in 0..4 {
        sleep(Duration::from_secs(25)).await;
        echo(&mut stream, b"hello").await.unwrap();
    }
    drop(stream);
    let released = Instant::now();
    let closed = async {
        while !session.is_closed() {
            sleep(Duration::from_millis(100)).await;
        }
    };
    timeout(Duration::from_secs(60), closed).await.unwrap();
    let idle = released.elapsed();
    assert!((29..=31).contains(&idle.as_secs()), "{idle:?}");
}

#[tokio::test(start_paused = true)]
async fn the_health_check_asks_seven_seconds_after_the_last_200_and_keeps_the_connection() {
    let tracked = Tracked::new();
    let (session, far) = in_memory(&tracked).await;
    let seen = Arc::new(Seen::default());
    tokio::spawn(serve_h2(far, seen.clone()));
    session.tend(Some(requests().check().unwrap()));
    let checks = || {
        let requests = seen.requests.lock().unwrap();
        requests.iter().filter(|(host, _)| host == "_check").count()
    };
    sleep(Duration::from_secs(6)).await;
    let target = Address::new("a.example.com", 443);
    let request = requests().tcp(&target).unwrap();
    let mut stream = session
        .clone()
        .open(request, session.reserve())
        .await
        .unwrap();
    echo(&mut stream, b"hello").await.unwrap();
    sleep(Duration::from_secs(6)).await;
    assert_eq!(checks(), 0, "a 200 puts the check off");
    drop(stream);
    sleep(Duration::from_secs(120)).await;
    assert!((15..=18).contains(&checks()), "{}", checks());
    assert!(!session.is_closed());
}

#[tokio::test(start_paused = true)]
async fn a_health_check_no_one_answers_changes_nothing() {
    let tracked = Tracked::new();
    let (session, far) = in_memory(&tracked).await;
    tokio::spawn(async move {
        let mut conn = ::h2::server::handshake(far).await.unwrap();
        let mut unanswered = Vec::new();
        while let Some(Ok(stream)) = conn.accept().await {
            unanswered.push(stream);
        }
    });
    session.tend(Some(requests().check().unwrap()));
    sleep(Duration::from_secs(60)).await;
    assert!(session.usable() && !session.is_closed());
}

#[tokio::test(start_paused = true)]
async fn a_connection_that_answers_nothing_gets_no_new_stream_and_is_dropped() {
    let tracked = Tracked::new();
    let (session, mut far) = in_memory(&tracked).await;
    tokio::spawn(async move { tokio::io::copy(&mut far, &mut tokio::io::sink()).await });
    session.tend(None);
    let target = Address::new("a.example.com", 443);
    let request = requests().tcp(&target).unwrap();
    let mut stream = session
        .clone()
        .open(request, session.reserve())
        .await
        .unwrap();
    let err = stream.read(&mut [0; 1]).await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    assert!(!session.usable());
    drop(stream);
    sleep(Duration::from_secs(16)).await;
    assert!(session.is_closed());
}
