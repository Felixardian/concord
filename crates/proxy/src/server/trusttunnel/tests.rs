#![allow(
    clippy::disallowed_methods,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "tests use loopback peers and fixed wire shapes"
)]

use std::future::poll_fn;
use std::net::SocketAddr;
use std::sync::Mutex;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::{Buf, Bytes};
use concord_common::serve::RunningUdpEndpoint;
use concord_common::{BoxStream, FlowHandler, FlowMeta, Tasks, UdpFlow, UdpPayload, UdpReply};
use concord_config::congestion::{BbrProfile, Congestion};
use concord_config::listener::{ClientAuth, Networks, ServerTls, TcpTls};
use concord_platform::HomeDir;
use concord_transport::h3io::H3_NO_ERROR;
use http::Response;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep, timeout};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::*;
use crate::server::quic_testing::{client_endpoint, client_tls, inbound_cx_on};
use crate::server::{Carried, Keep};
use crate::util::lock;

const SOON: Duration = Duration::from_secs(10);

struct Datagram {
    conn: u64,
    dst: Address,
    payload: Vec<u8>,
    reply: Arc<dyn UdpReply>,
}

/// What the listener hands on, held open.
#[derive(Default)]
struct Handed {
    tcp: Mutex<Vec<(FlowMeta, BoxStream)>>,
    udp: Mutex<Vec<Datagram>>,
    users: Mutex<Vec<Option<Arc<str>>>>,
}

impl FlowHandler for Handed {
    fn handle_tcp(&self, meta: FlowMeta, stream: BoxStream) {
        lock(&self.tcp).push((meta, stream));
    }

    fn handle_udp(&self, flow: UdpFlow<'_>, payload: UdpPayload<'_>, reply: &Arc<dyn UdpReply>) {
        assert!(flow.inbound.tcp_carried);
        lock(&self.users).push(flow.inbound.user.clone());
        lock(&self.udp).push(Datagram {
            conn: flow.conn,
            dst: flow.dst,
            payload: payload.into_packet().as_slice().to_vec(),
            reply: reply.clone(),
        });
    }
}

async fn until(what: &str, done: impl Fn() -> bool) {
    let waited = async {
        while !done() {
            sleep(Duration::from_millis(5)).await;
        }
    };
    let ended = timeout(SOON, waited).await;
    ended.unwrap_or_else(|_| panic!("never: {what}"));
}

/// One listener on a TCP and a UDP port.
struct Server {
    stream: Arc<dyn StreamService>,
    quic: SocketAddr,
    handed: Arc<Handed>,
    cx: Arc<InboundCx>,
    tracker: TaskTracker,
    _endpoint: RunningUdpEndpoint,
}

impl Server {
    fn start() -> Server {
        let made = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let def = TrustTunnelServer {
            users: [("alice", "one"), ("bob", "t:wo")]
                .map(|(name, password)| (name.into(), password.into()))
                .into(),
            tls: TcpTls {
                tls: ServerTls {
                    certificate: made.cert.pem(),
                    private_key: made.signing_key.serialize_pem(),
                    client_auth: ClientAuth::None,
                    client_auth_cert: String::new(),
                },
                ech_key: String::new(),
            },
            networks: Networks {
                tcp: true,
                udp: true,
            },
            congestion: Congestion::default(),
            cwnd: 0,
            bbr_profile: BbrProfile::default(),
        };
        let dir = tempfile::tempdir().unwrap();
        let tracker = TaskTracker::new();
        let tasks = Tasks::current(tracker.clone(), CancellationToken::new());
        let env = &mut ServerEnv {
            home: &Arc::new(HomeDir::new(dir.path())),
            tasks: &tasks,
            keep: &Keep::Named("in".into()),
            installed: &Carried::default(),
            carried: &mut Carried::default(),
            clock: &Arc::new(concord_common::ClockOffset::default()),
            resolver: None,
            trust: None,
            tunnels: None,
        };
        let protocol = build(&def, env).unwrap();
        let Some(OnUdp::Endpoint(service)) = protocol.udp else {
            panic!("no endpoint");
        };
        let handed = Arc::new(Handed::default());
        let cx = inbound_cx_on(handed.clone(), tasks);
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let quic = socket.local_addr().unwrap();
        let (endpoint, serving) = service.start(socket, cx.clone(), cx.clone()).unwrap();
        cx.tasks.spawn(serving.into_parts().0);
        Server {
            stream: protocol.stream.unwrap(),
            quic,
            handed,
            cx,
            tracker,
            _endpoint: endpoint,
        }
    }

    async fn h2(&self, alpn: &[&[u8]]) -> Client {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let near = TcpStream::connect(addr).await.unwrap();
        let (far, src) = listener.accept().await.unwrap();
        let serving = self
            .stream
            .clone()
            .serve(far, Peer { src, local: addr }, self.cx.clone());
        let serving = tokio::spawn(serving);
        let mut tls = client_tls();
        tls.alpn_protocols = alpn.iter().map(|alpn| alpn.to_vec()).collect();
        let tls = tokio_rustls::TlsConnector::from(Arc::new(tls));
        let tls = tls
            .connect("localhost".try_into().unwrap(), near)
            .await
            .unwrap();
        assert_eq!(tls.get_ref().1.alpn_protocol(), alpn.first().copied());
        let (h2, connection) = h2::client::handshake(tls).await.unwrap();
        Client {
            wire: Wire::H2 {
                h2,
                connection: tokio::spawn(async move { drop(connection.await) }),
                serving,
            },
            src,
        }
    }

    async fn h3(&self) -> Client {
        let endpoint = client_endpoint("127.0.0.1:0".parse().unwrap(), b"h3");
        let src = endpoint.local_addr().unwrap();
        let connecting = endpoint.connect(self.quic, "localhost").unwrap();
        let connection = connecting.await.unwrap();
        let quic = h3_quinn::Connection::new(connection.clone());
        let (mut driver, h3) = h3::client::new(quic).await.unwrap();
        tokio::spawn(async move { poll_fn(|cx| driver.poll_close(cx)).await });
        Client {
            wire: Wire::H3 { h3, connection },
            src,
        }
    }

    async fn both(&self) -> [Client; 2] {
        [self.h2(&[b"h2"]).await, self.h3().await]
    }

    fn untouched(&self) -> bool {
        lock(&self.handed.tcp).is_empty() && lock(&self.handed.udp).is_empty()
    }
}

enum Wire {
    H2 {
        h2: h2::client::SendRequest<Bytes>,
        connection: JoinHandle<()>,
        serving: JoinHandle<()>,
    },
    H3 {
        h3: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
        connection: quinn::Connection,
    },
}

struct Client {
    wire: Wire,
    src: SocketAddr,
}

enum Tunnel {
    H2(h2::SendStream<Bytes>, h2::RecvStream),
    H3(Box<h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>>),
}

impl Tunnel {
    async fn send(&mut self, data: Vec<u8>) {
        match self {
            Tunnel::H2(send, _) => send.send_data(data.into(), false).unwrap(),
            Tunnel::H3(stream) => stream.send_data(data.into()).await.unwrap(),
        }
    }

    async fn recv(&mut self) -> Option<Vec<u8>> {
        let next = async {
            match self {
                Tunnel::H2(_, recv) => loop {
                    let data = recv.data().await?.unwrap();
                    recv.flow_control().release_capacity(data.len()).unwrap();
                    if !data.is_empty() {
                        return Some(data.to_vec());
                    }
                },
                Tunnel::H3(stream) => {
                    let mut data = stream.recv_data().await.unwrap()?;
                    Some(data.copy_to_bytes(data.remaining()).to_vec())
                }
            }
        };
        timeout(SOON, next).await.unwrap()
    }
}

impl Client {
    async fn try_send(
        &mut self,
        method: Method,
        to: &str,
        headers: &[(&str, &str)],
    ) -> Option<(Response<()>, Tunnel)> {
        let mut request = Request::builder().method(method).uri(to);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let request = request.body(()).unwrap();
        let answered = async {
            match &mut self.wire {
                Wire::H2 { h2, .. } => {
                    let (response, send) = h2.send_request(request, false).ok()?;
                    let (head, recv) = response.await.ok()?.into_parts();
                    Some((Response::from_parts(head, ()), Tunnel::H2(send, recv)))
                }
                Wire::H3 { h3, .. } => {
                    let mut stream = h3.send_request(request).await.ok()?;
                    let response = stream.recv_response().await.ok()?;
                    Some((response, Tunnel::H3(Box::new(stream))))
                }
            }
        };
        timeout(SOON, answered).await.unwrap()
    }

    async fn send(
        &mut self,
        method: Method,
        to: &str,
        headers: &[(&str, &str)],
    ) -> (Response<()>, Tunnel) {
        self.try_send(method, to, headers).await.unwrap()
    }

    async fn connect(&mut self, to: &str, credentials: &str) -> (Response<()>, Tunnel) {
        let auth = basic(credentials);
        self.send(Method::CONNECT, to, &[("proxy-authorization", &auth)])
            .await
    }

    fn close(&self) {
        match &self.wire {
            Wire::H2 { connection, .. } => connection.abort(),
            Wire::H3 { connection, .. } => connection.close(H3_NO_ERROR, b""),
        }
    }
}

fn basic(credentials: &str) -> String {
    format!("Basic {}", STANDARD.encode(credentials))
}

fn source(n: u8) -> [u8; 18] {
    let mut source = [0; 18];
    source[12..].copy_from_slice(&[10, 0, 0, n, 0x10, n]);
    source
}

fn datagram(from: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = (39 + payload.len() as u32).to_be_bytes().to_vec();
    frame.extend(source(from));
    frame.extend([0; 12]);
    frame.extend([192, 0, 2, 7, 0, 53, 2, b'a', b'p']);
    frame.extend(payload);
    frame
}

#[tokio::test]
async fn a_request_without_valid_credentials_is_refused_alike_whatever_it_asks_for() {
    let server = Server::start();
    let token = format!("Token {}", STANDARD.encode("alice:one"));
    let mut cases: Vec<Vec<(&str, String)>> = vec![vec![]];
    for value in [
        basic("alice:two"),
        basic("nobody:one"),
        basic("alice"),
        basic("alice:one:"),
        basic(":"),
        "Basic".into(),
        "Basic !".into(),
        token,
    ] {
        cases.push(vec![("proxy-authorization", value)]);
    }
    cases.push(vec![("authorization", basic("alice:one"))]);
    for mut client in server.both().await {
        for case in &cases {
            let headers: Vec<(&str, &str)> = case.iter().map(|(n, v)| (*n, &**v)).collect();
            for (method, to) in [
                (Method::CONNECT, "example.com:443"),
                (Method::CONNECT, UDP_HOST),
                (Method::CONNECT, CHECK_HOST),
                (Method::CONNECT, ICMP_HOST),
                (Method::GET, "https://example.com/"),
            ] {
                let (mut refused, _) = client.send(method, to, &headers).await;
                assert_eq!(refused.status(), 407, "{to} {headers:?}");
                assert!(refused.headers_mut().remove("date").is_some());
                let expected = [
                    ("content-length", "0"),
                    ("proxy-authenticate", "Basic realm=Authorization Required"),
                ];
                let mut got: Vec<(&str, &str)> = refused
                    .headers()
                    .iter()
                    .map(|(name, value)| (name.as_str(), value.to_str().unwrap()))
                    .collect();
                got.sort_unstable();
                assert_eq!(got, expected, "{to} {headers:?}");
            }
        }
    }
    assert!(server.untouched());
}

#[tokio::test]
async fn an_authenticated_request_that_names_no_service_is_refused_by_status() {
    let server = Server::start();
    for mut client in server.both().await {
        let auth = basic("alice:one");
        let auth = [("proxy-authorization", &*auth)];
        for (method, to, status) in [
            (Method::GET, "https://example.com/", 405),
            (Method::CONNECT, ICMP_HOST, 501),
            (Method::CONNECT, "example.com", 400),
        ] {
            let (refused, _) = client.send(method, to, &auth).await;
            assert_eq!(refused.status(), status, "{to}");
        }
    }
    assert!(server.untouched());
}

#[tokio::test]
async fn each_request_opens_its_target_as_its_own_user() {
    let server = Server::start();
    let no_alpn = server.h2(&[]).await;
    for mut client in server.both().await.into_iter().chain([no_alpn]) {
        let mut tunnels = Vec::new();
        for (to, credentials) in [
            ("example.com:443", "alice:one"),
            ("[2001:db8::1]:53", "bob:t:wo"),
        ] {
            let (accepted, tunnel) = client.connect(to, credentials).await;
            assert_eq!(accepted.status(), 200);
            tunnels.push(tunnel);
        }
        until("two flows", || lock(&server.handed.tcp).len() == 2).await;
        let mut flows = std::mem::take(&mut *lock(&server.handed.tcp));
        for ((meta, _), (dst, user)) in flows.iter().zip([
            (Address::new("example.com", 443), "alice"),
            (Address::new("2001:db8::1", 53), "bob"),
        ]) {
            assert_eq!(meta.dst, dst);
            assert_eq!(meta.inbound.user.as_deref(), Some(user));
            assert_eq!(meta.inbound.kind, InboundKind::TrustTunnel);
            assert_eq!(meta.src, client.src);
        }
        tunnels[0].send(b"up".to_vec()).await;
        let mut up = [0; 2];
        let stream = &mut flows[0].1;
        tokio::io::AsyncReadExt::read_exact(stream, &mut up)
            .await
            .unwrap();
        assert_eq!(&up, b"up");
        stream.write_all(b"down").await.unwrap();
        stream.flush().await.unwrap();
        assert_eq!(tunnels[0].recv().await.unwrap(), b"down");
    }
}

#[tokio::test]
async fn a_health_check_is_answered_and_ended_without_a_reset() {
    let server = Server::start();
    for mut client in server.both().await {
        let (accepted, mut tunnel) = client.connect(CHECK_HOST, "alice:one").await;
        assert_eq!(accepted.status(), 200);
        assert!(accepted.headers().get("content-length").is_none());
        assert_eq!(tunnel.recv().await, None);
        if let Tunnel::H2(send, _) = &mut tunnel {
            let reset = timeout(SOON, poll_fn(|cx| send.poll_reset(cx))).await;
            assert_eq!(reset.unwrap().unwrap(), h2::Reason::NO_ERROR);
        }
    }
    assert!(server.untouched());
}

#[tokio::test]
async fn replies_go_back_to_the_source_their_flow_came_from() {
    let server = Server::start();
    for mut client in server.both().await {
        let (accepted, mut tunnel) = client.connect(UDP_HOST, "bob:t:wo").await;
        assert_eq!(accepted.status(), 200);
        for (from, payload) in [(1, b"one"), (2, b"two"), (1, b"six")] {
            tunnel.send(datagram(from, payload)).await;
        }
        until("three datagrams", || lock(&server.handed.udp).len() == 3).await;
        let seen = std::mem::take(&mut *lock(&server.handed.udp));
        let users = std::mem::take(&mut *lock(&server.handed.users));
        assert!(users.iter().all(|user| user.as_deref() == Some("bob")));
        let to = Address::Socket("192.0.2.7:53".parse().unwrap());
        assert!(seen.iter().all(|datagram| datagram.dst == to));
        let payloads: Vec<&[u8]> = seen.iter().map(|datagram| &*datagram.payload).collect();
        assert_eq!(payloads, [b"one", b"two", b"six"]);
        assert_eq!(seen[0].conn, seen[2].conn);
        assert_ne!(seen[0].conn, seen[1].conn);

        let mut wanted = Vec::new();
        for (n, payload) in [(1, b"re-two"), (0, b"re-one")] {
            seen[n].reply.write_back(payload, &to).await.unwrap();
            wanted.extend((36 + payload.len() as u32).to_be_bytes());
            wanted.extend([0; 12]);
            wanted.extend([192, 0, 2, 7, 0, 53]);
            wanted.extend(source(n as u8 + 1));
            wanted.extend(payload);
        }
        let mut got = Vec::new();
        while got.len() < wanted.len() {
            got.extend(tunnel.recv().await.unwrap());
        }
        assert_eq!(got, wanted);
    }
}

#[tokio::test]
async fn a_udp_stream_that_ends_takes_its_unsent_replies_with_it() {
    let server = Server::start();
    for mut client in server.both().await {
        let (_, _tunnel) = client.connect("example.com:443", "alice:one").await;
        until("a flow", || !lock(&server.handed.tcp).is_empty()).await;
        sleep(Duration::from_millis(100)).await;
        let before = server.tracker.len();

        let (_, mut tunnel) = client.connect(UDP_HOST, "alice:one").await;
        tunnel.send(datagram(1, b"ask")).await;
        until("a datagram", || !lock(&server.handed.udp).is_empty()).await;
        let reply = lock(&server.handed.udp).pop().unwrap().reply;
        let to = Address::Socket("192.0.2.7:53".parse().unwrap());
        let filling =
            tokio::spawn(async move { while reply.write_back(&[0; 60_000], &to).await.is_ok() {} });
        sleep(Duration::from_millis(300)).await;
        assert!(!filling.is_finished(), "the client never opened its window");
        assert!(server.tracker.len() > before);
        match tunnel {
            Tunnel::H2(mut send, recv) => {
                send.send_data(Bytes::new(), true).unwrap();
                until("the writer gone", || server.tracker.len() == before).await;
                drop(recv);
            }
            Tunnel::H3(mut stream) => {
                stream.finish().await.unwrap();
                until("the writer gone", || server.tracker.len() == before).await;
            }
        }
        timeout(SOON, filling).await.unwrap().unwrap();
        lock(&server.handed.tcp).clear();
    }
}

#[tokio::test]
async fn a_connection_that_ends_leaves_no_task() {
    let server = Server::start();
    let before = server.tracker.len();
    for quic in [false, true] {
        let mut client = match quic {
            false => server.h2(&[b"h2"]).await,
            true => server.h3().await,
        };
        let (_, _tunnel) = client.connect("example.com:443", "alice:one").await;
        let (_, mut udp) = client.connect(UDP_HOST, "alice:one").await;
        udp.send(datagram(1, b"ask")).await;
        until("a datagram", || !lock(&server.handed.udp).is_empty()).await;
        assert!(server.tracker.len() > before);
        client.close();
        until("no task", || server.tracker.len() == before).await;
        lock(&server.handed.udp).clear();
        lock(&server.handed.tcp).clear();
    }
}

#[tokio::test]
async fn the_listener_bounds_a_tcp_client_until_it_authenticates() {
    let server = Server::start();
    let mut stranger = server.h2(&[b"h2"]).await;
    let (refused, _) = stranger.connect(UDP_HOST, "alice:two").await;
    assert_eq!(refused.status(), 407);
    sleep(Duration::from_millis(100)).await;
    let Wire::H2 {
        connection,
        serving,
        ..
    } = stranger.wire
    else {
        panic!("h2")
    };
    assert!(!serving.is_finished());
    serving.abort();
    timeout(SOON, connection).await.unwrap().unwrap();

    let mut client = server.h2(&[b"h2"]).await;
    client.connect(CHECK_HOST, "alice:one").await;
    let Wire::H2 { serving, .. } = &mut client.wire else {
        panic!("h2")
    };
    timeout(SOON, serving).await.unwrap().unwrap();
    let (accepted, _tunnel) = client.connect("example.com:443", "alice:one").await;
    assert_eq!(accepted.status(), 200);
}

#[tokio::test]
async fn a_quic_client_has_a_deadline_to_authenticate() {
    let server = Server::start();
    let silent = server.h3().await;
    let mut wrong = server.h3().await;
    let (refused, _) = wrong.connect(UDP_HOST, "alice:two").await;
    assert_eq!(refused.status(), 407);
    let mut known = server.h3().await;
    known.connect(CHECK_HOST, "alice:one").await;

    tokio::time::pause();
    let started = Instant::now();
    for client in [silent, wrong] {
        let Wire::H3 { connection, .. } = &client.wire else {
            panic!("h3")
        };
        assert_eq!(connection.close_reason(), None);
        let closed = timeout(HANDSHAKE_TIMEOUT * 2, connection.closed()).await;
        let quinn::ConnectionError::ApplicationClosed(close) = closed.unwrap() else {
            panic!("not closed by the server")
        };
        assert_eq!(close.error_code, H3_NO_ERROR);
        assert!(started.elapsed() <= HANDSHAKE_TIMEOUT + Duration::from_secs(1));
    }
    tokio::time::resume();
    let (accepted, _tunnel) = known.connect("example.com:443", "alice:one").await;
    assert_eq!(accepted.status(), 200);
}

#[tokio::test]
async fn a_request_head_over_the_limit_opens_nothing() {
    let server = Server::start();
    for mut client in server.both().await {
        let auth = basic("alice:one");
        let mut headers = vec![("proxy-authorization", &*auth)];
        let filler = "x".repeat(8000);
        headers.extend((0..20).map(|_| ("filler", &*filler)));
        let (accepted, _tunnel) = client.send(Method::CONNECT, "a.example:1", &headers).await;
        assert_eq!(accepted.status(), 200);
        headers.extend((0..140).map(|_| ("filler", &*filler)));
        let refused = client
            .try_send(Method::CONNECT, "b.example:1", &headers)
            .await;
        assert!(refused.is_none_or(|(response, _)| response.status() != 200));
        let opened = std::mem::take(&mut *lock(&server.handed.tcp));
        assert_eq!(opened.len(), 1);
    }
}
