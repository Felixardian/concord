#![allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test code")]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use concord_config::congestion::{BbrProfile, Congestion};
use concord_config::listener::{Networks, TcpTls};
use http::Response;
use rustls::client::{
    ClientSessionStore, Resumption, Tls12ClientSessionValue, Tls13ClientSessionValue,
};
use rustls::pki_types::ServerName;
use tokio::time::timeout;

use super::*;
use crate::server::quic_testing::{
    Flows, Running, client_endpoint, client_tls, endpoint_with, inbound_cx, unnamed_tls,
};
use crate::server::{Carried, Keep};
use crate::util::lock;

mod tcp;

const SOON: Duration = Duration::from_secs(10);

fn server() -> NaiveServer {
    let users = [("alice", "one"), ("bob", "t:wo")];
    NaiveServer {
        users: users.map(|(n, p)| (n.into(), p.into())).to_vec(),
        tls: Some(TcpTls {
            tls: unnamed_tls(),
            ech_key: String::new(),
        }),
        networks: Networks {
            tcp: false,
            udp: true,
        },
        congestion: Congestion::default(),
        cwnd: 0,
        bbr_profile: BbrProfile::default(),
    }
}

fn with_env<T>(then: impl FnOnce(&mut ServerEnv<'_>) -> T) -> T {
    let dir = tempfile::tempdir().unwrap();
    then(&mut ServerEnv {
        home: &Arc::new(concord_platform::HomeDir::new(dir.path())),
        tasks: &crate::testing::test_tasks(),
        keep: &Keep::Named("in".into()),
        installed: &Carried::default(),
        carried: &mut Carried::default(),
        clock: &Arc::new(concord_common::ClockOffset::default()),
        resolver: None,
        trust: None,
        tunnels: None,
    })
}

/// A listener on loopback that signs its own certificate.
fn listen() -> Running {
    let built = with_env(|env| build(&server(), env)).unwrap();
    let Some(OnUdp::Endpoint(service)) = built.udp else {
        panic!("no endpoint")
    };
    Running::start(service)
}

type H3 = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

enum Wire {
    H2(h2::client::SendRequest<Bytes>),
    H3(H3, quinn::Connection),
}

struct Client {
    wire: Wire,
    flows: Arc<Flows>,
    peer: SocketAddr,
    _listener: Option<Running>,
}

impl Client {
    async fn both() -> [Client; 2] {
        [Self::h2().await, Self::h3().await]
    }

    async fn h2() -> Client {
        let flows = Arc::new(Flows::default());
        flows.hold();
        let cx = inbound_cx(flows.clone());
        let peer = "192.0.2.7:4000".parse().unwrap();
        let local = "127.0.0.1:443".parse().unwrap();
        let users = Arc::new(Users::new(&server().users));
        let session = Session::new(&users, Peer { src: peer, local }, &cx);
        let (near, far) = tokio::io::duplex(64 << 10);
        tokio::spawn(async move {
            let answer = |request, responder| Users::answer(session.clone(), request, responder);
            serve_h2(Box::new(far), LIMITS, &cx.tasks, answer).await;
        });
        let (h2, connection) = h2::client::handshake(near).await.unwrap();
        tokio::spawn(connection);
        Client {
            wire: Wire::H2(h2),
            flows,
            peer,
            _listener: None,
        }
    }

    async fn h3() -> Client {
        let running = listen();
        running.flows.hold();
        let endpoint = client_endpoint("127.0.0.1:0".parse().unwrap(), b"h3");
        let peer = endpoint.local_addr().unwrap();
        let connecting = endpoint.connect(running.addr, "localhost").unwrap();
        let connection = connecting.await.unwrap();
        let quic = h3_quinn::Connection::new(connection.clone());
        let (mut driver, h3) = h3::client::new(quic).await.unwrap();
        tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
        Client {
            flows: running.flows.clone(),
            wire: Wire::H3(h3, connection),
            peer,
            _listener: Some(running),
        }
    }

    async fn send(&mut self, method: Method, to: &str, headers: &[(&str, &str)]) -> Response<()> {
        let mut request = Request::builder().method(method).uri(to);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let request = request.body(()).unwrap();
        let answered = async {
            match &mut self.wire {
                Wire::H2(h2) => {
                    let (response, _body) = h2.send_request(request, false).unwrap();
                    response.await.unwrap().map(drop)
                }
                Wire::H3(h3, ..) => {
                    let mut stream = h3.send_request(request).await.unwrap();
                    stream.recv_response().await.unwrap()
                }
            }
        };
        timeout(SOON, answered).await.unwrap()
    }

    async fn connect(&mut self, to: &str, headers: &[(&str, &str)]) -> Response<()> {
        self.send(Method::CONNECT, to, headers).await
    }
}

fn basic(credentials: &str) -> String {
    format!("Basic {}", STANDARD.encode(credentials))
}

fn names(response: &Response<()>) -> Vec<&str> {
    let mut names: Vec<&str> = response
        .headers()
        .keys()
        .map(|name| name.as_str())
        .collect();
    names.sort_unstable();
    names
}

#[tokio::test]
async fn a_request_without_valid_credentials_gets_a_407_and_opens_nothing() {
    for mut client in Client::both().await {
        let bearer = format!("Bearer {}", STANDARD.encode("alice:one"));
        let mut cases: Vec<Vec<(&str, String)>> = vec![vec![]];
        for value in [
            basic("alice:two"),
            basic("nobody:one"),
            basic("alice"),
            basic(":"),
            "Basic !".into(),
            bearer,
        ] {
            cases.push(vec![("proxy-authorization", value)]);
        }
        let twice = [basic("alice:two"), basic("alice:one")];
        cases.push(twice.map(|v| ("proxy-authorization", v)).to_vec());
        cases.push(vec![("authorization", basic("alice:one"))]);
        for case in cases {
            for padding in [None, Some(("padding", "~~"))] {
                let mut headers: Vec<(&str, &str)> = case.iter().map(|(n, v)| (*n, &**v)).collect();
                headers.extend(padding);
                let refused = client.connect("example.com:443", &headers).await;
                assert_eq!(refused.status(), 407, "{headers:?}");
                assert_eq!(names(&refused), ["content-length", "date"]);
            }
        }
        assert!(client.flows.opened().is_empty());
    }
}

#[tokio::test]
async fn a_request_that_is_no_usable_connect_gets_a_400() {
    for mut client in Client::both().await {
        let auth = basic("alice:one");
        let auth = ("proxy-authorization", &*auth);
        let get = client
            .send(Method::GET, "https://example.com:443/", &[auth])
            .await;
        assert_eq!(get.status(), 400);
        for offered in ["2, 1", "", "x"] {
            let headers = [auth, ("padding-type-request", offered)];
            let refused = client.connect("example.com:443", &headers).await;
            assert_eq!(refused.status(), 400, "{offered:?}");
        }
        for target in [
            "example.com",
            "example.com:",
            "example.com:65616",
            "example.com:+80",
            "example.com:http",
            ":443",
            "exam ple.com:443",
            "example.com/x:443",
            "a@example.com:443",
            "::1:443",
        ] {
            let headers = [auth, (CONNECT_AUTHORITY, target)];
            let refused = client.connect("example.com:443", &headers).await;
            assert_eq!(refused.status(), 400, "{target:?}");
            assert_eq!(names(&refused), ["content-length", "date"]);
        }
        assert!(client.flows.opened().is_empty());
    }
}

#[tokio::test]
async fn each_request_opens_its_target_as_its_own_user_from_the_real_peer() {
    for mut client in Client::both().await {
        let (alice, bob) = (basic("alice:one"), basic("bob:t:wo"));
        let forged = ("x-forwarded-for", "203.0.113.9");
        let first = [("proxy-authorization", &*alice), forged];
        assert_eq!(
            client.connect("example.com:443", &first).await.status(),
            200
        );
        let named = (CONNECT_AUTHORITY, "[2001:db8::1]:53");
        let second = [("proxy-authorization", &*bob), named];
        assert_eq!(
            client.connect("example.com:80", &second).await.status(),
            200
        );

        let opened = client.flows.wait_for(2).await;
        let expected = [
            (Address::new("example.com", 443), Some("alice".into())),
            (Address::new("2001:db8::1", 53), Some("bob".into())),
        ];
        assert_eq!(opened, expected);
        assert_eq!(client.flows.kinds(), [InboundKind::Naive; 2]);
        assert_eq!(client.flows.sources(), [client.peer; 2]);
    }
}

#[tokio::test]
async fn an_accepted_request_is_told_the_padding_type_only_when_it_named_some() {
    for mut client in Client::both().await {
        let auth = basic("alice:one");
        for (offered, reply) in [
            (None, None),
            (Some("1, 0"), Some("1")),
            (Some("0"), Some("0")),
        ] {
            let mut headers = vec![("proxy-authorization", &*auth), ("padding", "~~")];
            headers.extend(offered.map(|offered| ("padding-type-request", offered)));
            let accepted = client.connect("example.com:443", &headers).await;
            assert_eq!(accepted.status(), 200);
            let told = accepted.headers().get("padding-type-reply");
            assert_eq!(told.map(|value| value.to_str().unwrap()), reply);
            let padding = accepted.headers()["padding"].as_bytes();
            assert!((30..=61).contains(&padding.len()));
            let (unique, fill) = padding.split_at(16);
            assert!(unique.iter().all(|b| b"!#$()+<>?@[]^`{}".contains(b)));
            assert!(fill.iter().all(|&b| b == b'~'));
            let mut expected = vec!["date", "padding"];
            expected.extend(reply.map(|_| "padding-type-reply"));
            assert_eq!(names(&accepted), expected);
        }
    }
}

/// The start of a HEADERS frame of 60000 bytes that never comes whole.
const STALLED: [u8; 6] = [0x01, 0x80, 0x00, 0xea, 0x60, 0x00];

#[tokio::test]
async fn a_stranger_can_fill_3_mib_of_a_quic_connection() {
    let mut client = Client::h3().await;
    let wrong = basic("alice:two");
    let wrong = [("proxy-authorization", &*wrong)];
    let refused = client.connect("example.com:443", &wrong).await;
    assert_eq!(refused.status(), 407);
    let Wire::H3(_, connection) = &client.wire else {
        panic!("h3")
    };
    let sent = Arc::new(AtomicUsize::new(0));
    let mut uploads = Vec::new();
    for _ in 0..5 {
        let (mut send, recv) = connection.open_bi().await.unwrap();
        send.write_all(&STALLED).await.unwrap();
        let sent = sent.clone();
        uploads.push(tokio::spawn(async move {
            let _recv = recv;
            while let Ok(n) = send.write(&[0; 16 << 10]).await {
                sent.fetch_add(n, Ordering::SeqCst);
            }
        }));
    }
    let mut last = 0;
    loop {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let now = sent.load(Ordering::SeqCst);
        if now == last {
            break;
        }
        last = now;
    }
    assert!((2 << 20..=3 << 20).contains(&last), "{last}");
}

#[derive(Debug, Default)]
struct Tickets {
    kept: std::sync::Mutex<Vec<Tls13ClientSessionValue>>,
    came: tokio::sync::Notify,
}

impl ClientSessionStore for Tickets {
    fn set_kx_hint(&self, _: ServerName<'static>, _: rustls::NamedGroup) {}

    fn kx_hint(&self, _: &ServerName<'_>) -> Option<rustls::NamedGroup> {
        None
    }

    fn set_tls12_session(&self, _: ServerName<'static>, _: Tls12ClientSessionValue) {}

    fn tls12_session(&self, _: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
        None
    }

    fn remove_tls12_session(&self, _: &ServerName<'static>) {}

    fn insert_tls13_ticket(&self, _: ServerName<'static>, ticket: Tls13ClientSessionValue) {
        lock(&self.kept).push(ticket);
        self.came.notify_one();
    }

    fn take_tls13_ticket(&self, _: &ServerName<'static>) -> Option<Tls13ClientSessionValue> {
        lock(&self.kept).pop()
    }
}

#[tokio::test]
async fn a_returning_quic_client_gets_no_0_rtt() {
    let running = listen();
    let tickets = Arc::new(Tickets::default());
    let mut tls = client_tls();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    tls.enable_early_data = true;
    tls.resumption = Resumption::store(tickets.clone());
    let endpoint = endpoint_with("127.0.0.1:0".parse().unwrap(), tls);
    let first = endpoint.connect(running.addr, "localhost").unwrap();
    let _first = timeout(SOON, first).await.unwrap().unwrap();
    timeout(SOON, tickets.came.notified()).await.unwrap();
    let again = endpoint.connect(running.addr, "localhost").unwrap();
    assert!(again.into_0rtt().is_err());
}

#[tokio::test]
async fn an_authenticated_connection_answers_past_a_stalled_request() {
    let mut client = Client::h3().await;
    let auth = basic("alice:one");
    let auth = [("proxy-authorization", &*auth)];
    assert_eq!(client.connect("example.com:443", &auth).await.status(), 200);
    let Wire::H3(_, connection) = &client.wire else {
        panic!("h3")
    };
    let (mut stalled, _recv) = connection.open_bi().await.unwrap();
    stalled.write_all(&STALLED).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(client.connect("example.com:443", &auth).await.status(), 200);
}
