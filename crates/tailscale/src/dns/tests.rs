use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use concord_common::sync::lock;
use concord_common::waiters::Ticket;
use concord_common::{Address, BoxStream, PacketBuf, PacketSession, Tasks};
use concord_tls::server::{Certs, ClientAuth, ServerOptions, TlsServer};
use hickory_proto::op::{Message, OpCode};
use http::header::{CONTENT_TYPE, HOST};
use http::{Request, Response, Version};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::*;
use crate::magic::tests::{map, peer};
use crate::testing::TestEnv;
use crate::types::{IdentityEpoch, Install, Netmap, Peer};
use crate::wire::Prefix;

const ID: u16 = 0x1234;

fn query(name: &str, kind: RecordType) -> Vec<u8> {
    let mut message = Message::new(ID, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(name_of(name).unwrap(), kind));
    message.to_vec().unwrap()
}

fn answer(query: &[u8], ip: &str) -> Vec<u8> {
    let question = Question::read(query).unwrap();
    let record = address(ip.parse().unwrap());
    question
        .reply(ResponseCode::NoError, [record], None)
        .unwrap()
}

fn data(reply: &[u8]) -> (ResponseCode, Vec<String>) {
    let message = Message::from_vec(reply).unwrap();
    assert_eq!(message.metadata.id, ID);
    let answers = message.answers.iter();
    let data = answers.map(|record| record.data.to_string()).collect();
    (message.metadata.response_code, data)
}

async fn udp_resolver(replies: impl Fn(&[u8]) -> Vec<Vec<u8>> + Send + 'static) -> SocketAddr {
    let socket = TestEnv::new().bind_udp(false, 0).await.unwrap();
    let at = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0; 4096];
        loop {
            let (len, from) = socket.recv_from(&mut buf).await.unwrap();
            for reply in replies(&buf[..len]) {
                socket.send_to(&reply, from).await.unwrap();
            }
        }
    });
    at
}

async fn saying(ip: &'static str) -> Resolver {
    Resolver::Plain(udp_resolver(move |query| vec![answer(query, ip)]).await)
}

fn plan<U: Into<Upstream>>(routes: Vec<(&str, Vec<U>)>) -> DnsPlan {
    let hosts = [
        ("node.tail.ts.net", vec!["100.64.0.1", "fd7a:115c:a1e0::1"]),
        ("four.tail.ts.net", vec!["100.64.0.2"]),
    ];
    let hosts = hosts.map(|(name, addrs)| {
        let addrs = addrs.iter().map(|addr| addr.parse().unwrap()).collect();
        (name.to_owned(), addrs)
    });
    let routes = routes.into_iter();
    DnsPlan {
        hosts: hosts.into(),
        routes: routes
            .map(|(suffix, to)| (suffix.to_owned(), to.into_iter().map(Into::into).collect()))
            .collect(),
        ..DnsPlan::default()
    }
}

async fn split(plan: &DnsPlan, name: &str, kind: RecordType) -> (ResponseCode, Vec<String>) {
    let env = TestEnv::new();
    let reply = resolve(plan, &env, &doh().begin(), &query(name, kind), &|_| false).await;
    data(&reply.unwrap())
}

fn ok(data: &[&str]) -> (ResponseCode, Vec<String>) {
    let data = data.iter().map(|&data| data.to_owned()).collect();
    (ResponseCode::NoError, data)
}

fn nxdomain() -> (ResponseCode, Vec<String>) {
    (ResponseCode::NXDomain, Vec::new())
}

#[tokio::test]
async fn names_are_answered_from_the_hosts() {
    let plan = plan(vec![("tail.ts.net", Vec::<Resolver>::new())]);
    let node = "node.tail.ts.net";
    let a = split(&plan, "Node.Tail.TS.net", RecordType::A).await;
    assert_eq!(a, ok(&["100.64.0.1"]));
    let aaaa = split(&plan, node, RecordType::AAAA).await;
    assert_eq!(aaaa, ok(&["fd7a:115c:a1e0::1"]));
    let absent = split(&plan, "four.tail.ts.net", RecordType::AAAA).await;
    assert_eq!(absent, ok(&[]));
    let back = split(&plan, "1.0.64.100.in-addr.arpa", RecordType::PTR).await;
    assert_eq!(back, ok(&["node.tail.ts.net."]));
    let nibbles = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa";
    let back = split(&plan, nibbles, RecordType::PTR).await;
    assert_eq!(back, ok(&["node.tail.ts.net."]));
    let service = split(&plan, SERVICE_NAME, RecordType::A).await;
    assert_eq!(service, ok(&["100.100.100.100"]));
    let via = split(&plan, "10-0-0-1-via-7", RecordType::AAAA).await;
    assert_eq!(via, ok(&["fd7a:115c:a1e0:b1a:0:7:a00:1"]));
}

#[tokio::test]
async fn a_name_below_a_device_is_answered_only_where_the_device_has_subdomains() {
    let mut plan = plan(vec![("tail.ts.net", Vec::<Resolver>::new())]);
    let addrs = |list: &[&str]| list.iter().map(|addr| addr.parse().unwrap()).collect();
    let mut device = |name: &str, list: &[&str]| {
        plan.subdomains.insert(name.to_owned(), addrs(list));
    };
    device("node.tail.ts.net", &["100.64.0.1", "fd7a:115c:a1e0::1"]);
    device("near.node.tail.ts.net", &["100.64.0.3"]);
    // An extra record of the device's own name leaves its subdomains to the device.
    plan.hosts
        .insert("node.tail.ts.net".into(), addrs(&["192.0.2.9"]));
    plan.hosts
        .insert("own.node.tail.ts.net".into(), addrs(&["192.0.2.8"]));

    for (name, answer) in [
        ("App.Node.tail.ts.net", ok(&["100.64.0.1"])),
        ("a.b.c.node.tail.ts.net", ok(&["100.64.0.1"])),
        ("x.near.node.tail.ts.net", ok(&["100.64.0.3"])),
        ("node.tail.ts.net", ok(&["192.0.2.9"])),
        ("own.node.tail.ts.net", ok(&["192.0.2.8"])),
        ("app.four.tail.ts.net", nxdomain()),
        ("gone.tail.ts.net", nxdomain()),
    ] {
        assert_eq!(split(&plan, name, RecordType::A).await, answer, "{name}");
    }
    let below = |kind| split(&plan, "app.node.tail.ts.net", kind);
    assert_eq!(below(RecordType::AAAA).await, ok(&["fd7a:115c:a1e0::1"]));
    assert_eq!(below(RecordType::TXT).await, ok(&[]));
    let near = split(&plan, "x.near.node.tail.ts.net", RecordType::AAAA).await;
    assert_eq!(near, ok(&[]));
}

#[tokio::test]
async fn a_route_without_a_resolver_is_authoritative() {
    let plan = plan(vec![
        ("tail.ts.net", Vec::new()),
        ("ts.net", vec![saying("192.0.2.1").await]),
    ]);
    let query = query("gone.tail.ts.net", RecordType::A);
    let in_tailnet = &|_| false;
    let reply = resolve(&plan, &TestEnv::new(), &doh().begin(), &query, in_tailnet)
        .await
        .unwrap();
    assert_eq!(data(&reply), nxdomain());
    let message = Message::from_vec(&reply).unwrap();
    let zone: Vec<_> = message.authorities.iter().collect();
    assert_eq!(zone.len(), 1);
    assert_eq!(zone[0].record_type(), RecordType::SOA);
}

#[tokio::test]
async fn the_longest_suffix_wins() {
    let plan = plan(vec![
        ("lab.corp.example", vec![saying("192.0.2.2").await]),
        ("corp.example", vec![saying("192.0.2.1").await]),
    ]);
    let lab = split(&plan, "a.lab.corp.example", RecordType::A).await;
    assert_eq!(lab, ok(&["192.0.2.2"]));
    let corp = split(&plan, "a.corp.example", RecordType::A).await;
    assert_eq!(corp, ok(&["192.0.2.1"]));
    let beside = split(&plan, "xcorp.example", RecordType::A).await;
    assert_eq!(beside, nxdomain());
}

#[tokio::test]
async fn a_silent_resolver_does_not_delay_another() {
    let silent = Resolver::Plain(udp_resolver(|_| Vec::new()).await);
    let routes = vec![("corp.example", vec![silent, saying("192.0.2.1").await])];
    let plan = plan(routes);
    let start = Instant::now();
    let reply = split(&plan, "a.corp.example", RecordType::A).await;
    assert_eq!(reply, ok(&["192.0.2.1"]));
    assert!(start.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
async fn a_resolver_is_asked_in_its_turn_and_a_refusal_waits_for_the_last() {
    let refusing = udp_resolver(|query| {
        let question = Question::read(query).unwrap();
        vec![question.reply(ResponseCode::Refused, None, None).unwrap()]
    });
    let later = Upstream {
        resolver: saying("192.0.2.1").await,
        after: Duration::from_millis(2300),
    };
    let first = Upstream::from(Resolver::Plain(refusing.await));
    let plan = plan(vec![("corp.example", vec![later, first])]);
    let start = Instant::now();
    let reply = split(&plan, "a.corp.example", RecordType::A).await;
    assert_eq!(reply, ok(&["192.0.2.1"]));
    assert!(start.elapsed() >= Duration::from_millis(2300));
}

#[tokio::test]
async fn a_reply_with_another_id_is_ignored() {
    let forging = udp_resolver(|query| {
        let mut forged = answer(query, "192.0.2.66");
        forged[1] ^= 1;
        vec![forged, answer(query, "192.0.2.1")]
    })
    .await;
    let routes = vec![("corp.example", vec![Resolver::Plain(forging)])];
    let plan = plan(routes);
    let reply = split(&plan, "a.corp.example", RecordType::A).await;
    assert_eq!(reply, ok(&["192.0.2.1"]));
}

#[tokio::test]
async fn a_truncated_answer_is_asked_again_over_tcp() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap();
    let socket = TestEnv::new().bind_udp(false, at.port()).await.unwrap();
    tokio::spawn(async move {
        let mut buf = [0; 4096];
        let (len, from) = socket.recv_from(&mut buf).await.unwrap();
        let mut cut = answer(&buf[..len], "192.0.2.66");
        cut[2] |= 0x02;
        socket.send_to(&cut, from).await.unwrap();
    });
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut query = vec![0; usize::from(stream.read_u16().await.unwrap())];
        stream.read_exact(&mut query).await.unwrap();
        let reply = answer(&query, "192.0.2.1");
        let len = u16::try_from(reply.len()).unwrap();
        stream.write_u16(len).await.unwrap();
        stream.write_all(&reply).await.unwrap();
    });
    let routes = vec![("corp.example", vec![Resolver::Plain(at)])];
    let plan = plan(routes);
    let name = "a.corp.example";
    let reply = split(&plan, name, RecordType::A).await;
    assert_eq!(reply, ok(&["192.0.2.1"]));
}

#[tokio::test]
async fn a_tailnet_resolver_is_asked_through_the_tailnet() {
    let env = TestEnv::new();
    let asked = Arc::new(tokio::sync::Notify::new());
    let heard = asked.clone();
    env.on_udp_tailnet(move || {
        heard.notify_one();
        async { Err(io::ErrorKind::NetworkUnreachable.into()) }
    });
    let to = "100.64.0.9:53".parse().unwrap();
    let routes = vec![("corp.example", vec![Resolver::Plain(to)])];
    let plan = plan(routes);
    let in_tailnet = &|_| true;
    let query = query("a.corp.example", RecordType::A);
    let reply = resolve(&plan, &env, &doh().begin(), &query, in_tailnet)
        .await
        .unwrap();
    assert_eq!(data(&reply).0, ResponseCode::ServFail);
    asked.notified().await;
    assert!(env.dialed().is_empty());
}

#[test]
fn an_advertised_size_is_clamped() {
    let mut message = query("a.example", RecordType::A);
    message[11] = 1;
    message.extend_from_slice(&[0, 0, 41, 0xff, 0xff, 0, 0, 0, 0, 0, 0]);
    super::forward::clamp_size(&mut message);
    assert_eq!(message[message.len() - 8..message.len() - 6], [0x0f, 0xff]);
}

/// The one record of the type asked for, with the data of a service binding.
fn of_its_type(query: &[u8]) -> Vec<u8> {
    let kind = Question::read(query).unwrap().kind();
    let mut reply = query.to_vec();
    reply[2] |= 0x80;
    reply[7] = 1;
    reply.extend([0xc0, 0x0c]);
    reply.extend(u16::from(kind).to_be_bytes());
    // IN, for a minute; priority 1, the root as the target, no parameters.
    reply.extend([0, 1, 0, 0, 0, 60, 0, 3, 0, 1, 0]);
    reply
}

/// The types of the records a split route's server gives for one of `kind`.
async fn asked_for(kind: RecordType) -> Vec<RecordType> {
    let server = Resolver::Plain(udp_resolver(|query| vec![of_its_type(query)]).await);
    let routes = vec![("tail.ts.net", Vec::new()), ("corp.example", vec![server])];
    let plan = plan(routes);
    let in_tailnet = &|_| false;
    let query = query("svc.corp.example", kind);
    let reply = resolve(&plan, &TestEnv::new(), &doh().begin(), &query, in_tailnet)
        .await
        .unwrap();
    let message = Message::from_vec(&reply).unwrap();
    assert_eq!(message.metadata.response_code, ResponseCode::NoError);
    message.answers.iter().map(Record::record_type).collect()
}

#[tokio::test]
async fn an_https_record_is_asked_of_a_split_route() {
    assert_eq!(asked_for(RecordType::HTTPS).await, [RecordType::HTTPS]);
}

#[tokio::test]
async fn a_record_type_without_a_name_is_asked_and_answered() {
    let unnamed = RecordType::from(65280_u16);
    assert_eq!(asked_for(unnamed).await, [unnamed]);
}

#[tokio::test]
async fn a_reverse_lookup_is_answered_here_or_by_its_split_route() {
    let asks = Arc::new(AtomicUsize::new(0));
    let seen = asks.clone();
    let server = udp_resolver(move |query| {
        seen.fetch_add(1, Ordering::SeqCst);
        let question = Question::read(query).unwrap();
        let far = RData::PTR(PTR(name_of("far.corp.example").unwrap()));
        let reply = question.reply(ResponseCode::NoError, [far], None);
        vec![reply.unwrap()]
    })
    .await;
    let routed = || vec![Resolver::Plain(server)];
    let plan = plan(vec![
        ("tail.ts.net", Vec::new()),
        ("corp.example", routed()),
        ("64.100.in-addr.arpa", Vec::new()),
        ("10.in-addr.arpa", routed()),
    ]);
    let reverse = |name: &'static str| split(&plan, name, RecordType::PTR);

    for name in [
        "node.tail.ts.net",
        "gone.tail.ts.net",
        "example.com",
        "8.8.8.8.in-addr.arpa",
        "9.0.64.100.in-addr.arpa",
    ] {
        assert_eq!(reverse(name).await, nxdomain(), "{name}");
    }
    assert_eq!(asks.load(Ordering::SeqCst), 0);

    let far = ok(&["far.corp.example."]);
    assert_eq!(reverse("svc.corp.example").await, far);
    assert_eq!(reverse("3.0.0.10.in-addr.arpa").await, far);
    assert_eq!(asks.load(Ordering::SeqCst), 2);
    let browse = reverse("b._dns-sd._udp.0.0.10.in-addr.arpa").await;
    assert_eq!(browse, nxdomain());
    assert_eq!(asks.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_resolver_is_asked_from_a_socket_of_the_environments() {
    let asks = Arc::new(AtomicUsize::new(0));
    let seen = asks.clone();
    let server = udp_resolver(move |query| {
        seen.fetch_add(1, Ordering::SeqCst);
        vec![answer(query, "192.0.2.1")]
    })
    .await;
    let plan = plan(vec![("corp.example", vec![Resolver::Plain(server)])]);
    let env = TestEnv::new();
    let in_tailnet = &|_| false;
    let query = query("a.corp.example", RecordType::A);
    let reply = resolve(&plan, &env, &doh().begin(), &query, in_tailnet)
        .await
        .unwrap();
    assert_eq!(data(&reply), ok(&["192.0.2.1"]));

    env.refuse_udp();
    let reply = resolve(&plan, &env, &doh().begin(), &query, in_tailnet)
        .await
        .unwrap();
    assert_eq!(data(&reply).0, ResponseCode::ServFail);
    assert_eq!(asks.load(Ordering::SeqCst), 1);
}

/// A tailnet resolver's datagrams: it answers there only if `answers`.
struct Datagrams {
    to: SocketAddr,
    answers: bool,
    sent: mpsc::UnboundedSender<Vec<u8>>,
    replies: Mutex<mpsc::UnboundedReceiver<Vec<u8>>>,
}

impl PacketSession for Datagrams {
    fn poll_send_with(
        &self,
        _: &mut Context<'_>,
        _: Option<&mut Ticket>,
        packet: &mut PacketBuf,
        to: &Address,
    ) -> Poll<io::Result<()>> {
        assert_eq!(*to, Address::Socket(self.to));
        if self.answers {
            let _ = self.sent.send(answer(packet.as_slice(), "10.1.0.9"));
        }
        Poll::Ready(Ok(()))
    }

    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut PacketBuf) -> Poll<io::Result<Address>> {
        let reply = ready!(lock(&self.replies).poll_recv(cx));
        buf.extend_from_slice(&reply.ok_or(io::ErrorKind::BrokenPipe)?);
        Poll::Ready(Ok(Address::Socket(self.to)))
    }
}

/// A tailnet resolver's end of one stream.
fn over_a_stream() -> BoxStream {
    let (near, mut far) = tokio::io::duplex(4096);
    tokio::spawn(async move {
        let mut query = vec![0; usize::from(far.read_u16().await.unwrap())];
        far.read_exact(&mut query).await.unwrap();
        let reply = answer(&query, "10.1.0.9");
        let len = u16::try_from(reply.len()).unwrap();
        far.write_u16(len).await.unwrap();
        far.write_all(&reply).await.unwrap();
    });
    Box::new(near)
}

#[tokio::test]
async fn a_tailnet_resolver_answers_over_datagrams_or_a_stream() {
    for datagrams in [true, false] {
        let env = TestEnv::new();
        let to: SocketAddr = "100.64.0.9:53".parse().unwrap();
        env.on_udp_tailnet(move || {
            let (sent, replies) = mpsc::unbounded_channel();
            let session: Arc<dyn PacketSession> = Arc::new(Datagrams {
                to,
                answers: datagrams,
                sent,
                replies: Mutex::new(replies),
            });
            async move { Ok(session) }
        });
        env.on_dial_tailnet(move |_| {
            let stream = (!datagrams).then(over_a_stream);
            async move { stream.ok_or_else(|| io::ErrorKind::ConnectionRefused.into()) }
        });
        let plan = plan(vec![("corp.example", vec![Resolver::Plain(to)])]);
        let in_tailnet = &|_| true;
        let query = query("db.corp.example", RecordType::A);
        let reply = resolve(&plan, &env, &doh().begin(), &query, in_tailnet)
            .await
            .unwrap();
        assert_eq!(data(&reply), ok(&["10.1.0.9"]), "datagrams: {datagrams}");
        assert!(env.dialed().is_empty());
    }
}

/// What the server saw: the start of the TLS hello, and the request's version and host.
type Heard = (Vec<u8>, Version, String);

/// Gives its port and certificate, what it saw first, and how many connections it has taken. It
/// closes a connection at request number `fails_at` of it.
async fn doh_server(
    alpn: &str,
    fails_at: usize,
) -> (u16, String, oneshot::Receiver<Heard>, Arc<AtomicUsize>) {
    let made = rcgen::generate_simple_self_signed(vec!["doh.test".to_owned()]).unwrap();
    let (pem, key) = (made.cert.pem(), made.signing_key.serialize_pem());
    let tls = TlsServer::new(&ServerOptions {
        certs: Arc::new(Certs::new(pem.as_bytes(), key.as_bytes()).unwrap()),
        client_auth: ClientAuth::None,
        client_ca_pem: None,
        alpn: vec![alpn.as_bytes().to_vec()],
    })
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (heard, seen) = oneshot::channel();
    let heard = Arc::new(Mutex::new(Some(heard)));
    let taken = Arc::new(AtomicUsize::new(0));
    let count = taken.clone();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            count.fetch_add(1, Ordering::SeqCst);
            let mut hello = vec![0; 4096];
            let len = stream.peek(&mut hello).await.unwrap();
            hello.truncate(len);
            let stream = tls.accept(stream).await.unwrap();
            let by_h2 = stream.alpn() == Some(b"h2");
            let heard = heard.clone();
            let asked = AtomicUsize::new(0);
            let service = service_fn(move |request: Request<Incoming>| {
                let host = match request.uri().authority() {
                    Some(authority) => authority.to_string(),
                    None => request.headers()[HOST].to_str().unwrap().to_owned(),
                };
                if let Some(heard) = lock(&heard).take() {
                    let _ = heard.send((hello.clone(), request.version(), host));
                }
                let fails = asked.fetch_add(1, Ordering::SeqCst) + 1 == fails_at;
                async move {
                    if fails {
                        return Err(io::Error::from(io::ErrorKind::ConnectionReset));
                    }
                    let query = request.into_body().collect().await.unwrap().to_bytes();
                    let response =
                        Response::builder().header(CONTENT_TYPE, "application/dns-message");
                    let body = Full::new(Bytes::from(answer(&query, "192.0.2.1")));
                    Ok(response.body(body).unwrap())
                }
            });
            let io = TokioIo::new(stream);
            tokio::spawn(async move {
                if by_h2 {
                    let tasks = Tasks::current(TaskTracker::new(), CancellationToken::new());
                    let _ = http2::Builder::new(tasks)
                        .serve_connection(io, service)
                        .await;
                } else {
                    let _ = http1::Builder::new().serve_connection(io, service).await;
                }
            });
        }
    });
    (port, pem, seen, taken)
}

fn doh() -> Arc<Connections> {
    Connections::new(Tasks::current(TaskTracker::new(), CancellationToken::new()))
}

#[tokio::test]
async fn an_http_resolver_is_dialed_at_its_addresses_and_verified_by_its_name() {
    for (alpn, version) in [("h2", Version::HTTP_2), ("http/1.1", Version::HTTP_11)] {
        let (port, pem, seen, _) = doh_server(alpn, 0).await;
        let env = TestEnv::trusting(&pem);
        env.refuse("127.0.0.2");
        let resolver = Resolver::Http {
            url: format!("https://doh.test:{port}/dns-query"),
            addrs: vec!["127.0.0.2".parse().unwrap(), "127.0.0.1".parse().unwrap()],
        };
        let plan = plan(vec![("corp.example", vec![resolver])]);
        let query = query("a.corp.example", RecordType::A);
        let reply = resolve(&plan, &env, &doh().begin(), &query, &|_| false)
            .await
            .unwrap();
        assert_eq!(data(&reply), ok(&["192.0.2.1"]));
        let dialed = ["127.0.0.2", "127.0.0.1"].map(|addr| (addr.to_owned(), port));
        assert_eq!(env.dialed(), dialed);
        let (hello, used, host) = seen.await.unwrap();
        assert_eq!((used, host), (version, format!("doh.test:{port}")));
        // `supported_versions` with TLS 1.3 alone.
        let only_tls13 = [0, 0x2b, 0, 3, 2, 3, 4];
        assert!(
            hello
                .windows(only_tls13.len())
                .any(|part| part == only_tls13)
        );
    }
}

#[tokio::test]
async fn an_http_connection_serves_the_queries_of_ten_seconds_on_one_network() {
    for alpn in ["h2", "http/1.1"] {
        let (port, pem, _seen, taken) = doh_server(alpn, 4).await;
        let env = TestEnv::trusting(&pem);
        let resolver = Resolver::Http {
            url: format!("https://doh.test:{port}/dns-query"),
            addrs: vec!["127.0.0.1".parse().unwrap()],
        };
        let plan = plan(vec![("corp.example", vec![resolver])]);
        let query = query("a.corp.example", RecordType::A);
        let doh = doh();
        let ask = async || {
            let reply = resolve(&plan, &env, &doh.begin(), &query, &|_| false).await;
            assert_eq!(data(&reply.unwrap()), ok(&["192.0.2.1"]), "{alpn}");
            taken.load(Ordering::SeqCst)
        };
        assert_eq!([ask().await, ask().await, ask().await], [1; 3], "{alpn}");
        assert_eq!(ask().await, 2, "{alpn}: the server ended the first");
        assert_eq!(ask().await, 2, "{alpn}");

        doh.reset();
        assert_eq!([ask().await, ask().await], [3; 2], "{alpn}: a new network");

        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(11)).await;
        tokio::time::resume();
        assert_eq!(ask().await, 4, "{alpn}: kept while idle");

        let install = |routes: Vec<Prefix>, epoch| {
            let other = Peer { routes, ..peer() };
            let map = Netmap {
                dns: plan.clone(),
                ..map(vec![other])
            };
            let (version, map) = (1, Some(Arc::new(map)));
            Install {
                version,
                epoch,
                map,
            }
        };
        let epoch = IdentityEpoch::default();
        let routed = || vec!["127.0.0.0/8".parse().unwrap()];
        let elsewhere = || vec!["10.0.0.0/8".parse().unwrap()];
        doh.follow(&install(vec![], epoch), &install(elsewhere(), epoch));
        assert_eq!(ask().await, 4, "{alpn}: the way is the same");
        let begun = doh.begin();
        doh.follow(&install(elsewhere(), epoch), &install(routed(), epoch));
        let reply = resolve(&plan, &env, &begun, &query, &|_| false).await;
        assert!(reply.is_ok());
        assert_eq!(ask().await, 6, "{alpn}: kept one made for the old map");
        doh.follow(&install(routed(), epoch), &install(routed(), epoch.next()));
        assert_eq!(ask().await, 7, "{alpn}: kept for another identity");
    }
}
