#![allow(
    clippy::disallowed_methods,
    clippy::unwrap_used,
    reason = "tests use loopback peers"
)]

use std::any::Any;
use std::future::{Future, poll_fn};
use std::io;
use std::pin::Pin;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::{Bytes, BytesMut};
use concord_common::{BoxStream, ClockOffset};
use concord_config::listener::TcpTls;
use concord_netstack::wire::{L4Checksum, build_udp};
use concord_platform::HomeDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

use super::*;
use crate::connect_ip::address::Control;
use crate::connect_ip::datagram::HEADER_MAX;
use crate::connect_ip::link::{Dialect, Inbox, LinkSend, link};
use crate::server::quic_testing::{Flows, Running, inbound_cx, unnamed_tls};
use crate::server::{Carried, Keep};

const SOON: Duration = Duration::from_secs(10);
const OUTSIDE: &str = "198.51.100.7";

async fn soon<T>(what: &str, done: impl Future<Output = T>) -> T {
    let ended = timeout(SOON, done).await;
    ended.unwrap_or_else(|_| panic!("never: {what}"))
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn basic(credentials: &str) -> String {
    format!("Basic {}", STANDARD.encode(credentials))
}

fn udp(src: IpAddr, dst: IpAddr, payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0; 28 + payload.len()];
    let (src, dst) = ((src, 1000).into(), (dst, 2000).into());
    build_udp(&mut packet, src, dst, payload, L4Checksum::Full).unwrap();
    packet
}

/// Stands in for the engine's stacks and leaves each port to the test.
#[derive(Default)]
struct Ports(Mutex<Vec<Arc<TunnelPort>>>);

impl TunnelStacks for Ports {
    fn run(&self, port: TunnelPort, _cx: Arc<InboundCx>) {
        lock(&self.0).push(Arc::new(port));
    }
}

async fn at_stack(port: &TunnelPort) -> Vec<u8> {
    let mut packet = vec![0; 2048];
    let received = poll_fn(|cx| port.poll_recv(cx, &mut packet));
    let len = soon("a packet at the stack", received).await.unwrap();
    packet.truncate(len);
    packet
}

struct Server {
    ports: Arc<Ports>,
    stream: Option<Arc<dyn StreamService>>,
    quic: Option<Running>,
    cx: Arc<InboundCx>,
}

impl Server {
    /// Over plain TCP, for HTTP/2 and HTTP/1.1.
    fn plain(address: &str) -> Server {
        Self::start(address, false)
    }

    fn h3(address: &str) -> Server {
        Self::start(address, true)
    }

    fn start(address: &str, h3: bool) -> Server {
        let users = [("alice", "one"), ("bob", "two")];
        let def = MasqueServer {
            users: users
                .map(|(name, password)| (name.into(), password.into()))
                .into(),
            tls: h3.then(|| TcpTls {
                tls: unnamed_tls(),
                ech_key: String::new(),
            }),
            path: String::new(),
            address: vec![address.parse().unwrap()],
            advertise_routes: Vec::new(),
            mtu: 0,
            versions: HttpVersions {
                h1: !h3,
                h2: !h3,
                h3,
            },
        };
        let dir = tempfile::tempdir().unwrap();
        let ports = Arc::new(Ports::default());
        let stacks: Arc<dyn TunnelStacks> = ports.clone();
        let cx = inbound_cx(Arc::new(Flows::default()));
        let env = &mut ServerEnv {
            home: &Arc::new(HomeDir::new(dir.path())),
            tasks: &cx.tasks,
            keep: &Keep::Named("in".into()),
            installed: &Carried::default(),
            carried: &mut Carried::default(),
            clock: &Arc::new(ClockOffset::default()),
            resolver: None,
            trust: None,
            tunnels: Some(&stacks),
        };
        let protocol = build(&def, env).unwrap();
        let quic = protocol.udp.map(|udp| {
            let OnUdp::Endpoint(service) = udp else {
                panic!("no endpoint")
            };
            Running::start(service)
        });
        Server {
            ports,
            stream: protocol.stream,
            quic,
            cx,
        }
    }

    fn port(&self) -> Arc<TunnelPort> {
        lock(&self.ports.0).last().unwrap().clone()
    }

    /// Served for as long as the listener lets a client take to authenticate.
    async fn tcp(&self) -> TcpStream {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local = listener.local_addr().unwrap();
        let near = TcpStream::connect(local).await.unwrap();
        let (far, src) = listener.accept().await.unwrap();
        let service = self.stream.clone().unwrap();
        let serving = service.serve(far, Peer { src, local }, self.cx.clone());
        tokio::spawn(timeout(HANDSHAKE_TIMEOUT, serving));
        near
    }

    /// Alice's tunnel to `target` over HTTP/1.1, or the status that refuses it.
    async fn tunnel(&self, target: &str) -> Result<Tunneled, u16> {
        let mut stream = self.tcp().await;
        let auth = basic("alice:one");
        let request = format!(
            "GET /.well-known/masque/ip/{target}/*/ HTTP/1.1\r\nHost: localhost\r\n\
             Connection: Upgrade\r\nUpgrade: connect-ip\r\nAuthorization: {auth}\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let byte = soon("an answer", stream.read_u8()).await;
            head.push(byte.unwrap());
        }
        let head = String::from_utf8(head).unwrap();
        let status: u16 = head.split(' ').nth(1).unwrap().parse().unwrap();
        if status != 101 {
            return Err(status);
        }
        let stream: BoxStream = Box::new(stream);
        let (send, recv) = link(stream, None, Dialect::Standard);
        let (to_packets, packets) = mpsc::unbounded_channel();
        let (to_addresses, mut addresses) = mpsc::unbounded_channel();
        let inbox = Received {
            packets: to_packets,
            addresses: to_addresses,
        };
        let reading = tokio::spawn(async move { recv.run(&inbox).await });
        let address = soon("an address", addresses.recv()).await.unwrap();
        Ok(Tunneled {
            address,
            send,
            packets,
            reading,
        })
    }

    async fn client(&self) -> Client {
        let Some(quic) = &self.quic else {
            let handshake = h2::client::handshake(self.tcp().await);
            let (requests, connection) = handshake.await.unwrap();
            let connection = tokio::spawn(connection);
            let extended = async {
                while !requests.is_extended_connect_protocol_enabled() {
                    sleep(Duration::from_millis(5)).await;
                }
            };
            soon("the server's SETTINGS", extended).await;
            return Client {
                requests: Requests::H2(requests),
                closed: Box::pin(async move { drop(connection.await) }),
            };
        };
        let connection = quic.connect(b"h3").await;
        let carrier = h3_quinn::Connection::new(connection.clone());
        let (mut driver, requests) = h3::client::new(carrier).await.unwrap();
        tokio::spawn(async move { poll_fn(|cx| driver.poll_close(cx)).await });
        Client {
            requests: Requests::H3(requests),
            closed: Box::pin(async move {
                let why = connection.closed().await;
                let by_server = matches!(why, quinn::ConnectionError::ApplicationClosed(_));
                assert!(by_server, "{why}");
            }),
        }
    }
}

struct Received {
    packets: mpsc::UnboundedSender<Packet>,
    addresses: mpsc::UnboundedSender<IpAddr>,
}

impl Inbox for Received {
    async fn packet(&self, packet: Packet) -> io::Result<()> {
        let _ = self.packets.send(packet);
        Ok(())
    }

    async fn control(&self, control: Control) -> io::Result<()> {
        if let Control::Assign(given) = control {
            for given in given {
                let _ = self.addresses.send(given.prefix.ip());
            }
        }
        Ok(())
    }
}

struct Tunneled {
    address: IpAddr,
    send: LinkSend,
    packets: mpsc::UnboundedReceiver<Packet>,
    reading: JoinHandle<io::Error>,
}

impl Tunneled {
    async fn send(&mut self, packet: &[u8]) {
        let mut framed = BytesMut::zeroed(HEADER_MAX);
        framed.extend_from_slice(packet);
        let sent = self.send.packet(Packet::from_bytes(framed), &[]).await;
        assert!(sent.unwrap().is_none());
        self.send.flush().await.unwrap();
    }

    async fn recv(&mut self) -> Packet {
        let packet = soon("a packet at the client", self.packets.recv()).await;
        packet.unwrap()
    }

    async fn close(self) {
        self.reading.abort();
        let _ = self.reading.await;
    }
}

enum Requests {
    H2(h2::client::SendRequest<Bytes>),
    H3(h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>),
}

/// One connection that carries many requests.
struct Client {
    requests: Requests,
    closed: Pin<Box<dyn Future<Output = ()>>>,
}

impl Client {
    /// The status, and the request, which stays open while that is held.
    async fn ask(&mut self, credentials: Option<&str>) -> (u16, Box<dyn Any>) {
        let mut request = Request::connect("https://localhost/.well-known/masque/ip/*/*/");
        if let Some(credentials) = credentials {
            request = request.header(AUTHORIZATION, basic(credentials));
        }
        let mut request = request.body(()).unwrap();
        let answered = async {
            match &mut self.requests {
                Requests::H2(requests) => {
                    let protocol = h2::ext::Protocol::from_static(PROTOCOL);
                    request.extensions_mut().insert(protocol);
                    let (response, send) = requests.send_request(request, false).unwrap();
                    let response = response.await.unwrap();
                    let status = response.status().as_u16();
                    (status, Box::new((send, response)) as Box<dyn Any>)
                }
                Requests::H3(requests) => {
                    let protocol = h3::ext::Protocol::CONNECT_IP;
                    request.extensions_mut().insert(protocol);
                    let mut stream = requests.send_request(request).await.unwrap();
                    let response = stream.recv_response().await.unwrap();
                    let status = response.status().as_u16();
                    (status, Box::new(stream) as Box<dyn Any>)
                }
            }
        };
        soon("an answer", answered).await
    }
}

#[tokio::test]
async fn packets_go_on_only_from_the_address_the_client_was_given() {
    let server = Server::plain("10.0.0.1/24");
    let mut first = server.tunnel("*").await.unwrap();
    let mut second = server.tunnel("*").await.unwrap();
    let own = first.address;
    for dst in [ip(OUTSIDE), second.address] {
        for src in [second.address, ip("10.0.0.1"), ip("198.51.100.8")] {
            first.send(&udp(src, dst, b"forged")).await;
        }
        first.send(&udp(own, dst, b"own")).await;
    }
    let onward = at_stack(&server.port()).await;
    assert_eq!(onward, udp(own, ip(OUTSIDE), b"own"));
    assert!(second.recv().await.ends_with(b"own"));
}

#[tokio::test]
async fn a_client_gets_packets_only_from_where_it_asked_to_reach() {
    let server = Server::plain("10.0.0.1/24");
    let mut other = server.tunnel("*").await.unwrap();
    let mut narrow = server.tunnel(OUTSIDE).await.unwrap();
    let port = server.port();
    let unasked = udp(other.address, narrow.address, b"unasked");
    other.send(&unasked).await;
    let after = udp(other.address, ip(OUTSIDE), b"after");
    other.send(&after).await;
    assert_eq!(at_stack(&port).await, after);
    port.send(&udp(ip("198.51.100.8"), narrow.address, b"unasked"));
    let asked = udp(ip(OUTSIDE), narrow.address, b"asked for");
    port.send(&asked);
    assert_eq!(narrow.recv().await[..], asked);
}

#[tokio::test]
async fn an_address_goes_to_another_client_once_its_session_has_ended() {
    let server = Server::plain("10.0.0.1/30");
    let first = server.tunnel("*").await.unwrap();
    assert_eq!(first.address, ip("10.0.0.2"));
    assert_eq!(server.tunnel("*").await.err(), Some(503));
    first.close().await;
    let again = async {
        loop {
            match server.tunnel("*").await {
                Ok(next) => return next,
                Err(status) => assert_eq!(status, 503),
            }
            sleep(Duration::from_millis(5)).await;
        }
    };
    let next = soon("the address given again", again).await;
    assert_eq!(next.address, ip("10.0.0.2"));
}

#[tokio::test]
async fn each_request_signs_in_for_itself() {
    for server in [Server::plain("10.0.0.1/24"), Server::h3("10.0.0.1/24")] {
        let mut client = server.client().await;
        let (accepted, _alice) = client.ask(Some("alice:one")).await;
        assert_eq!(accepted, 200);
        for wrong in [None, Some("alice:two"), Some("nobody:one")] {
            assert_eq!(client.ask(wrong).await.0, 401, "{wrong:?}");
        }
        let (accepted, _bob) = client.ask(Some("bob:two")).await;
        assert_eq!(accepted, 200);
        let user = |addr: &str| {
            let port = lock(&server.ports.0).last().cloned()?;
            port.clients().inbound(ip(addr))?.user.clone()
        };
        let named = async {
            while user("10.0.0.3").is_none() {
                sleep(Duration::from_millis(5)).await;
            }
        };
        soon("the second tunnel", named).await;
        assert_eq!(user("10.0.0.2").as_deref(), Some("alice"));
        assert_eq!(user("10.0.0.3").as_deref(), Some("bob"));
    }
}

#[tokio::test]
async fn a_client_that_does_not_sign_in_is_cut_off() {
    for server in [Server::plain("10.0.0.1/24"), Server::h3("10.0.0.1/24")] {
        let mut known = server.client().await;
        let (accepted, _tunnel) = known.ask(Some("alice:one")).await;
        assert_eq!(accepted, 200);
        let silent = server.client().await;
        let mut wrong = server.client().await;
        assert_eq!(wrong.ask(Some("alice:two")).await.0, 401);

        tokio::time::pause();
        tokio::time::advance(HANDSHAKE_TIMEOUT + Duration::from_secs(1)).await;
        tokio::time::resume();
        for stranger in [silent, wrong] {
            soon("a stranger cut off", stranger.closed).await;
        }
        let (accepted, _tunnel) = known.ask(Some("alice:one")).await;
        assert_eq!(accepted, 200);
    }
}
