#![allow(
    clippy::disallowed_methods,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "tests use loopback peers and fixed wire shapes"
)]

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use concord_common::{Address, DialCx, Initiator, Outbound, PacketBuf, PacketSession, send_packet};
use concord_config::proxy::ProxyKind;
use concord_config::{Capabilities, ProxyParse, parse_proxy};
use concord_test_support::{localhost_tls, port_to_bind_later};
use concord_tls::TrustStore;
use concord_transport::HeadReader;
use http::StatusCode;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

use crate::connect_ip::capsule;
use crate::ctx::BuildCtx;
use crate::testing::{quic_server_config, test_env, test_tasks};

const LIMIT: Duration = Duration::from_secs(10);
const TARGET: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 200)), 9);

async fn within<T>(what: &str, work: impl Future<Output = T>) -> T {
    let done = tokio::time::timeout(LIMIT, work).await;
    done.unwrap_or_else(|_| panic!("{what}: not within ten seconds"))
}

/// What a server's HTTP/3 does.
#[derive(Clone, Copy)]
enum Http3 {
    Answers(StatusCode),
    NoExtendedConnect,
    ClosesBeforeSettings,
}

impl Http3 {
    async fn serve(self, conn: quinn::Connection) {
        match self {
            Http3::Answers(status) => {
                let mut requests = h3::server::builder()
                    .enable_extended_connect(true)
                    .enable_datagram(true)
                    .build::<_, Bytes>(h3_quinn::Connection::new(conn))
                    .await
                    .unwrap();
                while let Ok(Some(request)) = requests.accept().await {
                    let (_, mut stream) = request.resolve_request().await.unwrap();
                    let response = http::Response::builder().status(status).body(()).unwrap();
                    stream.send_response(response).await.unwrap();
                    stream.finish().await.unwrap();
                }
            }
            Http3::NoExtendedConnect => {
                let mut control = conn.open_uni().await.unwrap();
                control.write_all(&[0x00, 0x04, 0x00]).await.unwrap();
                conn.closed().await;
            }
            Http3::ClosesBeforeSettings => {
                let _control = conn.accept_uni().await.unwrap();
                conn.close(0u32.into(), b"");
            }
        }
    }
}

/// A server that opens tunnels over HTTP/1.1, whatever its HTTP/3 does.
struct Server {
    port: u16,
    http3: Arc<AtomicUsize>,
    tunnels: mpsc::UnboundedReceiver<Tunnel>,
    _tasks: tokio::task::JoinSet<()>,
}

impl Server {
    async fn start(http3: Http3) -> Self {
        let port = port_to_bind_later();
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let tcp = TcpListener::bind(addr).await.unwrap();
        let udp = quinn::Endpoint::server(quic_server_config(b"h3", |_| {}), addr).unwrap();
        let connections = Arc::new(AtomicUsize::new(0));
        let mut tasks = tokio::task::JoinSet::new();
        let count = connections.clone();
        tasks.spawn(async move {
            while let Some(incoming) = udp.accept().await {
                let conn = incoming.await.unwrap();
                count.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(http3.serve(conn));
            }
        });
        let (opened, tunnels) = mpsc::unbounded_channel();
        let (mut tls, _) = localhost_tls(rustls::DEFAULT_VERSIONS);
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        let tls = TlsAcceptor::from(Arc::new(tls));
        tasks.spawn(async move {
            for host in 1.. {
                let (stream, _) = tcp.accept().await.unwrap();
                let tunnel = Tunnel::accept(tls.accept(stream).await.unwrap(), host).await;
                if opened.send(tunnel.unwrap()).is_err() {
                    return;
                }
            }
        });
        Server {
            port,
            http3: connections,
            tunnels,
            _tasks: tasks,
        }
    }

    fn node(&self, network: &str) -> Arc<dyn Outbound> {
        let raw = json!({
            "name": "masque", "type": "masque", "protocol": "connect-ip", "server": "127.0.0.1",
            "port": self.port, "username": "alice", "password": "pw", "sni": "localhost",
            "skip-cert-verify": true, "network": network, "udp": true,
        });
        let parsed = parse_proxy(raw.as_object().unwrap(), &Capabilities::full()).unwrap();
        let ProxyParse::Ok(def) = parsed else {
            panic!("the node was quarantined");
        };
        let ProxyKind::ConnectIp(opts) = &def.kind else {
            panic!("the node is no CONNECT-IP one");
        };
        let ctx = BuildCtx::new(TrustStore::new(b"", vec![]), test_tasks());
        super::build(&def, opts, &ctx).unwrap()
    }

    fn http3(&self) -> usize {
        self.http3.load(Ordering::Relaxed)
    }

    async fn tunnel(&mut self) -> Tunnel {
        within("a tunnel over TCP", self.tunnels.recv())
            .await
            .unwrap()
    }
}

/// The server's end of a tunnel.
struct Tunnel(TlsStream<TcpStream>);

impl Tunnel {
    /// Gives the client 10.0.0.`host`.
    async fn accept(mut stream: TlsStream<TcpStream>, host: u8) -> io::Result<Self> {
        HeadReader::default().read_head(&mut stream).await?;
        let head = b"HTTP/1.1 101 Switching Protocols\r\n\
            Connection: Upgrade\r\nUpgrade: connect-ip\r\n\r\n";
        stream.write_all(head).await?;
        let mut tunnel = Tunnel(stream);
        tunnel.assign(host).await?;
        Ok(tunnel)
    }

    async fn assign(&mut self, host: u8) -> io::Result<()> {
        self.0.write_all(&[1, 7, 0, 4, 10, 0, 0, host, 32]).await?;
        self.0.flush().await
    }

    async fn packet(&mut self) -> Vec<u8> {
        loop {
            let kind = capsule::varint(&mut self.0).await.unwrap();
            let length = capsule::varint(&mut self.0).await.unwrap();
            let mut payload = vec![0; usize::try_from(length).unwrap()];
            self.0.read_exact(&mut payload).await.unwrap();
            if kind == u64::from(capsule::DATAGRAM) {
                return payload.split_off(1);
            }
        }
    }

    /// The last byte of the address that `payload` comes from, sent through `session` until it
    /// arrives.
    async fn source(&mut self, session: &dyn PacketSession, payload: &[u8]) -> u8 {
        let sending = async {
            loop {
                let mut packet = PacketBuf::from_slice(payload);
                let sent = send_packet(session, &mut packet, &Address::Socket(TARGET)).await;
                if let Err(err) = sent {
                    return err;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        let arriving = async {
            loop {
                let packet = self.packet().await;
                if packet.get(28..) == Some(payload) {
                    return packet[15];
                }
            }
        };
        tokio::select! {
            source = arriving => source,
            err = sending => panic!("the session sends nothing: {err}"),
        }
    }

    async fn closed(&mut self) {
        let _ = tokio::io::copy(&mut self.0, &mut tokio::io::sink()).await;
    }
}

async fn associate(node: &dyn Outbound) -> io::Result<Arc<dyn PacketSession>> {
    let env = test_env();
    let cx = DialCx::new(&env, Initiator::Direct, Some(Instant::now() + LIMIT));
    node.associate(&cx, &Address::Socket(TARGET)).await
}

async fn refusal(node: &dyn Outbound) -> String {
    let refused = associate(node).await.err();
    refused.expect("the node opened a tunnel").to_string()
}

#[tokio::test]
async fn a_refused_request_does_not_go_over_another_version() {
    for status in [StatusCode::UNAUTHORIZED, StatusCode::FORBIDDEN] {
        let mut server = Server::start(Http3::Answers(status)).await;
        let refused = refusal(&*server.node("")).await;
        assert!(refused.contains(status.as_str()), "{refused}");
        assert!(server.tunnels.try_recv().is_err());
    }
}

#[tokio::test]
async fn a_node_set_to_http3_says_why_it_cannot_use_it_and_tries_nothing_else() {
    let mut server = Server::start(Http3::NoExtendedConnect).await;
    let refused = refusal(&*server.node("h3")).await;
    assert!(refused.contains("HTTP/3 extended CONNECT"), "{refused}");
    assert!(server.tunnels.try_recv().is_err());
}

#[tokio::test]
async fn a_server_that_closes_http3_before_its_settings_is_reached_over_tcp() {
    let mut server = Server::start(Http3::ClosesBeforeSettings).await;
    let node = server.node("");
    associate(&*node).await.unwrap();
    server.tunnel().await;
    assert_eq!(server.http3(), 1);
}

#[tokio::test]
async fn http3_without_extended_connect_is_not_tried_again_until_the_network_changes() {
    let mut server = Server::start(Http3::NoExtendedConnect).await;
    let node = server.node("");
    node.idle().unwrap().keep(false);
    for _ in 0..2 {
        let session = associate(&*node).await.unwrap();
        let mut tunnel = server.tunnel().await;
        drop(session);
        within("the unused tunnel closes", tunnel.closed()).await;
        assert_eq!(server.http3(), 1);
    }
    node.reset_sessions();
    let _session = associate(&*node).await.unwrap();
    server.tunnel().await;
    assert_eq!(server.http3(), 2);
}

#[tokio::test]
async fn a_session_that_is_over_no_longer_sets_the_address() {
    let mut server = Server::start(Http3::NoExtendedConnect).await;
    let node = server.node("h1");
    let session = associate(&*node).await.unwrap();
    let mut old = server.tunnel().await;
    node.reset_sessions();
    let mut new = server.tunnel().await;
    let moved = async { while new.source(&*session, b"moved").await != 2 {} };
    within("the new session's address", moved).await;

    let _ = old.assign(9).await;
    // For a client that still reads the old session to take the address.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let source = within("a packet", new.source(&*session, b"after")).await;
    assert_eq!(source, 2);
}
