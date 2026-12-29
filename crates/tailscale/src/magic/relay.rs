//! One connection to a relay (DERP) server.

use std::collections::VecDeque;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use concord_common::{BoxRead, BoxStream, BoxWrite, IpVersion, PeekedStream};
use concord_tls::{TlsConnector, TlsOptions, TrustStore};
use crypto_box::SalsaBox;
use http::header::{CONNECTION, HOST, UPGRADE};
use http::{Request, StatusCode};
use http_body_util::Empty;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncWriteExt as _, BufReader, BufWriter};
use tokio::sync::{mpsc, watch};
use tokio::time::{Instant, sleep, timeout};
use ts_keys::{NodeKeyPair, NodePublicKey};
use ts_packet::PacketMut;

use super::derp::{self, Frame, SendLimit};
use crate::types::{Env, LocalReport, Region, RegionId, RelayNode};

/// `derphttp`'s limit on the dial, TLS, the upgrade and the greeting together.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// `derphttp.dialNodeTimeout`.
const DIAL_TIMEOUT: Duration = Duration::from_millis(1500);
/// `derphttp.dialNode`: IPv4 waits where IPv6 is known to work.
const V6_HEAD_START: Duration = Duration::from_millis(200);
/// What `derp.Client.Recv` waits for a frame; the server keeps alive every 60 s.
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// magicsock's `derpWriteQueueDepth`.
pub(super) const MAX_WAITING: usize = 32;
/// `util/backoff`'s first step, and magicsock's cap for a relay.
const BACKOFF_STEP: Duration = Duration::from_millis(10);
const BACKOFF_CAP: Duration = Duration::from_secs(5);
const HTTPS_PORT: u16 = 443;
/// A frame's header and the destination's key, which the server's limit counts too.
const SEND_OVERHEAD: usize = 5 + 32;

type Outbound = (NodePublicKey, PacketMut);

pub(crate) struct Relay {
    pub(crate) id: RegionId,
    pub(crate) region: Arc<Region>,
    pub(crate) key: NodeKeyPair,
    /// Whether other nodes look for this one here; it changes while the connection is up.
    pub(crate) home: watch::Receiver<bool>,
    pub(crate) env: Arc<dyn Env>,
    pub(crate) report: watch::Receiver<LocalReport>,
    pub(crate) outgoing: mpsc::Receiver<(NodePublicKey, PacketMut)>,
    pub(crate) incoming: mpsc::Sender<Arrival>,
}

/// An event under the `region` of the [`Relay`] it is from, which no other connection shares.
pub(crate) type Arrival = (Arc<Region>, RelayEvent);

pub(crate) enum RelayEvent {
    Connected(RegionId),
    Packet {
        region: RegionId,
        from: NodePublicKey,
        packet: PacketMut,
    },
    /// The server sent something else, so the region is up.
    Alive(RegionId),
    PeerGone {
        region: RegionId,
        peer: NodePublicKey,
    },
    Lost(RegionId),
}

/// Reconnects until its task is stopped or the sender of `home` is gone, even in mid-write.
pub(crate) async fn run(mut relay: Relay) {
    let mut home = relay.home.clone();
    let dropped = async { while home.changed().await.is_ok() {} };
    tokio::select! {
        () = dropped => {}
        () = relay.keep_up() => {}
    }
}

struct Link {
    reader: BufReader<BoxRead>,
    writer: BufWriter<BoxWrite>,
    seal: SalsaBox,
    noted: bool,
}

impl Relay {
    async fn keep_up(&mut self) {
        let mut failures = 0u32;
        loop {
            // Packets wait out one attempt and no more: by the next, what they carry has been
            // sent again, and a late handshake or probe only misleads.
            let mut waiting = VecDeque::new();
            let opened = {
                let attempt = timeout(CONNECT_TIMEOUT, async {
                    let has_v6 = self.report.borrow().v6;
                    let stream = connect(&*self.env, &self.region, has_v6).await?;
                    open(stream, &self.key, &mut self.home).await
                });
                tokio::pin!(attempt);
                loop {
                    tokio::select! {
                        opened = &mut attempt => break opened,
                        next = self.outgoing.recv() => {
                            let Some(next) = next else { return };
                            if waiting.len() == MAX_WAITING {
                                waiting.pop_front();
                            }
                            waiting.push_back(next);
                        }
                    }
                }
            };
            let ended = match opened.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into())) {
                Ok(link) => self.serve(link, waiting, &mut failures).await,
                Err(err) => Err(err),
            };
            let Err(err) = ended else { return };
            tracing::debug!(region = self.id, "[Tailscale] relay: {err}");
            // Nobody left to tell is how `run` ends.
            let lost = (self.region.clone(), RelayEvent::Lost(self.id));
            let _ = self.incoming.send(lost).await;
            failures = failures.saturating_add(1);
            if !self.pause(backoff(failures)).await {
                return;
            }
        }
    }

    /// `Ok` once `outgoing` is closed.
    async fn serve(
        &mut self,
        link: Link,
        waiting: VecDeque<Outbound>,
        failures: &mut u32,
    ) -> io::Result<()> {
        let Link {
            reader,
            writer,
            seal,
            noted,
        } = link;
        let (ping, pings) = watch::channel([0; 8]);
        let (limit, limits) = watch::channel(None);
        let mut connected = false;
        let ended = {
            let reading = read_frames(
                (self.id, &self.region),
                reader,
                seal,
                self.incoming.clone(),
                ping,
                limit,
                &mut connected,
            );
            let out = Writer {
                io: writer,
                budget: None,
            };
            let writing = write_frames(
                out,
                waiting,
                &mut self.outgoing,
                &mut self.home,
                noted,
                pings,
                limits,
            );
            tokio::select! {
                err = reading => Err(err),
                ended = writing => ended,
            }
        };
        if connected {
            *failures = 0;
        }
        ended
    }

    /// Drops what is sent meanwhile; `false` once `outgoing` is closed.
    async fn pause(&mut self, wait: Duration) -> bool {
        let over = sleep(wait);
        tokio::pin!(over);
        loop {
            tokio::select! {
                () = &mut over => return true,
                next = self.outgoing.recv() => if next.is_none() {
                    return false;
                },
            }
        }
    }
}

fn backoff(failures: u32) -> Duration {
    let step = BACKOFF_STEP.saturating_mul(failures.saturating_mul(failures));
    step.min(BACKOFF_CAP).mul_f64(rand::random_range(0.5..1.5))
}

/// TLS to the first node of `region` that takes a connection, that node's index and port, and
/// whether it is over IPv6.
async fn reach(
    env: &dyn Env,
    region: &Region,
    prefer_v6: bool,
) -> io::Result<(BoxStream, usize, u16, bool)> {
    let mut failed = None;
    for (index, node) in region.nodes.iter().enumerate() {
        if node.stun_only {
            continue;
        }
        let port = match node.port {
            0 => HTTPS_PORT,
            port => port,
        };
        let dialed = timeout(DIAL_TIMEOUT, dial(env, node, port, prefer_v6)).await;
        match dialed.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into())) {
            Ok((stream, v6)) => {
                return Ok((secure(env.trust(), stream, node).await?, index, port, v6));
            }
            Err(err) => {
                failed.get_or_insert(err);
            }
        }
    }
    Err(failed
        .unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "the region has no relay node")))
}

fn host_of(region: &Region, index: usize, port: u16) -> String {
    let node = region.nodes.get(index);
    node.map_or_else(String::new, |node| authority(&node.host, port))
}

/// The relay protocol's stream to a node of `region`.
async fn connect(env: &dyn Env, region: &Region, prefer_v6: bool) -> io::Result<BoxStream> {
    let (stream, index, port, _) = reach(env, region, prefer_v6).await?;
    // For the server's statistics: the node this one would rather have had.
    let ideal = region.nodes.first().filter(|_| index > 0);
    let ideal = ideal.map(|first| first.name.as_str());
    upgrade(stream, &host_of(region, index, port), ideal).await
}

/// How long one small request takes on a connection already open, and whether that is over IPv6.
pub(super) async fn measure(env: &dyn Env, region: &Region) -> io::Result<(Duration, bool)> {
    let measured = async {
        let (stream, index, port, v6) = reach(env, region, false).await?;
        let (mut sender, connection) = http1::handshake(TokioIo::new(stream))
            .await
            .map_err(io::Error::other)?;
        let request = Request::get("/derp/latency-check")
            .header(HOST, host_of(region, index, port))
            .body(Empty::<Bytes>::new())
            .map_err(io::Error::other)?;
        let started = Instant::now();
        let mut answer = std::pin::pin!(sender.send_request(request));
        // The poll that ends the connection may be the one that handed the answer over.
        let answer = tokio::select! {
            answer = &mut answer => answer,
            _ = connection => answer.await,
        };
        let status = answer.map_err(io::Error::other)?.status();
        if status.is_success() {
            Ok((started.elapsed(), v6))
        } else {
            Err(io::Error::other(format!("the relay answered {status}")))
        }
    };
    timeout(CONNECT_TIMEOUT, measured)
        .await
        .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
}

/// One for each address family, as in Go: the node's address, or its name where the map gives
/// none. An unspecified address turns its family off. A dialer-proxy is given a name once.
fn targets(node: &RelayNode, by_proxy: bool) -> Vec<(String, IpVersion)> {
    let literal = node.host.parse::<IpAddr>().ok();
    let mut targets = Vec::new();
    for (family, addr) in [
        (IpVersion::Ipv4, node.v4.map(IpAddr::V4)),
        (IpVersion::Ipv6, node.v6.map(IpAddr::V6)),
    ] {
        let target = match addr.or(literal) {
            Some(addr) if addr.is_unspecified() => continue,
            Some(addr) if addr.is_ipv6() != (family == IpVersion::Ipv6) => continue,
            Some(addr) => (addr.to_string(), family),
            None if by_proxy => (node.host.clone(), IpVersion::Dual),
            None => (node.host.clone(), family),
        };
        if !targets.contains(&target) {
            targets.push(target);
        }
    }
    targets
}

async fn dial(
    env: &dyn Env,
    node: &RelayNode,
    port: u16,
    prefer_v6: bool,
) -> io::Result<(BoxStream, bool)> {
    let targets = targets(node, env.by_proxy());
    let ((first, v4), (second, v6)) = match targets.as_slice() {
        [] => {
            let why = "the relay node has both address families turned off";
            return Err(io::Error::new(io::ErrorKind::AddrNotAvailable, why));
        }
        [(only, family)] => {
            let stream = env.dial(only, port, *family).await?;
            return Ok((stream, *family == IpVersion::Ipv6));
        }
        [first, second, ..] => (first, second),
    };
    let mut one = Box::pin(async {
        if prefer_v6 {
            sleep(V6_HEAD_START).await;
        }
        env.dial(first, port, *v4).await
    });
    let mut two = env.dial(second, port, *v6);
    tokio::select! {
        dialed = &mut one => match dialed {
            Ok(stream) => Ok((stream, false)),
            Err(err) => two.await.map(|stream| (stream, true)).map_err(|_| err),
        },
        dialed = &mut two => match dialed {
            Ok(stream) => Ok((stream, true)),
            Err(err) => one.await.map(|stream| (stream, false)).map_err(|_| err),
        },
    }
}

/// TLS that sends the node's host name and checks what its `cert_name` says.
async fn secure(
    trust: &Arc<TrustStore>,
    stream: BoxStream,
    node: &RelayNode,
) -> io::Result<BoxStream> {
    let mut options = TlsOptions::default();
    if let Some(pin) = node.cert_name.strip_prefix("sha256-raw:") {
        // An empty pin would leave the connector nothing to compare.
        if pin.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the relay's certificate pin is empty",
            ));
        }
        options.fingerprint = Some(pin.to_owned());
    } else if node.cert_name != node.host {
        options.name_cert_verify = Some(node.cert_name.clone());
    }
    let tls = TlsConnector::new(options, trust.clone())?;
    Ok(Box::new(tls.connect_unaligned(stream, &node.host).await?))
}

fn authority(host: &str, port: u16) -> String {
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    if port == HTTPS_PORT {
        host
    } else {
        format!("{host}:{port}")
    }
}

/// Go's request, without the fast start: that needs the server's certificates from TLS.
async fn upgrade(stream: BoxStream, host: &str, ideal: Option<&str>) -> io::Result<BoxStream> {
    let (mut sender, connection) = http1::Builder::new()
        .title_case_headers(true)
        .handshake(TokioIo::new(stream))
        .await
        .map_err(io::Error::other)?;
    let mut request = Request::get("/derp")
        .header(HOST, host)
        .header(UPGRADE, "DERP")
        .header(CONNECTION, "Upgrade");
    if let Some(ideal) = ideal {
        request = request.header("Ideal-Node", ideal);
    }
    let request = request
        .body(Empty::<Bytes>::new())
        .map_err(io::Error::other)?;
    let answer = async move {
        let response = sender.send_request(request).await;
        let response = response.map_err(io::Error::other)?;
        if response.status() != StatusCode::SWITCHING_PROTOCOLS {
            let status = response.status();
            return Err(io::Error::other(format!("the relay answered {status}")));
        }
        Ok(())
    };
    let (answer, connection) = tokio::join!(answer, connection.without_shutdown());
    answer?;
    let parts = connection.map_err(io::Error::other)?;
    Ok(Box::new(PeekedStream::new(
        parts.read_buf,
        parts.io.into_inner(),
    )))
}

async fn open(
    stream: BoxStream,
    key: &NodeKeyPair,
    home: &mut watch::Receiver<bool>,
) -> io::Result<Link> {
    let (reader, writer) = stream.into_split();
    let (mut reader, mut writer) = (BufReader::new(reader), BufWriter::new(writer));
    let server = derp::read_server_key(&mut reader).await?;
    let seal = SalsaBox::new(&server, &key.private.to_crypto_box());
    derp::write_client_info(&mut writer, &key.public, &seal).await?;
    let noted = *home.borrow_and_update();
    if noted {
        derp::write(&mut writer, derp::NOTE_PREFERRED, &[&[1]]).await?;
    }
    writer.flush().await?;
    Ok(Link {
        reader,
        writer,
        seal,
        noted,
    })
}

/// Returns why the connection is over. It waits while `incoming` is full.
async fn read_frames(
    (region, line): (RegionId, &Arc<Region>),
    mut io: BufReader<BoxRead>,
    seal: SalsaBox,
    incoming: mpsc::Sender<Arrival>,
    pings: watch::Sender<[u8; 8]>,
    limits: watch::Sender<Option<SendLimit>>,
    connected: &mut bool,
) -> io::Error {
    loop {
        let frame = match timeout(IDLE_TIMEOUT, derp::read(&mut io, &seal)).await {
            Ok(Ok(frame)) => frame,
            Ok(Err(err)) => return err,
            Err(_) => return io::ErrorKind::TimedOut.into(),
        };
        let event = match frame {
            Frame::Packet(from, packet) => RelayEvent::Packet {
                region,
                from,
                packet,
            },
            Frame::PeerGone(peer) => RelayEvent::PeerGone { region, peer },
            Frame::ServerInfo(limit) => {
                limits.send_replace(limit);
                if std::mem::replace(connected, true) {
                    continue;
                }
                RelayEvent::Connected(region)
            }
            Frame::Ping(data) => {
                pings.send_replace(data);
                RelayEvent::Alive(region)
            }
            Frame::Health(problem) => {
                let problem = String::from_utf8_lossy(&problem);
                tracing::debug!(region, "[Tailscale] relay health: {problem:?}");
                RelayEvent::Alive(region)
            }
            Frame::Other => RelayEvent::Alive(region),
        };
        if incoming.send((line.clone(), event)).await.is_err() {
            return io::ErrorKind::BrokenPipe.into();
        }
    }
}

/// The server's token bucket, full at the start as `rate.NewLimiter`'s is.
struct Budget {
    limit: SendLimit,
    tokens: f64,
    filled: Instant,
}

impl Budget {
    fn new(limit: SendLimit) -> Self {
        Self {
            tokens: limit.burst as f64,
            limit,
            filled: Instant::now(),
        }
    }

    fn take(&mut self, bytes: usize) -> bool {
        let now = Instant::now();
        let gained = now.duration_since(self.filled).as_secs_f64() * self.limit.per_second as f64;
        self.tokens = (self.tokens + gained).min(self.limit.burst as f64);
        self.filled = now;
        let bytes = bytes as f64;
        if bytes > self.tokens {
            return false;
        }
        self.tokens -= bytes;
        true
    }
}

struct Writer {
    io: BufWriter<BoxWrite>,
    budget: Option<Budget>,
}

impl Writer {
    async fn packet(&mut self, (to, packet): Outbound) -> io::Result<()> {
        if packet.len() > derp::MAX_PACKET {
            return Ok(());
        }
        if let Some(budget) = &mut self.budget
            && !budget.take(SEND_OVERHEAD + packet.len())
        {
            return Ok(());
        }
        let to = to.to_crypto_box();
        let parts = [to.as_bytes().as_slice(), packet.as_ref()];
        derp::write(&mut self.io, derp::SEND_PACKET, &parts).await
    }
}

async fn write_frames(
    mut out: Writer,
    waiting: VecDeque<Outbound>,
    outgoing: &mut mpsc::Receiver<Outbound>,
    home: &mut watch::Receiver<bool>,
    mut noted: bool,
    mut pings: watch::Receiver<[u8; 8]>,
    mut limits: watch::Receiver<Option<SendLimit>>,
) -> io::Result<()> {
    for next in waiting {
        out.packet(next).await?;
    }
    let mut watching = true;
    loop {
        out.io.flush().await?;
        tokio::select! {
            Ok(()) = limits.changed() => {
                out.budget = (*limits.borrow_and_update()).map(Budget::new);
            }
            Ok(()) = pings.changed() => {
                let data = *pings.borrow_and_update();
                derp::write(&mut out.io, derp::PONG, &[&data]).await?;
            }
            changed = home.changed(), if watching => {
                watching = changed.is_ok();
                let preferred = *home.borrow_and_update();
                if preferred != noted {
                    noted = preferred;
                    let body = [u8::from(preferred)];
                    derp::write(&mut out.io, derp::NOTE_PREFERRED, &[&body]).await?;
                }
            }
            next = outgoing.recv() => {
                let Some(next) = next else { return Ok(()) };
                out.packet(next).await?;
                for _ in 0..outgoing.len() {
                    let Ok(next) = outgoing.try_recv() else { break };
                    out.packet(next).await?;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use concord_tls::server::{Certs, ClientAuth, ServerOptions, TlsServer};
    use serde_json::json;
    use tokio::io::{AsyncReadExt as _, DuplexStream};
    use tokio::task::JoinHandle;

    use super::*;
    use crate::testing::{FakeRelay, TestEnv};

    const REGION: RegionId = 7;

    struct Client {
        key: NodePublicKey,
        outgoing: mpsc::Sender<Outbound>,
        home: watch::Sender<bool>,
        events: mpsc::Receiver<Arrival>,
        task: JoinHandle<()>,
    }

    impl Client {
        fn start(env: Arc<TestEnv>, region: Region, home: bool) -> Self {
            let key = NodeKeyPair::random();
            let (outgoing, waiting) = mpsc::channel(MAX_WAITING);
            let (home, is_home) = watch::channel(home);
            let (arrive, events) = mpsc::channel(MAX_WAITING);
            let public = key.public;
            let task = tokio::spawn(run(Relay {
                id: REGION,
                region: Arc::new(region),
                key,
                home: is_home,
                env,
                report: watch::Sender::default().subscribe(),
                outgoing: waiting,
                incoming: arrive,
            }));
            Self {
                key: public,
                outgoing,
                home,
                events,
                task,
            }
        }

        async fn next(&mut self) -> RelayEvent {
            loop {
                match self.events.recv().await.expect("an event") {
                    (_, RelayEvent::Alive(_)) => {}
                    (_, event) => return event,
                }
            }
        }

        async fn connected(&mut self) {
            assert!(matches!(self.next().await, RelayEvent::Connected(REGION)));
        }

        async fn send(&self, to: NodePublicKey, packet: PacketMut) {
            self.outgoing.send((to, packet)).await.unwrap();
        }
    }

    fn node(port: u16, cert_name: String) -> RelayNode {
        RelayNode {
            name: "7a".into(),
            host: "localhost".into(),
            cert_name,
            v4: Some(Ipv4Addr::LOCALHOST),
            v6: None,
            stun_port: None,
            stun_only: false,
            port,
        }
    }

    fn region_of(node: RelayNode) -> Region {
        Region {
            code: "fake".into(),
            no_measure_no_home: false,
            score: 1.0,
            nodes: vec![node],
        }
    }

    fn region(fake: &FakeRelay) -> Region {
        region_of(node(fake.addr().port(), fake.cert_name()))
    }

    fn client(fake: &FakeRelay, home: bool) -> Client {
        Client::start(Arc::new(TestEnv::new()), region(fake), home)
    }

    #[tokio::test]
    async fn a_pinned_relay_is_greeted_told_of_home_and_ponged() {
        let fake = FakeRelay::start().await;
        let mut client = client(&fake, true);
        client.connected().await;
        let info = fake.client_info(&client.key).unwrap();
        assert_eq!(info, json!({ "version": 2, "CanAckPings": true }));
        fake.until(|| fake.is_preferred(&client.key)).await;
        fake.ping(*b"12345678");
        fake.until(|| fake.pongs().contains(b"12345678")).await;
        client.home.send(false).unwrap();
        fake.until(|| !fake.is_preferred(&client.key)).await;
    }

    fn tls_server() -> (TlsServer, String) {
        let made = rcgen::generate_simple_self_signed(["cert.test".to_owned()]).unwrap();
        let (pem, key) = (made.cert.pem(), made.signing_key.serialize_pem());
        let server = TlsServer::new(&ServerOptions {
            certs: Arc::new(Certs::new(pem.as_bytes(), key.as_bytes()).unwrap()),
            client_auth: ClientAuth::None,
            client_ca_pem: None,
            alpn: Vec::new(),
        })
        .unwrap();
        (server, pem)
    }

    #[tokio::test]
    async fn a_relay_that_answers_and_closes_is_measured() {
        let (server, pem) = tls_server();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let served = async {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = server.accept(stream).await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                assert_ne!(stream.read_buf(&mut request).await.unwrap(), 0);
            }
            let answer = b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
            stream.write_all(answer).await.unwrap();
            stream.flush().await.unwrap();
        };
        let env = TestEnv::trusting(&pem);
        let region = region_of(node(port, "cert.test".into()));
        let (measured, ()) = tokio::join!(measure(&env, &region), served);
        assert!(!measured.expect("a latency").1);
    }

    #[tokio::test]
    async fn a_relay_is_sent_its_host_name_and_checked_by_its_certificate_name() {
        let (server, pem) = tls_server();
        let env = TestEnv::trusting(&pem);
        for (cert_name, good) in [
            ("cert.test", true),
            ("other.test", false),
            ("localhost", false),
        ] {
            let (near, mut far) = tokio::io::duplex(1 << 16);
            let node = node(0, cert_name.into());
            let served = async {
                let mut hello = vec![0; 5];
                far.read_exact(&mut hello).await.unwrap();
                let len = u16::from_be_bytes([hello[3], hello[4]]);
                hello.resize(5 + usize::from(len), 0);
                far.read_exact(&mut hello[5..]).await.unwrap();
                let far = PeekedStream::new(hello.clone(), far);
                (hello, server.accept(far).await.is_ok())
            };
            let (secured, (hello, _)) =
                tokio::join!(secure(env.trust(), Box::new(near), &node), served);
            assert_eq!(secured.is_ok(), good, "{cert_name}");
            assert!(hello.windows(9).any(|part| part == b"localhost"));
        }
    }

    #[tokio::test]
    async fn packets_cross_and_a_missing_peer_is_reported() {
        let fake = FakeRelay::start().await;
        let mut there = client(&fake, false);
        there.connected().await;
        let mut here = client(&fake, false);
        here.send(there.key, PacketMut::from(&[1, 2, 3])).await;
        here.send(there.key, PacketMut::new(derp::MAX_PACKET + 1))
            .await;
        here.send(there.key, PacketMut::from(&[4])).await;
        for expected in [&[1, 2, 3][..], &[4]] {
            let RelayEvent::Packet { from, packet, .. } = there.next().await else {
                panic!("not a packet");
            };
            assert_eq!(from, here.key);
            assert_eq!(packet.as_ref(), expected);
        }
        here.connected().await;
        let nobody = NodeKeyPair::random().public;
        let disco = PacketMut::from(b"TS\xf0\x9f\x92\xac rest");
        here.send(nobody, disco).await;
        assert!(matches!(
            here.next().await,
            RelayEvent::PeerGone { peer, .. } if peer == nobody
        ));
    }

    #[tokio::test]
    async fn a_dropped_connection_is_reported_and_replaced() {
        let fake = FakeRelay::start().await;
        let mut client = client(&fake, true);
        client.connected().await;
        fake.until(|| fake.is_preferred(&client.key)).await;
        fake.drop_connections();
        assert!(matches!(client.next().await, RelayEvent::Lost(REGION)));
        client.connected().await;
        fake.until(|| fake.is_preferred(&client.key)).await;
    }

    #[tokio::test]
    async fn silence_ends_the_connection() {
        let fake = FakeRelay::start().await;
        let mut client = client(&fake, false);
        client.connected().await;
        fake.pause();
        tokio::time::pause();
        let since = Instant::now();
        assert!(matches!(client.next().await, RelayEvent::Lost(REGION)));
        assert!(since.elapsed() >= IDLE_TIMEOUT - Duration::from_secs(1));
    }

    #[tokio::test]
    async fn a_relay_that_is_never_reached_is_reported_each_time() {
        let fake = FakeRelay::start().await;
        let pin = format!("sha256-raw:{}", "00".repeat(32));
        let region = region_of(node(fake.addr().port(), pin));
        let mut client = Client::start(Arc::new(TestEnv::new()), region, false);
        for _ in 0..2 {
            assert!(matches!(client.next().await, RelayEvent::Lost(REGION)));
        }
        assert_eq!(fake.counters().handshakes, 0);
    }

    #[tokio::test]
    async fn closing_the_queue_ends_the_task_connected_or_not() {
        let fake = FakeRelay::start().await;
        let mut up = client(&fake, false);
        up.connected().await;
        drop(up.outgoing);
        up.task.await.unwrap();

        let env = Arc::new(TestEnv::new());
        env.hang("127.0.0.1");
        env.hang("localhost");
        let dialing = Client::start(env.clone(), region(&fake), false);
        env.until(|| env.dials("127.0.0.1") > 0).await;
        drop(dialing.outgoing);
        dialing.task.await.unwrap();
    }

    #[tokio::test]
    async fn what_arrives_with_the_answer_is_kept() {
        let (near, mut far): (DuplexStream, _) = tokio::io::duplex(4096);
        let server = async {
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(far.read_u8().await.unwrap());
            }
            let answer = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: DERP\r\n\
                           Connection: Upgrade\r\n\r\nfirst";
            far.write_all(answer).await.unwrap();
            (String::from_utf8(head).unwrap(), far)
        };
        let (stream, (head, _far)) =
            tokio::join!(upgrade(Box::new(near), "relay.example", Some("7a")), server);
        assert!(head.starts_with("GET /derp HTTP/1.1\r\n"), "{head}");
        for line in [
            "Host: relay.example",
            "Upgrade: DERP",
            "Connection: Upgrade",
            "Ideal-Node: 7a",
        ] {
            assert!(head.contains(&format!("\r\n{line}\r\n")), "{head}");
        }
        let mut first = [0; 5];
        stream.unwrap().read_exact(&mut first).await.unwrap();
        assert_eq!(&first, b"first");
    }

    #[test]
    fn addresses_are_dialed_and_the_name_fills_in() {
        let mut node = node(443, String::new());
        let all = |node: &RelayNode, by_proxy: bool| -> Vec<String> {
            let targets = targets(node, by_proxy).into_iter();
            targets
                .map(|(to, family)| format!("{to} {family:?}"))
                .collect()
        };
        assert_eq!(all(&node, false), ["127.0.0.1 Ipv4", "localhost Ipv6"]);
        node.v6 = Some("::1".parse().unwrap());
        assert_eq!(all(&node, false), ["127.0.0.1 Ipv4", "::1 Ipv6"]);
        node.v4 = Some(Ipv4Addr::UNSPECIFIED);
        assert_eq!(all(&node, false), ["::1 Ipv6"]);
        node.v6 = None;
        assert_eq!(all(&node, false), ["localhost Ipv6"]);
        node.v4 = None;
        assert_eq!(all(&node, false), ["localhost Ipv4", "localhost Ipv6"]);
        assert_eq!(all(&node, true), ["localhost Dual"]);
        node.host = "127.0.0.1".into();
        assert_eq!(all(&node, false), ["127.0.0.1 Ipv4"]);
    }

    #[tokio::test]
    async fn a_relay_known_by_name_is_reached_over_the_family_that_works() {
        let listener = tokio::net::TcpListener::bind("[::1]:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let env = TestEnv::new();
        let both = [
            Ipv4Addr::LOCALHOST.into(),
            std::net::Ipv6Addr::LOCALHOST.into(),
        ];
        env.set_host("dual.test", &both);
        env.hang("127.0.0.1");
        let mut node = node(port, String::new());
        node.host = "dual.test".into();
        node.v4 = None;
        let dialed = timeout(DIAL_TIMEOUT, dial(&env, &node, port, false)).await;
        assert!(dialed.unwrap().unwrap().1, "not over IPv6");

        // IPv6 has its turn alone where it is known to work.
        let hosts = |env: &TestEnv| env.dialed().len();
        let before = hosts(&env);
        assert!(dial(&env, &node, port, true).await.is_ok());
        assert_eq!(hosts(&env), before + 1);
    }

    #[tokio::test(start_paused = true)]
    async fn the_servers_limit_is_a_token_bucket() {
        let mut budget = Budget::new(SendLimit {
            per_second: 100,
            burst: 150,
        });
        assert!(budget.take(150));
        assert!(!budget.take(1));
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(!budget.take(101));
        assert!(budget.take(100));
    }

    #[test]
    fn backoff_grows_and_stays_capped() {
        assert!(backoff(1) <= BACKOFF_STEP.mul_f64(1.5));
        assert!(backoff(u32::MAX) <= BACKOFF_CAP.mul_f64(1.5));
        assert!(backoff(u32::MAX) >= BACKOFF_CAP / 2);
    }

    #[tokio::test]
    async fn a_relay_that_was_dropped_ends_though_its_queue_is_held() {
        let fake = FakeRelay::start().await;
        let mut client = client(&fake, true);
        client.connected().await;
        let Client {
            outgoing,
            home,
            events,
            task,
            ..
        } = client;
        drop(home);
        timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
        drop((outgoing, events));
    }
}
