//! A relay (DERP) server: packets between its clients by node key.

use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use concord_tls::server::{Certs, ClientAuth, ServerOptions, TlsServer};
use crypto_box::aead::Aead;
use crypto_box::{Nonce, SalsaBox};
use http::{HeaderValue, StatusCode, header};
use http_body_util::Empty;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use ts_keys::{NodeKeyPair, NodePublicKey};

use super::{Owner, Scope, accept, bind, until_changed};

/// The name [`FakeRelay::derp_map`] gives the relay; [`super::TestEnv`] resolves it.
pub(super) const HOST: &str = "derp.fake.test";

const SERVER_KEY: u8 = 0x01;
const CLIENT_INFO: u8 = 0x02;
const SERVER_INFO: u8 = 0x03;
const SEND_PACKET: u8 = 0x04;
const RECV_PACKET: u8 = 0x05;
const NOTE_PREFERRED: u8 = 0x07;
const PEER_GONE: u8 = 0x08;
const PING: u8 = 0x12;
const PONG: u8 = 0x13;

const MAGIC: &[u8] = b"DERP\xf0\x9f\x94\x91";
const DISCO_MAGIC: &[u8] = b"TS\xf0\x9f\x92\xac";
const NOT_HERE: u8 = 1;
const MAX_FRAME: usize = 1 << 20;

type Frames = mpsc::UnboundedSender<Vec<u8>>;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RelayCounters {
    pub accepted: u64,
    pub tls_failures: u64,
    pub handshakes: u64,
    pub relayed: u64,
    pub dropped: u64,
    pub pings: u64,
    pub pongs: u64,
    pub preferred_notes: u64,
    pub unknown_frames: u64,
}

struct Client {
    seat: u64,
    frames: Frames,
    preferred: bool,
    sent_to: BTreeSet<NodePublicKey>,
    info: Value,
}

struct Inner {
    clients: BTreeMap<NodePublicKey, Client>,
    counters: RelayCounters,
    paused: bool,
    pongs: Vec<[u8; 8]>,
    seats: u64,
    connections: Scope,
}

impl Inner {
    fn relay(&mut self, from: NodePublicKey, body: &[u8], back: &Frames) {
        let Some((to, packet)) = body.split_first_chunk::<32>() else {
            self.counters.dropped += 1;
            return;
        };
        let to = NodePublicKey::from_bytes(*to);
        if let Some(peer) = self.clients.get(&to) {
            let _ = peer
                .frames
                .send(frame(RECV_PACKET, &[&key_bytes(from), packet]));
            self.counters.relayed += 1;
            if let Some(sender) = self.clients.get_mut(&from) {
                sender.sent_to.insert(to);
            }
        } else {
            self.counters.dropped += 1;
            // Go says so only of a disco packet, so that its sender gives the path up.
            if packet.starts_with(DISCO_MAGIC) {
                let _ = back.send(peer_gone(to, NOT_HERE));
            }
        }
    }
}

struct Tls {
    server: TlsServer,
    digest: String,
}

impl Tls {
    fn self_signed() -> Self {
        let names = [HOST, "localhost", "127.0.0.1"].map(String::from).to_vec();
        let made = rcgen::generate_simple_self_signed(names).expect("a certificate");
        let certificate_pem = made.cert.pem();
        let key_pem = made.signing_key.serialize_pem();
        let certs = Certs::new(certificate_pem.as_bytes(), key_pem.as_bytes())
            .expect("the certificate just made");
        let server = TlsServer::new(&ServerOptions {
            certs: Arc::new(certs),
            client_auth: ClientAuth::None,
            client_ca_pem: None,
            alpn: Vec::new(),
        })
        .expect("a TLS server");
        let digest = Sha256::digest(made.cert.der())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        Self { server, digest }
    }
}

struct State {
    key: NodeKeyPair,
    tls: Option<Tls>,
    inner: watch::Sender<Inner>,
}

/// Leaves the relay when its connection ends, however it does.
struct Seat<'a> {
    state: &'a State,
    key: NodePublicKey,
    seat: u64,
}

impl Drop for Seat<'_> {
    fn drop(&mut self) {
        let (key, seat) = (self.key, self.seat);
        self.state.inner.send_modify(|inner| {
            // A newer connection with the same key has taken the place over.
            if inner.clients.get(&key).is_none_or(|c| c.seat != seat) {
                return;
            }
            let Some(gone) = inner.clients.remove(&key) else {
                return;
            };
            for peer in gone.sent_to {
                if let Some(peer) = inner.clients.get(&peer) {
                    let _ = peer.frames.send(peer_gone(key, 0));
                }
            }
        });
    }
}

impl State {
    /// Resolves unless the relay is paused.
    async fn gate(&self) {
        let mut changes = self.inner.subscribe();
        let _ = changes.wait_for(|inner| !inner.paused).await;
    }

    async fn send<W>(&self, writer: &mut W, frame: &[u8]) -> io::Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        self.gate().await;
        writer.write_all(frame).await?;
        writer.flush().await
    }

    fn sealing(&self, client: NodePublicKey) -> SalsaBox {
        SalsaBox::new(&client.to_crypto_box(), &self.key.private.to_crypto_box())
    }

    fn open_client_info(&self, kind: u8, body: &[u8]) -> Option<(NodePublicKey, Value)> {
        if kind != CLIENT_INFO {
            return None;
        }
        let (key, rest) = body.split_first_chunk::<32>()?;
        let (nonce, sealed) = rest.split_first_chunk::<24>()?;
        let client = NodePublicKey::from_bytes(*key);
        let info = self
            .sealing(client)
            .decrypt(&Nonce::from(*nonce), sealed)
            .ok()?;
        Some((client, serde_json::from_slice(&info).ok()?))
    }

    fn server_info(&self, client: NodePublicKey, info: &Value) -> Vec<u8> {
        let nonce: [u8; 24] = rand::random();
        let sealed = self
            .sealing(client)
            .encrypt(&Nonce::from(nonce), info.to_string().as_bytes())
            .expect("sealing a short message");
        frame(SERVER_INFO, &[&nonce, &sealed])
    }

    fn join(&self, key: NodePublicKey, frames: Frames, info: Value) -> Seat<'_> {
        let mut seat = 0;
        self.inner.send_modify(|inner| {
            inner.seats += 1;
            seat = inner.seats;
            inner.counters.handshakes += 1;
            let client = Client {
                seat,
                frames,
                preferred: false,
                sent_to: BTreeSet::new(),
                info,
            };
            inner.clients.insert(key, client);
        });
        Seat {
            state: self,
            key,
            seat,
        }
    }

    fn receive(&self, from: NodePublicKey, kind: u8, body: &[u8], back: &Frames) {
        self.inner.send_modify(|inner| match kind {
            SEND_PACKET => inner.relay(from, body, back),
            PING => {
                inner.counters.pings += 1;
                let _ = back.send(frame(PONG, &[body]));
            }
            PONG => {
                inner.counters.pongs += 1;
                if let Some(data) = body.first_chunk::<8>() {
                    inner.pongs.push(*data);
                }
            }
            NOTE_PREFERRED => {
                inner.counters.preferred_notes += 1;
                if let Some(client) = inner.clients.get_mut(&from) {
                    client.preferred = body == [1];
                }
            }
            _ => inner.counters.unknown_frames += 1,
        });
    }
}

fn key_bytes(key: NodePublicKey) -> [u8; 32] {
    key.to_x25519_dalek().to_bytes()
}

fn frame(kind: u8, parts: &[&[u8]]) -> Vec<u8> {
    let body: usize = parts.iter().map(|part| part.len()).sum();
    let length = u32::try_from(body).expect("a short frame");
    let mut frame = Vec::with_capacity(5 + body);
    frame.push(kind);
    frame.extend_from_slice(&length.to_be_bytes());
    for part in parts {
        frame.extend_from_slice(part);
    }
    frame
}

fn peer_gone(peer: NodePublicKey, reason: u8) -> Vec<u8> {
    frame(PEER_GONE, &[&key_bytes(peer), &[reason]])
}

async fn read_frame<R>(reader: &mut R) -> io::Result<(u8, Vec<u8>)>
where
    R: AsyncRead + Unpin,
{
    let kind = reader.read_u8().await?;
    let length = reader.read_u32().await? as usize;
    if length > MAX_FRAME {
        return Err(io::Error::other("oversized frame"));
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).await?;
    Ok((kind, body))
}

async fn serve(state: Arc<State>, scope: Scope, stream: TcpStream) {
    state.gate().await;
    match &state.tls {
        None => serve_http(state.clone(), scope, stream).await,
        Some(tls) => match tls.server.accept(stream).await {
            Ok(stream) => serve_http(state.clone(), scope, stream).await,
            Err(_) => state
                .inner
                .send_modify(|inner| inner.counters.tls_failures += 1),
        },
    }
}

async fn serve_http<S>(state: Arc<State>, scope: Scope, stream: S)
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let service = service_fn(move |mut request| {
        let answer = route(&state, &scope, &mut request);
        async move { Ok::<_, Infallible>(answer) }
    });
    let _ = http1::Builder::new()
        .serve_connection(TokioIo::new(stream), service)
        .with_upgrades()
        .await;
}

fn route(
    state: &Arc<State>,
    scope: &Scope,
    request: &mut Request<Incoming>,
) -> Response<Empty<Bytes>> {
    let mut answer = Response::new(Empty::new());
    let derp = request
        .headers()
        .get(header::UPGRADE)
        .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"derp"));
    match request.uri().path() {
        "/derp/probe" | "/derp/latency-check" => {
            answer.headers_mut().insert(
                header::ACCESS_CONTROL_ALLOW_ORIGIN,
                HeaderValue::from_static("*"),
            );
        }
        "/derp" if derp => {
            let upgraded = hyper::upgrade::on(request);
            let state = state.clone();
            let public = state.key.public.to_string().replace("nodekey:", "");
            scope.spawn(async move {
                if let Ok(upgraded) = upgraded.await {
                    // The client hanging up is the usual end.
                    let _ = session(&state, TokioIo::new(upgraded)).await;
                }
            });
            *answer.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
            let headers = answer.headers_mut();
            headers.insert(header::UPGRADE, HeaderValue::from_static("DERP"));
            headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
            headers.insert("derp-version", HeaderValue::from_static("2"));
            let public = HeaderValue::from_str(&public).expect("hex is a header value");
            headers.insert("derp-public-key", public);
        }
        "/derp" => *answer.status_mut() = StatusCode::UPGRADE_REQUIRED,
        _ => *answer.status_mut() = StatusCode::NOT_FOUND,
    }
    answer
}

async fn session<S>(state: &State, io: S) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Send,
{
    let (mut reader, mut writer) = tokio::io::split(io);
    let greeting = frame(SERVER_KEY, &[MAGIC, &key_bytes(state.key.public)]);
    state.send(&mut writer, &greeting).await?;
    let (kind, body) = read_frame(&mut reader).await?;
    let (client, info) = state
        .open_client_info(kind, &body)
        .ok_or_else(|| io::Error::other("bad client info"))?;
    let (frames, mut queued) = mpsc::unbounded_channel();
    // Queued before the client can be found, so that nothing overtakes it.
    let _ = frames.send(state.server_info(client, &json!({ "version": 2 })));
    let _seat = state.join(client, frames.clone(), info);
    let writing = async {
        while let Some(frame) = queued.recv().await {
            state.send(&mut writer, &frame).await?;
        }
        Ok::<(), io::Error>(())
    };
    tokio::select! {
        ended = writing => ended,
        ended = read_loop(state, client, &mut reader, &frames) => ended,
    }
}

async fn read_loop<R>(
    state: &State,
    client: NodePublicKey,
    reader: &mut R,
    back: &Frames,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
{
    loop {
        let (kind, body) = read_frame(reader).await?;
        state.receive(client, kind, &body, back);
    }
}

pub struct FakeRelay {
    state: Arc<State>,
    addr: SocketAddr,
    owner: Owner,
}

impl FakeRelay {
    /// Serves TLS on a self-signed certificate.
    pub async fn start() -> Self {
        Self::listen(Some(Tls::self_signed())).await
    }

    async fn listen(tls: Option<Tls>) -> Self {
        let (listener, addr) = bind().await;
        let scope = Scope::new();
        let inner = Inner {
            clients: BTreeMap::new(),
            counters: RelayCounters::default(),
            paused: false,
            pongs: Vec::new(),
            seats: 0,
            connections: scope.child(),
        };
        let state = Arc::new(State {
            key: NodeKeyPair::random(),
            tls,
            inner: watch::Sender::new(inner),
        });
        let serving = state.clone();
        accept(&scope, listener, move |stream| {
            let mut connections = None;
            serving.inner.send_modify(|inner| {
                inner.counters.accepted += 1;
                connections = Some(inner.connections.clone());
            });
            if let Some(connections) = connections {
                connections.spawn(serve(serving.clone(), connections.clone(), stream));
            }
        });
        Self {
            state,
            addr,
            owner: Owner(scope),
        }
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// The `CertName` that pins this relay's certificate.
    pub fn cert_name(&self) -> Option<String> {
        let tls = self.state.tls.as_ref()?;
        Some(format!("sha256-raw:{}", tls.digest))
    }

    /// A `DERPMap` whose one region is this relay, without STUN.
    pub fn derp_map(&self, region: u16) -> Value {
        json!({ "Regions": { (region.to_string()): {
            "RegionID": region,
            "RegionCode": "fake",
            "RegionName": "Fake",
            "Nodes": [{
                "Name": format!("{region}a"),
                "RegionID": region,
                "HostName": HOST,
                "CertName": self.cert_name().unwrap_or_default(),
                "IPv4": "127.0.0.1",
                "IPv6": "none",
                "STUNPort": -1,
                "DERPPort": self.addr.port(),
            }],
        } } })
    }

    pub fn counters(&self) -> RelayCounters {
        self.state.inner.borrow().counters
    }

    pub fn connected(&self) -> Vec<NodePublicKey> {
        self.state.inner.borrow().clients.keys().copied().collect()
    }

    /// Whether the client last called this its home.
    pub fn is_preferred(&self, client: &NodePublicKey) -> bool {
        let inner = self.state.inner.borrow();
        inner.clients.get(client).is_some_and(|c| c.preferred)
    }

    /// The JSON the client introduced itself with.
    pub fn client_info(&self, client: &NodePublicKey) -> Option<Value> {
        let inner = self.state.inner.borrow();
        inner.clients.get(client).map(|c| c.info.clone())
    }

    /// The payloads of the pongs clients have sent.
    pub fn pongs(&self) -> Vec<[u8; 8]> {
        self.state.inner.borrow().pongs.clone()
    }

    /// Sends every client a frame of any type, known or not, and says how many there are.
    pub fn inject(&self, kind: u8, body: &[u8]) -> usize {
        let frame = frame(kind, &[body]);
        let inner = self.state.inner.borrow();
        let clients = inner.clients.values();
        clients
            .filter(|c| c.frames.send(frame.clone()).is_ok())
            .count()
    }

    pub fn ping(&self, data: [u8; 8]) -> usize {
        self.inject(PING, &data)
    }

    /// Goes on accepting and reading what was already connected, but sends nothing.
    pub fn pause(&self) {
        self.state.inner.send_modify(|inner| inner.paused = true);
    }

    pub fn drop_connections(&self) {
        let root = &self.owner.0;
        self.state.inner.send_modify(|inner| {
            inner.connections.cancel();
            inner.connections = root.child();
            inner.clients.clear();
        });
    }

    /// Resolves once `done` holds, looking again after every frame and connection. It has no
    /// time limit of its own.
    pub async fn until(&self, done: impl FnMut() -> bool) {
        until_changed(&self.state.inner, done).await;
    }
}
