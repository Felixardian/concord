//! A control server: `/key`, `/ts2021`, then `/machine/*` over HTTP/2 inside the Noise channel.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::mem;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::{BufMut, Bytes, BytesMut};
use concord_tls::server::{Certs, ClientAuth, ServerOptions, TlsServer};
use http::{HeaderMap, StatusCode};
use hyper::Response;
use hyper::body::{Body, Frame};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use serde_json::{Map, Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::sync::{mpsc, watch};
use ts_keys::{MachineKeyPair, MachinePublicKey};
use ts_noise::core::Session;
use ts_noise::ik::ReceivedHandshake;

use self::serve::serve;
use super::{Owner, Scope, accept, bind, until_changed};

mod serve;

const DOMAIN: &str = "fake.test";
const EXPIRED_AT: &str = "2000-01-01T00:00:00Z";

/// A device the server knows: one machine key, and the node key it has now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    pub machine_key: String,
    pub node_key: String,
    pub old_node_keys: Vec<String>,
    pub node_id: i64,
    pub stable_id: String,
    pub logged_out: bool,
    pub expired: bool,
    pub disco_key: String,
    pub hostname: String,
}

/// One `/machine/register` request. A key that was not sent, or was zero, is empty.
#[derive(Clone, Debug)]
pub struct Registration {
    pub machine_key: String,
    pub node_key: String,
    pub old_node_key: String,
    pub auth_key: String,
    pub followup: String,
    /// The request's `Expiry` was in the past.
    pub logout: bool,
    pub ephemeral: bool,
    pub body: Value,
}

impl Registration {
    fn read(machine: &str, body: Value) -> Self {
        let logout = OffsetDateTime::parse(&field(&body, "Expiry"), &Rfc3339)
            .is_ok_and(|at| at.year() > 1 && at < OffsetDateTime::now_utc());
        Self {
            machine_key: machine.to_owned(),
            node_key: key_field(&body, "NodeKey"),
            old_node_key: key_field(&body, "OldNodeKey"),
            auth_key: field(&body["Auth"], "AuthKey"),
            followup: field(&body, "Followup"),
            logout,
            ephemeral: body["Ephemeral"] == true,
            body,
        }
    }
}

fn field(body: &Value, name: &str) -> String {
    body[name].as_str().unwrap_or_default().to_owned()
}

fn key_field(body: &Value, name: &str) -> String {
    let key = field(body, name);
    let unset = key
        .rsplit(':')
        .next()
        .is_none_or(|hex| hex.bytes().all(|b| b == b'0'));
    if unset { String::new() } else { key }
}

struct MapStream {
    machine_key: String,
    node_key: String,
    zstd: bool,
    frames: mpsc::UnboundedSender<Bytes>,
}

impl MapStream {
    fn send(&self, response: &Value) -> bool {
        let mut text = response.to_string().into_bytes();
        if self.zstd {
            text = compress_to_vec(text.as_slice(), CompressionLevel::Fastest);
        }
        let mut frame = BytesMut::with_capacity(4 + text.len());
        frame.put_u32_le(u32::try_from(text.len()).expect("a map response under 4 GiB"));
        frame.put_slice(&text);
        self.frames.send(frame.freeze()).is_ok()
    }
}

struct Inner {
    auth_keys: Vec<String>,
    refusal: Option<String>,
    key_moved: Option<String>,
    /// The key told at `/key`, when it is another server's.
    key_told: Option<String>,
    early_payload: bool,
    authorized: bool,
    user: (i64, String),
    fields: Map<String, Value>,
    own_fields: Map<String, Value>,
    map_missing: bool,
    silent: bool,
    links_for_keys: bool,
    map_held: bool,
    /// By node key, in place of the `Peers` field.
    peers_for: BTreeMap<String, Value>,
    lock_answers: BTreeMap<String, Value>,
    lock_requests: Vec<(String, Value)>,
    /// What nodes sent to the URLs of ping requests: method, path and body.
    pongs: Vec<(String, String, String)>,
    /// Login links and whether each has been visited.
    links: BTreeMap<String, bool>,
    devices: Vec<Device>,
    registrations: Vec<Registration>,
    maps: Vec<Value>,
    streams: Vec<MapStream>,
    connections: Scope,
}

impl Inner {
    fn new(auth_keys: &[&str], connections: Scope) -> Self {
        Self {
            auth_keys: auth_keys.iter().map(|key| (*key).to_owned()).collect(),
            refusal: None,
            key_moved: None,
            key_told: None,
            early_payload: false,
            authorized: true,
            user: (1, format!("test@{DOMAIN}")),
            fields: Map::new(),
            own_fields: Map::new(),
            map_missing: false,
            silent: false,
            links_for_keys: false,
            map_held: false,
            peers_for: BTreeMap::new(),
            lock_answers: BTreeMap::new(),
            lock_requests: Vec::new(),
            pongs: Vec::new(),
            links: BTreeMap::new(),
            devices: Vec::new(),
            registrations: Vec::new(),
            maps: Vec::new(),
            streams: Vec::new(),
            connections,
        }
    }

    fn device(&self, machine: &str, node: &str) -> Option<usize> {
        self.devices
            .iter()
            .position(|device| device.machine_key == machine && device.node_key == node)
    }

    fn register(&mut self, ask: &Registration, url: &str) -> Value {
        let at = self.device(&ask.machine_key, &ask.node_key);
        if ask.logout {
            if let Some(at) = at {
                self.devices[at].logged_out = true;
            }
            return json!({});
        }
        if let Some(why) = &self.refusal {
            return json!({ "Error": why });
        }
        let known = at
            .map(|at| &self.devices[at])
            .filter(|device| !device.logged_out);
        if known.is_some_and(|device| device.expired) {
            return json!({ "NodeKeyExpired": true });
        }
        let proven = known.is_some()
            || !ask.followup.is_empty()
            || !self.links_for_keys && self.auth_keys.contains(&ask.auth_key);
        if !proven {
            if !ask.auth_key.is_empty() && !self.links_for_keys {
                return json!({ "Error": "invalid key" });
            }
            let link = format!("{url}/register/{}", self.links.len() + 1);
            self.links.insert(link.clone(), false);
            return json!({ "AuthURL": link });
        }
        self.admit(ask);
        let (id, login) = &self.user;
        json!({
            "User": { "ID": id },
            "Login": { "LoginName": login, "DisplayName": login },
            "MachineAuthorized": self.authorized,
        })
    }

    fn admit(&mut self, ask: &Registration) {
        let found = self
            .device(&ask.machine_key, &ask.node_key)
            .or_else(|| self.device(&ask.machine_key, &ask.old_node_key));
        if let Some(at) = found {
            let device = &mut self.devices[at];
            if device.node_key != ask.node_key {
                let old = mem::replace(&mut device.node_key, ask.node_key.clone());
                device.old_node_keys.push(old);
            }
            device.logged_out = false;
            device.expired = false;
        } else {
            let id = self.devices.iter().map(|d| d.node_id).max().unwrap_or(0) + 1;
            self.add(&ask.machine_key, &ask.node_key, id, &format!("n{id}"));
        }
    }

    fn add(&mut self, machine: &str, node: &str, node_id: i64, stable_id: &str) {
        self.devices.push(Device {
            machine_key: machine.to_owned(),
            node_key: node.to_owned(),
            old_node_keys: Vec::new(),
            node_id,
            stable_id: stable_id.to_owned(),
            logged_out: false,
            expired: false,
            disco_key: String::new(),
            hostname: String::new(),
        });
    }

    fn own_node(&self, device: &Device) -> Value {
        let id = device.node_id;
        let address = format!("100.64.{}.{}/32", (id >> 8) & 255, id & 255);
        let name = if device.hostname.is_empty() {
            format!("node{id}")
        } else {
            device.hostname.clone()
        };
        let mut node = json!({
            "ID": id,
            "StableID": device.stable_id,
            "Name": format!("{name}.{DOMAIN}."),
            "User": self.user.0,
            "Key": device.node_key,
            "Machine": device.machine_key,
            "DiscoKey": device.disco_key,
            "Addresses": [address],
            "AllowedIPs": [address],
            "MachineAuthorized": self.authorized,
        });
        if device.expired {
            node["KeyExpiry"] = json!(EXPIRED_AT);
            node["Expired"] = json!(true);
        }
        for (name, value) in &self.own_fields {
            node[name.as_str()] = value.clone();
        }
        node
    }

    fn full_map(&self, device: &Device) -> Value {
        let (id, login) = &self.user;
        let allow_all = json!([{
            "SrcIPs": ["*"],
            "DstPorts": [{ "IP": "*", "Ports": { "First": 0, "Last": 65535 } }],
        }]);
        let mut map = json!({
            "Node": self.own_node(device),
            "Domain": DOMAIN,
            "UserProfiles": [{ "ID": id, "LoginName": login, "DisplayName": login }],
            "PacketFilter": allow_all,
            "ControlTime": OffsetDateTime::now_utc().format(&Rfc3339).expect("now formats"),
        });
        for (name, value) in &self.fields {
            map[name.as_str()] = value.clone();
        }
        if let Some(peers) = self.peers_for.get(&device.node_key) {
            map["Peers"] = peers.clone();
        }
        if let Some(peers) = map.get_mut("Peers").and_then(Value::as_array_mut) {
            peers.retain(|peer| peer["ID"] != device.node_id);
        }
        map
    }

    fn map(&mut self, machine: &str, request: Value) -> Response<Reply> {
        let node_key = field(&request, "NodeKey");
        let streaming = request["Stream"] == true;
        let zstd = request["Compress"] == "zstd";
        let found = self
            .device(machine, &node_key)
            .filter(|&at| !self.devices[at].logged_out);
        if let Some(at) = found {
            let device = &mut self.devices[at];
            if let Some(disco) = request["DiscoKey"].as_str() {
                disco.clone_into(&mut device.disco_key);
            }
            if let Some(hostname) = request["Hostinfo"]["Hostname"].as_str() {
                hostname.clone_into(&mut device.hostname);
            }
        }
        self.maps.push(request);
        let Some(at) = found else {
            return text(StatusCode::NOT_FOUND, "node not found");
        };
        if !streaming {
            return reply(StatusCode::OK, Reply::Full(None));
        }
        let (frames, body) = mpsc::unbounded_channel();
        let stream = MapStream {
            machine_key: machine.to_owned(),
            node_key,
            zstd,
            frames,
        };
        if !self.map_held {
            stream.send(&self.full_map(&self.devices[at]));
        }
        self.streams.push(stream);
        reply(StatusCode::OK, Reply::Frames(body))
    }

    fn refresh(&mut self) {
        if self.silent {
            return;
        }
        let mut streams = mem::take(&mut self.streams);
        streams.retain(
            |stream| match self.device(&stream.machine_key, &stream.node_key) {
                Some(at) => stream.send(&self.full_map(&self.devices[at])),
                None => !stream.frames.is_closed(),
            },
        );
        self.streams = streams;
    }
}

struct State {
    key: MachineKeyPair,
    url: String,
    inner: watch::Sender<Inner>,
}

impl State {
    /// Resolves unless the server has been told to be silent.
    async fn gate(&self) {
        let mut changes = self.inner.subscribe();
        let _ = changes.wait_for(|inner| !inner.silent).await;
    }

    /// The Noise response to the initiation in `headers`, and the client's machine key.
    fn handshake(&self, headers: &HeaderMap) -> Option<(Vec<u8>, Session, String)> {
        let header = headers.get("x-tailscale-handshake")?;
        let mut init = STANDARD.decode(header.as_bytes()).ok()?;
        // Version, type 1 (initiation), length, then the Noise message.
        let [v0, v1, 1, l0, l1, message @ ..] = init.as_mut_slice() else {
            return None;
        };
        if usize::from(u16::from_be_bytes([*l0, *l1])) != message.len() {
            return None;
        }
        let version = u16::from_be_bytes([*v0, *v1]);
        let prologue = format!("Tailscale Control Protocol v{version}");
        let keys = self.key.to_x25519_dalek();
        let received = ReceivedHandshake::new(message, prologue.as_bytes(), &keys)?;
        let machine = MachinePublicKey::from_bytes(received.peer_static_pub.to_bytes()).to_string();
        let size = u16::try_from(ReceivedHandshake::RESP_SIZE).expect("a short response");
        let mut response = vec![2];
        response.extend_from_slice(&size.to_be_bytes());
        response.resize(3 + ReceivedHandshake::RESP_SIZE, 0);
        let session = received.finish(&mut response[3..]);
        Some((response, session, machine))
    }

    async fn register(&self, machine: &str, body: Value) -> Value {
        let ask = Registration::read(machine, body);
        self.inner
            .send_modify(|inner| inner.registrations.push(ask.clone()));
        if !ask.followup.is_empty() && !ask.logout {
            let issued = self.inner.borrow().links.contains_key(&ask.followup);
            if !issued {
                return json!({ "Error": "unknown login link" });
            }
            let mut changes = self.inner.subscribe();
            let _ = changes
                .wait_for(|inner| inner.links.get(&ask.followup) == Some(&true))
                .await;
        }
        let mut answer = Value::Null;
        self.inner
            .send_modify(|inner| answer = inner.register(&ask, &self.url));
        answer
    }

    fn map(&self, machine: &str, body: Value) -> Response<Reply> {
        let mut answer = text(StatusCode::NOT_FOUND, "no map");
        self.inner.send_modify(|inner| {
            if !inner.map_missing {
                answer = inner.map(machine, body);
            }
        });
        answer
    }

    fn tailnet_lock(&self, what: &str, body: Value) -> Response<Reply> {
        let mut answer = None;
        self.inner.send_modify(|inner| {
            inner.lock_requests.push((what.to_owned(), body));
            answer = inner.lock_answers.get(what).cloned();
        });
        answer.map_or_else(
            || text(StatusCode::NOT_FOUND, "no answer"),
            |answer| json_reply(&answer),
        )
    }
}

enum Reply {
    Full(Option<Bytes>),
    Frames(mpsc::UnboundedReceiver<Bytes>),
}

impl Body for Reply {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        let next = match self.get_mut() {
            Self::Full(data) => Poll::Ready(data.take()),
            Self::Frames(frames) => frames.poll_recv(cx),
        };
        next.map(|data| data.map(|data| Ok(Frame::data(data))))
    }
}

fn reply(status: StatusCode, body: Reply) -> Response<Reply> {
    let mut response = Response::new(body);
    *response.status_mut() = status;
    response
}

fn text(status: StatusCode, message: &'static str) -> Response<Reply> {
    reply(
        status,
        Reply::Full(Some(Bytes::from_static(message.as_bytes()))),
    )
}

fn json_reply(value: &Value) -> Response<Reply> {
    reply(StatusCode::OK, Reply::Full(Some(value.to_string().into())))
}

pub struct FakeControl {
    state: Arc<State>,
    owner: Owner,
}

impl FakeControl {
    /// Registrations carrying one of `auth_keys` are accepted at once.
    pub async fn start(auth_keys: &[&str]) -> Self {
        Self::listen(auth_keys, None).await
    }

    /// [`Self::start`] over TLS, for `localhost`, under a certificate returned in PEM.
    pub async fn start_tls(auth_keys: &[&str]) -> (Self, String) {
        let names = vec!["localhost".to_owned()];
        let made = rcgen::generate_simple_self_signed(names).expect("a certificate");
        let certificate = made.cert.pem();
        let key = made.signing_key.serialize_pem();
        let certs =
            Certs::new(certificate.as_bytes(), key.as_bytes()).expect("the certificate just made");
        let tls = TlsServer::new(&ServerOptions {
            certs: Arc::new(certs),
            client_auth: ClientAuth::None,
            client_ca_pem: None,
            alpn: Vec::new(),
        })
        .expect("a TLS server");
        (Self::listen(auth_keys, Some(tls)).await, certificate)
    }

    async fn listen(auth_keys: &[&str], tls: Option<TlsServer>) -> Self {
        let (listener, addr) = bind().await;
        let scope = Scope::new();
        let url = match tls {
            Some(_) => format!("https://localhost:{}", addr.port()),
            None => format!("http://{addr}"),
        };
        let state = Arc::new(State {
            key: MachineKeyPair::random(),
            url,
            inner: watch::Sender::new(Inner::new(auth_keys, scope.child())),
        });
        let serving = state.clone();
        accept(&scope, listener, move |stream| {
            let connections = serving.inner.borrow().connections.clone();
            let (state, tls) = (serving.clone(), tls.clone());
            connections.spawn(serve(state, connections.clone(), tls, stream));
        });
        Self {
            state,
            owner: Owner(scope),
        }
    }

    pub fn url(&self) -> &str {
        &self.state.url
    }

    pub fn devices(&self) -> Vec<Device> {
        self.state.inner.borrow().devices.clone()
    }

    pub fn registrations(&self) -> Vec<Registration> {
        self.state.inner.borrow().registrations.clone()
    }

    pub fn reports(&self) -> Vec<Value> {
        self.requests(false)
    }

    pub fn polls(&self) -> Vec<Value> {
        self.requests(true)
    }

    fn requests(&self, streaming: bool) -> Vec<Value> {
        let inner = self.state.inner.borrow();
        inner
            .maps
            .iter()
            .filter(|request| (request["Stream"] == true) == streaming)
            .cloned()
            .collect()
    }

    /// A device the server already knows, as one that another client registered.
    pub fn add_device(&self, machine_key: &str, node_key: &str, node_id: i64, stable_id: &str) {
        self.modify(|inner| inner.add(machine_key, node_key, node_id, stable_id));
    }

    pub fn approve(&self) {
        self.modify(|inner| inner.links.values_mut().for_each(|visited| *visited = true));
    }

    /// Sends `delta` as the next response of every open map stream, and says how many there
    /// were. Nothing is kept for a stream opened later.
    pub fn push(&self, delta: Value) -> usize {
        let mut reached = 0;
        self.modify(|inner| {
            if !inner.silent {
                inner.streams.retain(|stream| stream.send(&delta));
                reached = inner.streams.len();
            }
        });
        reached
    }

    /// Sends every open map stream the whole network again.
    pub fn refresh(&self) {
        self.modify(Inner::refresh);
    }

    /// Whether HTTP/2 is preceded by an early payload on connections made from now on.
    pub fn set_early_payload(&self, early: bool) {
        self.modify(|inner| inner.early_payload = early);
    }

    pub fn redirect_key(&self, location: &str) {
        self.modify(|inner| inner.key_moved = Some(location.to_owned()));
    }

    pub fn tell_key_of(&self, other: &Self) {
        self.modify(|inner| inner.key_told = Some(other.state.key.public.to_string()));
    }

    /// Answers an auth key with a login link from now on.
    pub fn answer_keys_with_links(&self) {
        self.modify(|inner| inner.links_for_keys = true);
    }

    pub fn refuse_registration(&self, why: Option<&str>) {
        self.modify(|inner| inner.refusal = why.map(str::to_owned));
    }

    /// Expires the node key of every device; a new one with proof of identity replaces it.
    pub fn expire_node_key(&self) {
        self.modify(|inner| {
            inner.devices.iter_mut().for_each(|d| d.expired = true);
            inner.refresh();
        });
    }

    pub fn set_user(&self, id: i64, login: &str) {
        self.modify(|inner| {
            inner.user = (id, login.to_owned());
            inner.refresh();
        });
    }

    /// Makes the device with node ID `old` another node, with ID `new`.
    pub fn set_node_id(&self, old: i64, new: i64) {
        self.modify(|inner| {
            for device in inner.devices.iter_mut().filter(|d| d.node_id == old) {
                device.node_id = new;
                device.stable_id = format!("n{new}");
            }
            inner.refresh();
        });
    }

    pub fn set_authorized(&self, authorized: bool) {
        self.modify(|inner| {
            inner.authorized = authorized;
            inner.refresh();
        });
    }

    /// Sets a field of every later full response; `null` takes it back. Open streams see it
    /// after [`Self::refresh`] or [`Self::push`].
    pub fn set_field(&self, name: &str, value: Value) {
        self.modify(|inner| set(&mut inner.fields, name, value));
    }

    /// [`Self::set_field`] for a field of the node's own entry.
    pub fn set_own_field(&self, name: &str, value: Value) {
        self.modify(|inner| set(&mut inner.own_fields, name, value));
    }

    pub fn set_peers(&self, peers: Value) {
        self.set_field("Peers", peers);
    }

    /// Gives the device with `node_key` peers of its own, in place of [`Self::set_peers`]'s.
    pub fn set_peers_for(&self, node_key: &str, peers: Value) {
        self.modify(|inner| {
            inner.peers_for.insert(node_key.to_owned(), peers);
        });
    }

    /// Map streams opened while held say nothing until a later refresh or push.
    pub fn set_map_held(&self, held: bool) {
        self.modify(|inner| inner.map_held = held);
    }

    /// Answers `/machine/tka/{what}` with `answer`; a request without an answer gets 404.
    pub fn answer_lock(&self, what: &str, answer: Value) {
        self.modify(|inner| {
            inner.lock_answers.insert(what.to_owned(), answer);
        });
    }

    /// The Tailnet Lock requests so far, each under the end of its path.
    pub fn lock_requests(&self) -> Vec<(String, Value)> {
        self.state.inner.borrow().lock_requests.clone()
    }

    pub fn pongs(&self) -> Vec<(String, String, String)> {
        self.state.inner.borrow().pongs.clone()
    }

    pub fn set_dns(&self, config: Value) {
        self.set_field("DNSConfig", config);
    }

    /// Without one every packet is allowed.
    pub fn set_packet_filter(&self, rules: Value) {
        self.set_field("PacketFilter", rules);
    }

    pub fn set_derp_map(&self, map: Value) {
        self.set_field("DERPMap", map);
    }

    /// Answers `/machine/map` with 404, which tells a client its node was removed.
    pub fn set_map_missing(&self, missing: bool) {
        self.modify(|inner| inner.map_missing = missing);
    }

    /// Holds every request unanswered and drops what would be pushed, keeping the sockets.
    pub fn set_silent(&self, silent: bool) {
        self.modify(|inner| inner.silent = silent);
    }

    pub fn drop_connections(&self) {
        let root = &self.owner.0;
        self.modify(|inner| {
            inner.connections.cancel();
            inner.connections = root.child();
            inner.streams.clear();
        });
    }

    /// Resolves once `done` holds, looking again after every request and change of a setting.
    /// It has no time limit of its own.
    pub async fn until(&self, done: impl FnMut() -> bool) {
        until_changed(&self.state.inner, done).await;
    }

    fn modify(&self, change: impl FnOnce(&mut Inner)) {
        self.state.inner.send_modify(change);
    }
}

fn set(fields: &mut Map<String, Value>, name: &str, value: Value) {
    if value.is_null() {
        fields.remove(name);
    } else {
        fields.insert(name.to_owned(), value);
    }
}
