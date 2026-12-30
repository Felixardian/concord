//! Whole nodes against the fake control server and relay, over loopback.

mod lock;
mod login;
mod network;
mod resolver;

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use base64::prelude::BASE64_STANDARD;
use concord_common::mesh::MeshLogin;
use concord_common::{BoxStream, IpVersion, PacketSession, Tasks};
use concord_platform::HomeDir;
use concord_tls::TrustStore;
use serde_json::{Value, json};
use tokio::net::UdpSocket;
use tokio::sync::{oneshot, watch};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use ts_keys::{MachineKeyPair, NodeKeyPair};

use crate::testing::{Device, FakeControl, FakeRelay, TestEnv};
use crate::{
    BackendState, DeviceDns, Env, Inbound, Node, NodeConfig, NodeError, NodeView, Secret, Started,
};

/// The key the recorded Go states were signed in with.
const KEY: &str = "tskey-a";
const PATIENCE: Duration = Duration::from_secs(30);
/// A packet sent before the other end is ready is lost, as on any network.
const RESEND: Duration = Duration::from_millis(500);
const STATE_DIR: &str = "tailscale";
const REGION: u16 = 1;

async fn within<T>(what: &str, work: impl Future<Output = T>) -> T {
    let done = timeout(PATIENCE, work).await;
    done.unwrap_or_else(|_| panic!("timed out waiting for {what}"))
}

/// Its UDP sockets are connected to the discard port and so hear nothing: what two nodes say to
/// each other goes by the relay, on a host with a network and on one without.
struct DeafUdp(Arc<TestEnv>);

#[async_trait]
impl Env for DeafUdp {
    async fn dial(&self, host: &str, port: u16, family: IpVersion) -> io::Result<BoxStream> {
        self.0.dial(host, port, family).await
    }

    fn by_proxy(&self) -> bool {
        self.0.by_proxy()
    }

    async fn bind_udp(&self, v6: bool, port: u16) -> io::Result<UdpSocket> {
        let socket = self.0.bind_udp(v6, port).await?;
        let nobody = SocketAddr::new(socket.local_addr()?.ip(), 9);
        socket.connect(nobody).await?;
        Ok(socket)
    }

    fn gateway(&self) -> Option<(Ipv4Addr, Ipv4Addr)> {
        self.0.gateway()
    }

    async fn dial_gateway(&self, to: SocketAddr) -> io::Result<BoxStream> {
        self.0.dial_gateway(to).await
    }

    async fn lookup(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        self.0.lookup(host).await
    }

    async fn dial_tailnet(&self, to: SocketAddr) -> io::Result<BoxStream> {
        self.0.dial_tailnet(to).await
    }

    async fn udp_tailnet(&self) -> io::Result<Arc<dyn PacketSession>> {
        self.0.udp_tailnet().await
    }

    async fn ping(&self, to: IpAddr) -> io::Result<Duration> {
        self.0.ping(to).await
    }

    fn trust(&self) -> &Arc<TrustStore> {
        self.0.trust()
    }

    fn device_dns(&self) -> DeviceDns {
        self.0.device_dns()
    }
}

/// A device: its home directory and how its node is configured. Nodes on it come and go.
struct Machine {
    home: tempfile::TempDir,
    env: Arc<TestEnv>,
    control_url: String,
    hostname: String,
    auth_key: String,
    ephemeral: bool,
    accept_routes: bool,
    exit_node: String,
}

impl Machine {
    fn new(control: &FakeControl, hostname: &str) -> Self {
        Self {
            home: tempfile::tempdir().unwrap(),
            env: Arc::new(TestEnv::new()),
            control_url: control.url().to_owned(),
            hostname: hostname.to_owned(),
            auth_key: String::new(),
            ephemeral: false,
            accept_routes: false,
            exit_node: String::new(),
        }
    }

    fn with_key(mut self, key: &str) -> Self {
        key.clone_into(&mut self.auth_key);
        self
    }

    fn config(&self) -> NodeConfig {
        NodeConfig {
            hostname: self.hostname.clone(),
            auth_key: Secret::new(self.auth_key.clone()),
            control_url: self.control_url.clone(),
            home: Arc::new(HomeDir::new(self.home.path())),
            state_dir: STATE_DIR.into(),
            ephemeral: self.ephemeral,
            accept_routes: self.accept_routes,
            exit_node: self.exit_node.clone(),
            exit_node_allow_lan_access: false,
        }
    }

    fn start(&self) -> Running {
        let tracker = TaskTracker::new();
        let tasks = Tasks::current(tracker.clone(), CancellationToken::new());
        let env = Arc::new(DeafUdp(self.env.clone()));
        let stop = CancellationToken::new();
        let Started {
            node,
            inbound,
            ended,
        } = Node::start(self.config(), env, &tasks, stop.clone());
        let view = node.view();
        let epoch = view.borrow().epoch;
        Running {
            node,
            view,
            tracker,
            stop,
            inbound,
            ended,
            epoch,
            waiting: VecDeque::new(),
            seen: HashSet::new(),
        }
    }

    fn state_path(&self) -> PathBuf {
        self.home.path().join(STATE_DIR).join("tailscaled.state")
    }

    fn state(&self) -> BTreeMap<String, Vec<u8>> {
        let file = fs::read(self.state_path()).expect("a state file");
        let file: BTreeMap<String, String> = serde_json::from_slice(&file).unwrap();
        let decode = |(key, value): (String, String)| {
            let value = BASE64_STANDARD.decode(value).unwrap();
            (key, value)
        };
        file.into_iter().map(decode).collect()
    }

    fn current_profile(&self) -> Option<Value> {
        let state = self.state();
        let key = String::from_utf8(state.get("_current-profile")?.clone()).unwrap();
        let profile = state.get(&key)?;
        Some(serde_json::from_slice(profile).unwrap())
    }

    /// The public half of the machine key on file.
    fn machine_key(&self) -> String {
        let text = String::from_utf8(self.state()["_machinekey"].clone()).unwrap();
        let pair = text.parse::<MachineKeyPair>().expect("a machine key");
        pair.public.to_string()
    }

    /// The public half of the current profile's node key.
    fn node_key(&self) -> String {
        let profile = self.current_profile().expect("a profile");
        let text = profile["Config"]["PrivateNodeKey"].as_str().unwrap();
        let pair = text.parse::<NodeKeyPair>().expect("a node key");
        pair.public.to_string()
    }

    /// Puts a state file Go wrote in place, as it is.
    fn seed(&self, go: &[u8]) {
        fs::create_dir_all(self.home.path().join(STATE_DIR)).unwrap();
        fs::write(self.state_path(), go).unwrap();
    }

    /// [`Self::seed`], with the recorded control server's address replaced by this one's.
    fn seed_here(&self, go: &str) {
        let file: BTreeMap<String, String> = serde_json::from_str(go).unwrap();
        let moved: BTreeMap<String, String> = file
            .into_iter()
            .map(|(key, value)| {
                let plain = BASE64_STANDARD.decode(&value).unwrap();
                let value = match String::from_utf8(plain) {
                    Ok(text) => BASE64_STANDARD.encode(retarget(&text, &self.control_url)),
                    Err(_) => value,
                };
                (key, value)
            })
            .collect();
        self.seed(&serde_json::to_vec(&moved).unwrap());
    }
}

fn retarget(text: &str, url: &str) -> String {
    const RECORDED: &str = "http://127.0.0.1:";
    let mut moved = String::new();
    let mut rest = text;
    while let Some((before, after)) = rest.split_once(RECORDED) {
        moved.push_str(before);
        moved.push_str(url);
        rest = after.trim_start_matches(|c: char| c.is_ascii_digit());
    }
    moved.push_str(rest);
    moved
}

struct Running {
    node: Node,
    view: watch::Receiver<NodeView>,
    tracker: TaskTracker,
    stop: CancellationToken,
    inbound: Inbound,
    ended: oneshot::Receiver<NodeError>,
    /// The identity [`Self::attach`] opened the queues for.
    epoch: crate::IdentityEpoch,
    waiting: VecDeque<Vec<u8>>,
    seen: HashSet<Vec<u8>>,
}

impl Running {
    async fn until(&mut self, what: &str, done: impl FnMut(&NodeView) -> bool) -> NodeView {
        let found = timeout(PATIENCE, self.view.wait_for(done)).await;
        let found = found.map(|view| view.expect("the node's view").clone());
        found.unwrap_or_else(|_| {
            let last = self.view.borrow().clone();
            panic!("timed out waiting for {what}; the node shows {last:?}")
        })
    }

    async fn running(&mut self) -> NodeView {
        let up = |view: &NodeView| {
            view.digest.state == BackendState::Running && view.login == MeshLogin::Idle
        };
        self.until("the node to run", up).await
    }

    async fn link(&mut self) -> String {
        let ready = |view: &NodeView| matches!(view.login, MeshLogin::Ready(_));
        match self.until("a login link", ready).await.login {
            MeshLogin::Ready(link) => link,
            other => panic!("not a link: {other:?}"),
        }
    }

    /// The link the node shows once it is not `old`.
    async fn next_link(&mut self, old: &str) -> String {
        let other = |view: &NodeView| matches!(&view.login, MeshLogin::Ready(link) if link != old);
        self.until("another login link", other).await;
        self.link().await
    }

    async fn failure(&mut self) -> String {
        let failed = |view: &NodeView| matches!(view.login, MeshLogin::Failed(_));
        match self.until("a failed login", failed).await.login {
            MeshLogin::Failed(why) => why,
            other => panic!("not a failure: {other:?}"),
        }
    }

    fn id(&self) -> String {
        let view = self.view.borrow();
        view.digest
            .own
            .as_ref()
            .expect("a node of its own")
            .id
            .clone()
    }

    fn peer_ids(&self) -> Vec<String> {
        let view = self.view.borrow();
        view.digest
            .peers
            .iter()
            .map(|peer| peer.id.clone())
            .collect()
    }

    /// Opens both queues for the identity in force, as a stack does.
    fn attach(&mut self) {
        self.epoch = self.view.borrow().epoch;
        assert!(self.inbound.open(self.epoch), "the identity just shown");
    }

    fn send(&self, packet: &[u8]) -> Option<usize> {
        let outbound = self.inbound.outbound();
        let room = outbound.has_room()?;
        if room {
            outbound.send(packet, &[], 0);
        }
        Some(usize::from(room))
    }

    async fn arrived(&mut self) -> Vec<u8> {
        let wake = self.inbound.wake();
        loop {
            let waiting = &mut self.waiting;
            self.inbound
                .drain(&mut |batch| waiting.extend(batch.iter().map(|packet| packet.to_vec())));
            if let Some(packet) = self.waiting.pop_front() {
                return packet;
            }
            wake.notified().await;
        }
    }

    /// Takes packets until `packet`. Any other that has not been expected before must not
    /// arrive at all.
    async fn expect(&mut self, packet: &[u8]) {
        loop {
            let got = self.arrived().await;
            if got == packet {
                self.seen.insert(got);
                return;
            }
            assert!(
                self.seen.contains(&got),
                "a packet nobody expected: {got:?}"
            );
        }
    }

    async fn stop(self) {
        self.stop.cancel();
        self.tracker.close();
        within("the node to stop", self.tracker.wait()).await;
    }
}

async fn deliver(from: &Running, to: &mut Running, packet: &[u8]) {
    let sending = async {
        loop {
            assert_eq!(from.send(packet), Some(1), "the sender's queue has room");
            if timeout(RESEND, to.expect(packet)).await.is_ok() {
                return;
            }
        }
    };
    within("a packet to arrive", sending).await;
}

/// A control server and a relay it tells every node of.
struct Net {
    control: FakeControl,
    relay: FakeRelay,
}

impl Net {
    async fn start() -> Self {
        let control = FakeControl::start(&[KEY]).await;
        let relay = FakeRelay::start().await;
        control.set_derp_map(relay.derp_map(REGION));
        Self { control, relay }
    }

    fn machine(&self, hostname: &str) -> Machine {
        Machine::new(&self.control, hostname).with_key(KEY)
    }

    /// Starts a node on each, the first first, and makes them peers.
    async fn connect(&self, first: &Machine, second: &Machine) -> (Running, Running) {
        let mut a = first.start();
        a.running().await;
        let mut b = second.start();
        b.running().await;
        self.introduce(&mut a, &mut b).await;
        (a, b)
    }

    fn device(&self, stable_id: &str) -> Device {
        let devices = self.control.devices();
        let found = devices
            .into_iter()
            .find(|device| device.stable_id == stable_id);
        found.expect("a device the server knows")
    }

    /// Tells both of each other, and waits until each can be reached through the relay.
    async fn introduce(&self, a: &mut Running, b: &mut Running) {
        let ids = [a.id(), b.id()];
        let reported = || {
            ids.iter().all(|id| {
                let disco = self.device(id).disco_key;
                disco.bytes().rev().take(64).any(|byte| byte != b'0')
            })
        };
        within("both disco keys", self.control.until(reported)).await;
        let peers = ids.iter().map(|id| peer(&self.device(id))).collect();
        self.control.set_peers(Value::Array(peers));
        self.control.refresh();
        for (node, other) in [(&mut *a, &ids[1]), (&mut *b, &ids[0])] {
            let listed = |view: &NodeView| view.digest.peers.iter().any(|peer| peer.id == *other);
            node.until("the other node", listed).await;
        }
        let seated = || {
            let connected = self.relay.connected();
            let connected: Vec<String> = connected.iter().map(ToString::to_string).collect();
            ids.iter()
                .all(|id| connected.contains(&self.device(id).node_key))
        };
        within("both at the relay", self.relay.until(seated)).await;
        a.attach();
        b.attach();
    }
}

/// `device` as a peer, at the address the fake server gives it.
fn peer(device: &Device) -> Value {
    let address = format!("100.64.0.{}/32", device.node_id);
    json!({
        "ID": device.node_id,
        "StableID": device.stable_id,
        "Name": format!("{}.fake.test.", device.hostname),
        "User": 1,
        "Key": device.node_key,
        "Machine": device.machine_key,
        "DiscoKey": device.disco_key,
        "Addresses": [address],
        "AllowedIPs": [address],
        "HomeDERP": REGION,
        "Online": true,
        "MachineAuthorized": true,
    })
}

fn udp(from: &str, to: &str, payload: &[u8]) -> Vec<u8> {
    let (from, to): (SocketAddrV4, SocketAddrV4) = (from.parse().unwrap(), to.parse().unwrap());
    let length = u16::try_from(8 + payload.len()).unwrap();
    let mut segment = Vec::new();
    for field in [from.port(), to.port(), length, 0] {
        segment.extend(field.to_be_bytes());
    }
    segment.extend(payload);
    ipv4(from, to, 17, segment, 6)
}

/// A TCP segment that asks to open a connection.
fn syn(from: &str, to: &str) -> Vec<u8> {
    let (from, to): (SocketAddrV4, SocketAddrV4) = (from.parse().unwrap(), to.parse().unwrap());
    let mut segment = Vec::new();
    segment.extend(from.port().to_be_bytes());
    segment.extend(to.port().to_be_bytes());
    segment.extend(1_u32.to_be_bytes());
    segment.extend(0_u32.to_be_bytes());
    // Twenty bytes of header, SYN, the whole window, no checksum yet, no urgent data.
    segment.extend([0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0]);
    ipv4(from, to, 6, segment, 16)
}

fn ipv4(
    from: SocketAddrV4,
    to: SocketAddrV4,
    protocol: u8,
    mut segment: Vec<u8>,
    checksum_at: usize,
) -> Vec<u8> {
    let (source, target) = (from.ip().octets(), to.ip().octets());
    let length = u16::try_from(segment.len()).unwrap().to_be_bytes();
    let pseudo = [
        source.as_slice(),
        &target,
        &[0, protocol],
        &length,
        &segment,
    ]
    .concat();
    // A UDP checksum of zero would mean that there is none.
    let sum = match checksum(&pseudo) {
        0 if protocol == 17 => u16::MAX,
        sum => sum,
    };
    segment[checksum_at..checksum_at + 2].copy_from_slice(&sum.to_be_bytes());

    let total = u16::try_from(20 + segment.len()).unwrap();
    let mut packet = vec![0x45, 0];
    packet.extend(total.to_be_bytes());
    packet.extend([0, 0, 0x40, 0, 64, protocol, 0, 0]);
    packet.extend(source);
    packet.extend(target);
    let header = checksum(&packet).to_be_bytes();
    packet[10..12].copy_from_slice(&header);
    packet.extend(segment);
    packet
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = data
        .chunks(2)
        .map(|pair| u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !u16::try_from(sum).unwrap()
}
