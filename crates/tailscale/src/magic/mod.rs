//! How packets reach a peer: directly over UDP, or through a relay.

mod derp;
mod direct;
mod disco;
mod netcheck;
mod path;
mod portmap;
mod relay;
mod relays;
mod socket;
mod stun;

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use concord_common::Tasks;
use concord_common::mesh::{MeshPath, MeshPing};
use rand::seq::IteratorRandom as _;
use tokio::sync::watch;
use tokio::time::Instant;
use ts_keys::{DiscoPublicKey, NodePublicKey};
use ts_packet::PacketMut;

use self::direct::{Checked, Direct, Event};
use self::disco::{Disco, Message};
pub(crate) use self::path::From;
use self::path::{Input, Output, PING_TIMEOUT, Path, Ways};
use self::relay::{Arrival, RelayEvent};
use self::relays::Relays;
use crate::types::{Env, LocalReport, Netmap, NodeError, Peer, RegionId, Reply, Transport};

/// What a pong says a ping through a relay came from, with the region as its port
/// (`tailcfg.DerpMagicIPAddr`).
const RELAY_MAGIC: Ipv4Addr = Ipv4Addr::new(127, 3, 3, 40);

/// How long after the last packet the receive buffers are kept.
const RECEIVE_IDLE: Duration = Duration::from_secs(60);

/// A `WireGuard` packet, not yet authenticated.
pub(crate) struct Arrived {
    pub(crate) from: From,
    pub(crate) packet: PacketMut,
}

/// The disco keys a peer may be using, as `updateDiscoKey` and `updateTSMPDiscoKey` weigh them.
#[derive(Default)]
struct DiscoKeys {
    control: Option<DiscoPublicKey>,
    /// What the peer itself said inside the tunnel.
    told: Option<DiscoPublicKey>,
    use_told: bool,
}

impl DiscoKeys {
    fn active(&self) -> Option<&DiscoPublicKey> {
        if self.use_told {
            self.told.as_ref()
        } else {
            self.control.as_ref()
        }
    }

    fn has(&self, key: &DiscoPublicKey) -> bool {
        self.keys().any(|known| known == key)
    }

    fn keys(&self) -> impl Iterator<Item = &DiscoPublicKey> {
        self.control.iter().chain(&self.told)
    }

    fn set_control(&mut self, key: Option<DiscoPublicKey>) {
        if key.is_none() {
            self.use_told = self.told.is_some();
        } else if self.control == self.told && key != self.control {
            // The peer restarted since it told.
            self.use_told = false;
        }
        self.control = key;
    }

    fn set_told(&mut self, key: DiscoPublicKey) {
        self.told = Some(key);
        self.use_told = true;
    }
}

struct Remote {
    path: Path,
    disco: DiscoKeys,
    wireguard_only: bool,
}

struct Pinging {
    reply: Reply<MeshPing>,
    until: Instant,
}

pub(crate) struct Magic {
    report: watch::Sender<LocalReport>,
    disco: Disco,
    relays: Relays,
    direct: Direct,
    /// Whether the control server hears of a new home, and can tell the peers.
    polling: watch::Receiver<bool>,
    events: Vec<Arrival>,
    last_active: Instant,
    /// Peers to tell where to call once the check under way has said.
    calls: HashSet<(NodePublicKey, RegionId)>,
    own: Option<NodePublicKey>,
    peers: HashMap<NodePublicKey, Remote>,
    /// The earliest time one of their paths wants a tick.
    paths_due: Option<Instant>,
    pings: HashMap<u64, Pinging>,
    next_ping: u64,
}

impl Magic {
    pub(crate) fn new(
        env: Arc<dyn Env>,
        tasks: Tasks,
        report: watch::Sender<LocalReport>,
        polling: watch::Receiver<bool>,
    ) -> Self {
        let disco = Disco::new();
        report.send_modify(|report| report.disco = Some(*disco.public()));
        let relays = Relays::new(env.clone(), tasks.clone(), report.subscribe());
        Self {
            report,
            disco,
            relays,
            direct: Direct::new(env, tasks),
            polling,
            events: Vec::new(),
            last_active: Instant::now(),
            calls: HashSet::new(),
            own: None,
            peers: HashMap::new(),
            paths_due: None,
            pings: HashMap::new(),
            next_ping: 0,
        }
    }

    pub(crate) fn install(&mut self, map: Option<&Netmap>, now: Instant) {
        self.own = map.map(|map| map.key.public);
        self.relays.set_key(map.map(|map| map.key.clone()), now);
        let Some(map) = map else {
            self.peers.clear();
            self.paths_due = None;
            self.pings.clear();
            self.calls.clear();
            self.relays.set_home(None, now);
            self.direct.install(None, Transport::Any, now);
            self.forget_unused();
            return;
        };
        self.relays.set_map(map.relays.clone(), now);
        let regions = &map.relays.regions;
        if self
            .relays
            .home()
            .is_some_and(|home| !regions.contains_key(&home))
        {
            self.set_home(None, now);
        }
        let limited = self.direct.install(Some(&map.relays), map.transport, now);

        let alone = self.peers.is_empty();
        let mut old = std::mem::take(&mut self.peers);
        for peer in &map.peers {
            let mut remote = old
                .remove(&peer.key)
                .filter(|remote| remote.wireguard_only == peer.wireguard_only)
                .unwrap_or_else(|| Remote {
                    path: Path::new(peer.wireguard_only, map.silent),
                    disco: DiscoKeys::default(),
                    wireguard_only: peer.wireguard_only,
                });
            remote.disco.set_control(peer.disco);
            let disco = remote.disco.active().copied();
            self.peers.insert(peer.key, remote);
            self.update_path(peer, disco, map.silent, now);
        }
        self.paths_due = self.first_due();
        self.forget_unused();
        if limited {
            self.forget_paths(now);
        }
        if alone && !self.peers.is_empty() {
            self.direct.check(now);
        }
    }

    /// Nothing is kept for a peer or a disco key that is no longer in use.
    fn forget_unused(&mut self) {
        let peers = &self.peers;
        let keys = peers.values().flat_map(|peer| peer.disco.keys());
        let used: HashSet<&DiscoPublicKey> = keys.collect();
        self.disco.retain(|key| used.contains(key));
        self.calls.retain(|(node, _)| peers.contains_key(node));
        self.relays.retain_peers(|node| peers.contains_key(node));
    }

    /// The key `peer` says it uses.
    pub(crate) fn disco_key(&mut self, peer: &NodePublicKey, key: DiscoPublicKey, now: Instant) {
        if let Some(remote) = self.peers.get_mut(peer) {
            let changed = remote.disco.told != Some(key);
            remote.disco.set_told(key);
            if changed {
                self.forget_unused();
            }
            self.step(peer, Input::DiscoKey(Some(key)), now);
        }
    }

    fn update_path(
        &mut self,
        peer: &Peer,
        disco: Option<DiscoPublicKey>,
        silent: bool,
        now: Instant,
    ) {
        for input in [
            Input::Silent(silent),
            Input::DiscoKey(disco),
            Input::HomeRelay(peer.home_relay),
            Input::Endpoints(&peer.endpoints),
        ] {
            self.step(&peer.key, input, now);
        }
    }

    /// Any relay is better than none: peers look for this node at its home alone. While they
    /// would not hear of another, the one they know stays.
    fn choose_home(&mut self, nearest: Option<RegionId>, now: Instant) {
        let home = self.relays.home();
        if home.is_some() && !*self.polling.borrow() {
            return;
        }
        let regions = &self.relays.map().regions;
        let nearest = nearest.filter(|nearest| regions.contains_key(nearest));
        let chosen = nearest.or(home).or_else(|| {
            let usable = regions.iter().filter(|(_, region)| {
                !region.no_measure_no_home && region.nodes.iter().any(|node| !node.stun_only)
            });
            usable.map(|(id, _)| *id).choose(&mut rand::rng())
        });
        self.set_home(chosen, now);
    }

    fn set_home(&mut self, home: Option<RegionId>, now: Instant) {
        self.relays.set_home(home, now);
        self.report.send_if_modified(|report| {
            let changed = report.home_relay != home;
            report.home_relay = home;
            changed
        });
    }

    fn checked(&mut self, checked: Checked, now: Instant) {
        self.choose_home(checked.nearest, now);
        self.report.send_if_modified(|report| {
            report.recent_latency = checked.recent;
            report.relay_latency = checked.latency;
            report.v6 = checked.v6;
            let next = LocalReport {
                endpoints: checked.endpoints,
                nearest_relay: checked.nearest,
                udp: Some(checked.udp),
                mapping_varies: checked.mapping_varies,
                mappers: checked.mappers,
                ..report.clone()
            };
            let changed = *report != next;
            *report = next;
            changed
        });
        for (node, via) in std::mem::take(&mut self.calls) {
            self.call_me(&node, via, now);
        }
        let idle = now.saturating_duration_since(self.last_active);
        self.direct.plan_next(idle, !self.peers.is_empty(), now);
    }

    fn call_me(&mut self, node: &NodePublicKey, via: RegionId, now: Instant) {
        if !self.direct.is_fresh(now) {
            if self.calls.is_empty() {
                self.direct.check(now);
            }
            self.calls.insert((*node, via));
            return;
        }
        let own: Vec<SocketAddr> = {
            let report = self.report.borrow();
            report.endpoints.iter().map(|own| own.addr).collect()
        };
        if !own.is_empty() {
            self.tell(node, From::Relay(via), &Message::CallMeMaybe(own), now);
        }
    }

    /// The host sent a packet, or got one.
    pub(crate) fn active(&mut self, now: Instant) {
        self.last_active = now;
    }

    /// Whether what is still to be sent should wait where it is.
    pub(crate) fn is_full(&self) -> bool {
        self.direct.is_full()
    }

    /// Every socket of the node's is suspect.
    pub(crate) fn link_changed(&mut self, now: Instant) {
        self.relays.reconnect(now);
        self.direct.rebind(now);
        self.forget_paths(now);
    }

    fn forget_paths(&mut self, now: Instant) {
        let peers: Vec<NodePublicKey> = self.peers.keys().cloned().collect();
        for peer in peers {
            self.step(&peer, Input::Rebound, now);
        }
    }

    /// Adds the `WireGuard` packets that arrived. It may return without any, when a deadline or
    /// [`Self::is_full`] may have changed. Cancel-safe.
    pub(crate) async fn recv(&mut self, into: &mut Vec<Arrived>) {
        tokio::select! {
            () = self.relays.recv(&mut self.events) => {}
            () = self.direct.ready() => {}
        }
        let now = Instant::now();
        for (line, event) in std::mem::take(&mut self.events) {
            match event {
                RelayEvent::Packet {
                    region,
                    from,
                    packet,
                } => {
                    self.direct.heard_relay(region, now);
                    if self.peers.contains_key(&from) && self.relays.is_current(region, &line) {
                        self.relays.heard(from, region);
                    }
                    if Disco::is_disco(packet.as_ref()) {
                        self.disco_from(From::Relay(region), Some(&from), packet, now);
                    } else if self.peers.contains_key(&from) {
                        let from = From::Relay(region);
                        into.push(Arrived { from, packet });
                    }
                }
                RelayEvent::Alive(region) => self.direct.heard_relay(region, now),
                RelayEvent::Connected(region) => {
                    self.direct.heard_relay(region, now);
                    tracing::debug!(region, "[Tailscale] relay connected");
                }
                RelayEvent::Lost(region) => {
                    tracing::debug!(region, "[Tailscale] relay connection lost");
                    if self.relays.is_current(region, &line) {
                        self.relays.lost(region);
                    }
                    self.direct.check(now);
                }
                RelayEvent::PeerGone { region, peer } => {
                    tracing::trace!(region, ?peer, "[Tailscale] peer is not at this relay");
                    if self.relays.is_current(region, &line) {
                        self.relays.gone(&peer, region);
                    }
                }
            }
        }
        let (mut packets, mut events) = (Vec::new(), Vec::new());
        self.direct.take(&mut packets, &mut events, now);
        for (from, packet) in packets {
            let from = From::Direct(from);
            if Disco::is_disco(packet.as_ref()) {
                self.disco_from(from, None, packet, now);
            } else {
                into.push(Arrived { from, packet });
            }
        }
        for event in events {
            match event {
                Event::Echoed(node, to, took) => self.step(&node, Input::Echoed(to, took), now),
                Event::Checked(checked) => self.checked(checked, now),
                Event::Mappers(mappers) => {
                    self.report.send_if_modified(|report| {
                        let changed = report.mappers != mappers;
                        report.mappers = mappers;
                        changed
                    });
                }
            }
        }
        if into.is_empty() {
            self.rest(now);
        }
    }

    fn disco_from(
        &mut self,
        from: From,
        via: Option<&NodePublicKey>,
        packet: PacketMut,
        now: Instant,
    ) {
        let peers = &self.peers;
        let known = |key: &DiscoPublicKey| {
            peers
                .iter()
                .any(|(node, peer)| peer.disco.has(key) && via.is_none_or(|via| via == node))
        };
        let Some((sender, message)) = self.disco.open(packet, known) else {
            return;
        };
        // Nodes may share a disco key: one device signed in to two accounts.
        let named = match &message {
            Message::Ping { node, .. } => *node,
            _ => None,
        };
        let nodes: Vec<NodePublicKey> = self
            .peers
            .iter()
            .filter(|(node, peer)| {
                peer.disco.has(&sender)
                    && via.is_none_or(|via| via == *node)
                    && named.as_ref().is_none_or(|named| named == *node)
            })
            .map(|(node, _)| *node)
            .collect();
        for node in nodes {
            let input = match &message {
                Message::Ping { tx, .. } => Input::Ping { tx: *tx, from },
                Message::Pong { tx, .. } => Input::Pong { tx: *tx, from },
                Message::CallMeMaybe(endpoints) => Input::CallMeMaybe(from, endpoints),
            };
            self.step(&node, input, now);
        }
    }

    /// `peer` proved it sent a packet that came this way.
    pub(crate) fn heard(&mut self, peer: &NodePublicKey, from: From, now: Instant) {
        self.step(peer, Input::Received(from), now);
    }

    /// The bytes that left, or wait for a socket to take them; what goes both ways counts once.
    pub(crate) fn send(
        &mut self,
        to: &NodePublicKey,
        packets: Vec<PacketMut>,
        now: Instant,
    ) -> usize {
        self.step(to, Input::Send, now);
        let Some(peer) = self.peers.get(to) else {
            return 0;
        };
        let (Ways { direct, relayed }, home) = (peer.path.ways(now), peer.path.home());
        let mut by_relay = 0;
        let mut relay = |packet: PacketMut| {
            let len = packet.len();
            if self.relays.send(home, to, packet, now) {
                by_relay += len;
            }
        };
        let Some(addr) = direct else {
            if relayed {
                packets.into_iter().for_each(relay);
            }
            return by_relay;
        };
        if relayed {
            packets.iter().cloned().for_each(&mut relay);
        }
        let (by_socket, sent) = self.direct.send(addr, packets);
        if let Err(err) = sent {
            tracing::trace!("[Tailscale] UDP send: {err}");
            if err.kind() == io::ErrorKind::HostUnreachable {
                self.step(to, Input::Unreachable(addr), now);
            }
        }
        by_relay.max(by_socket)
    }

    fn tell(&mut self, node: &NodePublicKey, way: From, message: &Message, now: Instant) {
        let Some(disco) = self.peers.get(node).and_then(|peer| peer.disco.active()) else {
            return;
        };
        let packet = self.disco.seal(disco, message);
        match way {
            From::Relay(region) => {
                self.relays.send(Some(region), node, packet, now);
            }
            From::Direct(addr) => {
                if let (_, Err(err)) = self.direct.send(addr, vec![packet]) {
                    tracing::trace!("[Tailscale] disco send: {err}");
                }
            }
        }
    }

    fn step(&mut self, node: &NodePublicKey, input: Input<'_>, now: Instant) {
        let Some(peer) = self.peers.get_mut(node) else {
            return;
        };
        let mut out = Vec::new();
        let before = peer.path.deadline();
        peer.path.on(input, now, &mut out);
        let after = peer.path.deadline();
        if before != after {
            self.paths_due = if before == self.paths_due {
                self.first_due()
            } else {
                self.paths_due.into_iter().chain(after).min()
            };
        }
        for output in out {
            let (way, message) = match output {
                Output::Answered(token, way, latency) => {
                    self.answer(token, way, latency);
                    continue;
                }
                Output::Echo { to } => {
                    self.direct.echo(*node, to);
                    continue;
                }
                Output::CallMeMaybe { via } => {
                    self.call_me(node, via, now);
                    continue;
                }
                Output::Ping { tx, to } => {
                    let node = self.own;
                    (to, Message::Ping { tx, node })
                }
                Output::Pong { tx, to } => {
                    let seen = match to {
                        From::Direct(addr) => addr,
                        From::Relay(region) => SocketAddr::new(RELAY_MAGIC.into(), region),
                    };
                    (to, Message::Pong { tx, seen })
                }
            };
            self.tell(node, way, &message, now);
        }
    }

    pub(crate) fn ping(&mut self, node: &NodePublicKey, reply: Reply<MeshPing>, now: Instant) {
        let token = self.next_ping;
        self.next_ping = self.next_ping.wrapping_add(1);
        let until = now + PING_TIMEOUT;
        self.pings.insert(token, Pinging { reply, until });
        self.step(node, Input::UserPing(token), now);
    }

    fn answer(&mut self, token: u64, way: From, latency: Duration) {
        let Some(pinging) = self.pings.remove(&token) else {
            return;
        };
        let path = match way {
            From::Direct(addr) => MeshPath::Direct(addr.to_string()),
            From::Relay(id) => {
                let region = self.relays.map().regions.get(&id);
                MeshPath::Relay(region.map(|region| region.code.clone()).unwrap_or_default())
            }
        };
        let _ = pinging.reply.send(Ok(MeshPing { latency, path }));
    }

    fn first_due(&self) -> Option<Instant> {
        let paths = self.peers.values().map(|peer| &peer.path);
        paths.filter_map(Path::deadline).min()
    }

    pub(crate) fn deadline(&self) -> Option<Instant> {
        let pings = self.pings.values().map(|pinging| pinging.until);
        self.paths_due
            .into_iter()
            .chain(pings)
            .chain(self.relays.deadline())
            .chain(self.direct.deadline())
            .min()
    }

    pub(crate) fn tick(&mut self, now: Instant) {
        if self.paths_due.is_some_and(|at| at <= now) {
            let due: Vec<NodePublicKey> = self
                .peers
                .iter()
                .filter(|(_, peer)| peer.path.deadline().is_some_and(|at| at <= now))
                .map(|(node, _)| *node)
                .collect();
            // With none to replace, no step looks for the next one.
            self.paths_due = None;
            for node in due {
                self.step(&node, Input::Tick, now);
            }
            self.paths_due = self.first_due();
        }
        for (_, late) in self.pings.extract_if(|_, pinging| pinging.until <= now) {
            let _ = late.reply.send(Err(no_answer()));
        }
        self.relays.close_idle(now);
        self.direct.tick(now);
        self.rest(now);
    }

    /// No timer of its own: something wakes a node that has been in use within minutes, a session
    /// that expires at the latest.
    fn rest(&mut self, now: Instant) {
        if now.saturating_duration_since(self.last_active) >= RECEIVE_IDLE {
            self.direct.release_buffers();
        }
    }
}

fn no_answer() -> NodeError {
    io::Error::new(io::ErrorKind::TimedOut, "the peer did not answer").into()
}

#[cfg(test)]
pub(crate) mod tests {
    use tokio_util::sync::CancellationToken;
    use tokio_util::task::TaskTracker;
    use ts_keys::NodeKeyPair;

    use super::*;
    use crate::testing::TestEnv;
    use crate::types::{DnsPlan, NodeId, Own, RelayMap};

    fn magic() -> Magic {
        let tasks = Tasks::current(TaskTracker::new(), CancellationToken::new());
        let (_, polling) = watch::channel(false);
        let report = watch::Sender::default();
        Magic::new(Arc::new(TestEnv::new()), tasks, report, polling)
    }

    pub(crate) fn map(peers: Vec<Peer>) -> Netmap {
        Netmap {
            key: NodeKeyPair::random(),
            own: Own {
                addrs: Vec::new(),
                local: Vec::new(),
            },
            peers: peers.into_iter().map(Arc::new).collect(),
            exit: None,
            rules: Vec::new(),
            dns: DnsPlan::default(),
            withheld: Vec::new(),
            relays: Arc::new(RelayMap::default()),
            silent: false,
            transport: Transport::Any,
        }
    }

    pub(crate) fn peer() -> Peer {
        Peer {
            id: NodeId(2),
            stable_id: "n2".into(),
            key: NodeKeyPair::random().public,
            disco: Some(DiscoPublicKey::from_bytes([1; 32])),
            addrs: Vec::new(),
            routes: Vec::new(),
            endpoints: Vec::new(),
            home_relay: None,
            masquerade_v4: None,
            masquerade_v6: None,
            jailed: false,
            wireguard_only: false,
            owner: false,
        }
    }

    #[tokio::test]
    async fn a_peer_that_keeps_changing_its_disco_key_leaves_no_old_ones() {
        let (mut magic, now, peer) = (magic(), Instant::now(), peer());
        let node = peer.key;
        magic.install(Some(&map(vec![peer])), now);
        for _ in 0..1000 {
            let key = DiscoPublicKey::from_bytes(rand::random());
            magic.disco_key(&node, key, now);
            magic.disco.seal(&key, &Message::CallMeMaybe(Vec::new()));
            // The control server's key and the one last told.
            assert!(magic.disco.shared.len() <= 2);
        }
        magic.install(Some(&map(Vec::new())), now);
        assert!(magic.disco.shared.is_empty());
    }

    #[tokio::test]
    async fn a_node_kept_to_the_relays_leaves_its_direct_paths() {
        let (mut magic, now, mut peer) = (magic(), Instant::now(), peer());
        peer.wireguard_only = true;
        let node = peer.key;
        let mut map = map(vec![peer]);
        magic.install(Some(&map), now);
        let addr = "127.0.0.1:41641".parse().unwrap();
        magic.heard(&node, From::Direct(addr), now);
        let direct = |magic: &Magic| magic.peers[&node].path.ways(now).direct;
        assert_eq!(direct(&magic), Some(addr));
        map.transport = Transport::RelayOnly;
        magic.install(Some(&map), now);
        assert_eq!(direct(&magic), None);
    }

    #[tokio::test]
    async fn the_next_tick_is_that_of_the_peer_that_wants_it_first() {
        let (mut magic, start) = (magic(), Instant::now());
        let peers: Vec<Peer> = (0..4).map(|_| peer()).collect();
        let nodes: Vec<NodePublicKey> = peers.iter().map(|peer| peer.key).collect();
        magic.install(Some(&map(peers.clone())), start);
        assert_eq!(magic.paths_due, None);
        for second in 0..40 {
            let now = start + Duration::from_secs(second);
            if let Some(node) = nodes.get(second as usize % 9) {
                magic.send(node, vec![PacketMut::new(1)], now);
            }
            magic.tick(now);
            assert_eq!(magic.paths_due, magic.first_due(), "after {second} s");
        }
        magic.send(&nodes[0], vec![PacketMut::new(1)], start);
        assert!(magic.paths_due.is_some());
        magic.install(Some(&map(peers[1..].to_vec())), start);
        assert_eq!(magic.paths_due, magic.first_due());

        let mut now = start + Duration::from_secs(60);
        for node in &nodes {
            magic.send(node, vec![PacketMut::new(1)], now);
        }
        while let Some(at) = magic
            .paths_due
            .filter(|at| *at < start + Duration::from_secs(90))
        {
            now = now.max(at);
            magic.tick(now);
            assert_eq!(magic.paths_due, magic.first_due());
        }
    }

    #[tokio::test]
    async fn the_receive_buffers_go_a_minute_after_the_last_packet() {
        let (mut magic, now) = (magic(), Instant::now());
        let held = |magic: &mut Magic| !direct::tests::receive_buffer(&mut magic.direct).is_empty();
        direct::tests::receive_buffer(&mut magic.direct).push(0);
        magic.active(now);
        magic.tick(now + RECEIVE_IDLE - Duration::from_secs(1));
        assert!(held(&mut magic));
        magic.tick(now + RECEIVE_IDLE);
        assert!(!held(&mut magic));
    }

    #[tokio::test]
    async fn what_has_no_way_to_go_counts_no_bytes() {
        let (mut magic, now, peer) = (magic(), Instant::now(), peer());
        let node = peer.key;
        magic.install(Some(&map(vec![peer])), now);
        assert_eq!(magic.send(&node, vec![PacketMut::new(100)], now), 0);
    }
}
