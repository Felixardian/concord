//! The packet task's loop and the tables it judges packets by.

use std::collections::{HashMap, HashSet};
use std::io;
use std::iter;
use std::net::IpAddr;
use std::sync::Arc;

use concord_common::Tasks;
use concord_common::mesh::PEERAPI_PORT;
use tokio::time::{Instant, sleep_until};
use ts_keys::NodeKeyPair;
use ts_packet::PacketMut;
use ts_tunnel::{Endpoint, PeerConfig, PeerId};

use super::Data;
use super::control::{self, Control};
use super::filter::{Filter, PeerApiPorts, Verdict};
use super::masquerade::Masquerade;
use super::packet::Parsed;
use super::queue::{Outgoing, Queues, contents};
use super::routes::Routes;
use crate::magic::{Arrived, From, Magic};
use crate::types::{
    IdentityEpoch, Install, Installed, Netmap, NodeError, NodeId, Peer, Traffic, WireCommand,
};

pub(super) async fn run(data: Data, tasks: Tasks) -> Result<(), NodeError> {
    let Data {
        env,
        mut commands,
        mut install,
        installed,
        report,
        mut link,
        polling,
        queues,
    } = data;
    let mut magic = Magic::new(env, tasks, report, polling);
    let mut wire = Wire::new();
    let mut outgoing: Vec<Outgoing> = Vec::new();
    let mut arrived: Vec<Arrived> = Vec::new();
    loop {
        let due = [wire.deadline(), magic.deadline()]
            .into_iter()
            .flatten()
            .min();
        tokio::select! {
            changed = install.changed() => {
                if changed.is_err() {
                    return Ok(());
                }
                let next = install.borrow_and_update().clone();
                wire.install(&next, &mut magic, &queues);
                installed.send_replace(Installed { version: next.version });
            }
            () = queues.recv(&mut outgoing), if !magic.is_full() => wire.outbound(&mut outgoing, &mut magic),
            () = magic.recv(&mut arrived) => wire.inbound(&mut arrived, &mut magic, &queues),
            Some(command) = commands.recv() => wire.command(command, &mut magic),
            Ok(()) = link.changed() => magic.link_changed(Instant::now()),
            () = at(due) => {
                let now = Instant::now();
                magic.tick(now);
                wire.tick(now, &mut magic);
            }
        }
    }
}

async fn at(due: Option<Instant>) {
    match due {
        Some(due) => sleep_until(due).await,
        None => std::future::pending().await,
    }
}

struct Session {
    key: NodeKeyPair,
    tunnel: Endpoint,
}

#[derive(Clone, Copy, Default)]
struct Bytes {
    rx: u64,
    tx: u64,
}

struct Wire {
    epoch: IdentityEpoch,
    session: Option<Session>,
    peers: HashMap<PeerId, Arc<Peer>>,
    ids: HashMap<NodeId, PeerId>,
    next_id: u32,
    routes: Routes,
    filter: Filter,
    masquerade: Masquerade,
    peer_api: PeerApiPorts,
    /// As Go counts them, from when the peer came or last changed its key.
    traffic: HashMap<PeerId, Bytes>,
    /// Between a decrypted batch and the queue; kept for its allocation.
    passed: Vec<PacketMut>,
}

impl Wire {
    fn new() -> Self {
        Self {
            epoch: IdentityEpoch::default(),
            session: None,
            peers: HashMap::new(),
            ids: HashMap::new(),
            next_id: 0,
            routes: Routes::default(),
            filter: Filter::new(),
            masquerade: Masquerade::default(),
            peer_api: PeerApiPorts::default(),
            traffic: HashMap::new(),
            passed: Vec::new(),
        }
    }

    fn install(&mut self, install: &Install, magic: &mut Magic, queues: &Queues) {
        if self.epoch != install.epoch {
            self.epoch = install.epoch;
            queues.seal(install.epoch);
            self.filter.clear();
            self.session = None;
        }
        magic.install(install.map.as_deref(), Instant::now());
        match &install.map {
            Some(map) => self.install_map(map),
            None => {
                self.session = None;
                self.peers.clear();
                self.ids.clear();
                self.traffic.clear();
                self.routes = Routes::default();
            }
        }
    }

    fn install_map(&mut self, map: &Arc<Netmap>) {
        if self
            .session
            .as_ref()
            .is_none_or(|session| session.key != map.key)
        {
            self.peers.clear();
            self.ids.clear();
        }
        let Session { tunnel, .. } = match self.session.take() {
            Some(session) if session.key == map.key => self.session.insert(session),
            _ => self.session.insert(Session {
                key: map.key.clone(),
                tunnel: Endpoint::new(map.key.clone()),
            }),
        };

        // Peers that left or changed keys go before any is added: a key may have moved.
        let stay: HashSet<_> = map.peers.iter().map(|peer| (peer.id, &peer.key)).collect();
        self.peers.retain(|id, peer| {
            let stays = stay.contains(&(peer.id, &peer.key));
            if !stays {
                tunnel.remove_peer(*id);
                self.ids.remove(&peer.id);
            }
            stays
        });
        for peer in &map.peers {
            let id = *self.ids.entry(peer.id).or_insert_with(|| {
                let id = PeerId(self.next_id);
                self.next_id = self.next_id.wrapping_add(1);
                tunnel.upsert_peer(PeerConfig::new(id, peer.key, [0; 32]));
                id
            });
            self.peers.insert(id, peer.clone());
        }
        self.traffic.retain(|id, _| self.peers.contains_key(id));
        self.routes = Routes::new(map.peers.iter().map(|peer| &**peer), map.exit);
        self.masquerade = Masquerade::new(&map.own);
        let serves = |v4: bool| {
            let mut addrs = map.own.addrs.iter();
            addrs
                .any(|addr| addr.is_ipv4() == v4)
                .then_some(PEERAPI_PORT)
        };
        self.peer_api = PeerApiPorts {
            v4: serves(true),
            v6: serves(false),
        };
        self.filter.install(&map.own, &map.rules, self.peer_api);
        let (peers, routes) = (&self.peers, &self.routes);
        tunnel.retain_queued(|id, packet| {
            let target = Parsed::parse(packet).ok().and_then(|p| routes.to(p.dst));
            target.is_some() && target == peers.get(&id).map(|peer| peer.id)
        });
    }

    fn outbound(&mut self, outgoing: &mut Vec<Outgoing>, magic: &mut Magic) {
        if self.session.is_none() {
            outgoing.clear();
            return;
        }
        let now = Instant::now();
        // As in Go, one that is to go nowhere counts too.
        if !outgoing.is_empty() {
            magic.active(now);
        }
        let mut batches: HashMap<PeerId, Vec<PacketMut>> = HashMap::new();
        let mut waiting = outgoing.drain(..).peekable();
        while let Some(mut first) = waiting.next() {
            let target = self.target(contents(&mut first.packet));
            let rest = iter::from_fn(|| waiting.next_if(|next| next.follows));
            let frame = iter::once(first).chain(rest);
            let Some((id, peer)) = target else {
                frame.for_each(drop);
                continue;
            };
            let batch = batches.entry(id).or_default();
            batch.extend(frame.map(|Outgoing { mut packet, .. }| {
                self.masquerade.outbound(&peer, contents(&mut packet));
                packet
            }));
        }
        if let Some(session) = &mut self.session {
            let sealed = session.tunnel.send(now.into_std(), batches).to_peers;
            self.transmit(sealed, magic, now);
        }
    }

    /// Whom the packets of a frame go to, by its first.
    fn target(&mut self, packet: &[u8]) -> Option<(PeerId, Arc<Peer>)> {
        let parsed = Parsed::parse(packet);
        let node = self.routes.to(parsed.ok()?.dst)?;
        let id = *self.ids.get(&node)?;
        let peer = self.peers.get(&id)?;
        match self.filter.outbound(packet, peer.jailed) {
            Verdict::Pass => Some((id, peer.clone())),
            Verdict::Control => None,
            Verdict::Drop(why) => {
                tracing::trace!("[Tailscale] outgoing packet: {why}");
                None
            }
        }
    }

    fn transmit(
        &mut self,
        sealed: HashMap<PeerId, Vec<PacketMut>>,
        magic: &mut Magic,
        now: Instant,
    ) {
        for (id, packets) in sealed {
            if let Some(peer) = self.peers.get(&id) {
                let bytes = magic.send(&peer.key, packets, now);
                self.traffic.entry(id).or_default().tx += bytes as u64;
            }
        }
    }

    fn inbound(&mut self, arrived: &mut Vec<Arrived>, magic: &mut Magic, queues: &Queues) {
        let mut packets = arrived.drain(..).peekable();
        let now = Instant::now();
        // By where they came from, which tells the path a sender was heard on.
        while let Some(Arrived { from, packet }) = packets.next() {
            let mut run = vec![packet];
            while let Some(next) = packets.next_if(|next| next.from == from) {
                run.push(next.packet);
            }
            self.decrypt(run, from, magic, now);
        }
        if !self.passed.is_empty() {
            magic.active(now);
        }
        let dropped = queues.deliver(&mut self.passed);
        if dropped > 0 {
            tracing::trace!(dropped, "[Tailscale] incoming queue full");
        }
    }

    fn decrypt(&mut self, run: Vec<PacketMut>, from: From, magic: &mut Magic, now: Instant) {
        let Some(session) = &mut self.session else {
            return;
        };
        let received = session.tunnel.recv(now.into_std(), run);
        for (id, bytes) in received.received {
            self.traffic.entry(id).or_default().rx += bytes;
        }
        let mut answers: HashMap<PeerId, Vec<PacketMut>> = HashMap::new();
        for (id, packets) in received.to_local {
            let Some(peer) = self.peers.get(&id) else {
                continue;
            };
            magic.heard(&peer.key, from, now);
            for mut packet in packets {
                // `WireGuard` pads to 16 bytes.
                let (src, len) = match Parsed::parse(packet.as_ref()) {
                    Ok(parsed) => (parsed.src, parsed.packet.len()),
                    Err(why) => {
                        tracing::trace!("[Tailscale] incoming packet: {why}");
                        continue;
                    }
                };
                if !self.routes.owns(peer.id, src) {
                    tracing::trace!("[Tailscale] incoming packet from an address not the peer's");
                    continue;
                }
                packet.truncate(len);
                self.masquerade.inbound(peer, packet.as_mut());
                match self.filter.inbound(packet.as_ref(), peer.jailed) {
                    Verdict::Pass => self.passed.push(packet),
                    Verdict::Control => {
                        let Ok(parsed) = Parsed::parse(packet.as_ref()) else {
                            continue;
                        };
                        match control::read(&parsed) {
                            Some(Control::DiscoKey(key)) => magic.disco_key(&peer.key, key, now),
                            Some(Control::Ping(data)) => {
                                let port = self.peer_api.at(parsed.dst).unwrap_or_default();
                                let pong = control::pong(parsed.dst, parsed.src, data, port);
                                if let Some(mut pong) = pong {
                                    self.masquerade.outbound(peer, contents(&mut pong));
                                    answers.entry(id).or_default().push(pong);
                                }
                            }
                            None => {}
                        }
                    }
                    Verdict::Drop(why) => tracing::trace!("[Tailscale] incoming packet: {why}"),
                }
            }
        }
        self.transmit(received.to_peers, magic, now);
        if !answers.is_empty()
            && let Some(session) = &mut self.session
        {
            let sealed = session.tunnel.send(now.into_std(), answers).to_peers;
            self.transmit(sealed, magic, now);
        }
    }

    fn deadline(&self) -> Option<Instant> {
        let range = self.session.as_ref()?.tunnel.next_event()?;
        Some(Instant::from_std(range.end()))
    }

    fn tick(&mut self, now: Instant, magic: &mut Magic) {
        let Some(session) = &mut self.session else {
            return;
        };
        let sealed = session.tunnel.dispatch_events(now.into_std()).to_peers;
        self.transmit(sealed, magic, now);
    }

    fn command(&self, command: WireCommand, magic: &mut Magic) {
        match command {
            WireCommand::Ping { to, reply } => match self.peer_at(to) {
                Some(peer) => magic.ping(&peer.key, reply, Instant::now()),
                None => {
                    let why = format!("no peer has the address {to}");
                    let err = io::Error::new(io::ErrorKind::NotFound, why);
                    let _ = reply.send(Err(err.into()));
                }
            },
            WireCommand::Traffic(reply) => {
                let _ = reply.send(Ok(self.traffic()));
            }
        }
    }

    fn traffic(&self) -> Vec<Traffic> {
        let mut traffic: Vec<_> = self
            .peers
            .iter()
            .map(|(id, peer)| {
                let Bytes { rx, tx } = self.traffic.get(id).copied().unwrap_or_default();
                Traffic {
                    id: peer.stable_id.to_string(),
                    rx,
                    tx,
                }
            })
            .collect();
        traffic.sort_unstable_by(|a, b| a.id.cmp(&b.id));
        traffic
    }

    fn peer_at(&self, addr: IpAddr) -> Option<&Peer> {
        self.peers
            .get(self.ids.get(&self.routes.to(addr)?)?)
            .map(|peer| &**peer)
    }
}
