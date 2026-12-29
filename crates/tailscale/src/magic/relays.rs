//! The relay connections in use: the home region's, always, and others while packets go there.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use concord_common::Tasks;
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;
use ts_keys::{NodeKeyPair, NodePublicKey};
use ts_packet::PacketMut;

use super::relay::{self, Arrival, Relay};
use crate::types::{Env, LocalReport, Region, RegionId, RelayMap};

/// Go's `derpWriteQueueDepth`.
const QUEUE: usize = 32;
/// Go's `derpInactiveCleanupTime`, counted from the last packet sent.
const IDLE: Duration = Duration::from_secs(60);

struct Line {
    outgoing: mpsc::Sender<(NodePublicKey, PacketMut)>,
    home: watch::Sender<bool>,
    region: Arc<Region>,
    last_send: Instant,
}

pub(super) struct Relays {
    env: Arc<dyn Env>,
    tasks: Tasks,
    report: watch::Receiver<LocalReport>,
    key: Option<NodeKeyPair>,
    map: Arc<RelayMap>,
    home: Option<RegionId>,
    lines: BTreeMap<RegionId, Line>,
    /// The connection a peer was last heard on, while it lasts: Go's `derpRoute`.
    heard: HashMap<NodePublicKey, RegionId>,
    arrive: mpsc::Sender<Arrival>,
    arrived: mpsc::Receiver<Arrival>,
}

impl Relays {
    pub(super) fn new(
        env: Arc<dyn Env>,
        tasks: Tasks,
        report: watch::Receiver<LocalReport>,
    ) -> Self {
        let (arrive, arrived) = mpsc::channel(QUEUE);
        Self {
            env,
            tasks,
            report,
            key: None,
            map: Arc::default(),
            home: None,
            lines: BTreeMap::new(),
            heard: HashMap::new(),
            arrive,
            arrived,
        }
    }

    /// A relay knows a node by its key, so another key needs new connections, and what the old
    /// ones still deliver is not for it.
    pub(super) fn set_key(&mut self, key: Option<NodeKeyPair>, now: Instant) {
        if self.key != key {
            self.key = key;
            self.reconnect(now);
        }
    }

    pub(super) fn reconnect(&mut self, now: Instant) {
        self.lines.clear();
        self.heard.clear();
        (self.arrive, self.arrived) = mpsc::channel(QUEUE);
        self.keep_home(now);
    }

    pub(super) fn set_map(&mut self, map: Arc<RelayMap>, now: Instant) {
        self.map = map;
        let regions = &self.map.regions;
        self.lines.retain(|id, line| {
            regions
                .get(id)
                .is_some_and(|now| now.nodes == line.region.nodes)
        });
        self.keep_home(now);
    }

    pub(super) fn map(&self) -> &RelayMap {
        &self.map
    }

    pub(super) fn home(&self) -> Option<RegionId> {
        self.home
    }

    pub(super) fn set_home(&mut self, home: Option<RegionId>, now: Instant) {
        self.home = home;
        for (id, line) in &self.lines {
            line.home.send_if_modified(|is_home| {
                let changed = *is_home != (Some(*id) == home);
                *is_home ^= changed;
                changed
            });
        }
        self.keep_home(now);
    }

    fn keep_home(&mut self, now: Instant) {
        if let Some(home) = self.home {
            self.line(home, now);
        }
    }

    fn line(&mut self, id: RegionId, now: Instant) -> Option<&mut Line> {
        if !self.lines.contains_key(&id) {
            let key = self.key.clone()?;
            let region = Arc::new(self.map.regions.get(&id)?.clone());
            self.lost(id);
            let (outgoing, waiting) = mpsc::channel(QUEUE);
            let (home, is_home) = watch::channel(self.home == Some(id));
            self.tasks.spawn(relay::run(Relay {
                id,
                region: region.clone(),
                key,
                home: is_home,
                env: self.env.clone(),
                report: self.report.clone(),
                outgoing: waiting,
                incoming: self.arrive.clone(),
            }));
            let line = Line {
                outgoing,
                home,
                region,
                last_send: now,
            };
            self.lines.insert(id, line);
        }
        self.lines.get_mut(&id)
    }

    /// Whether `line`, which an event came with, is still the connection to `region`.
    pub(super) fn is_current(&self, region: RegionId, line: &Arc<Region>) -> bool {
        let current = self.lines.get(&region);
        current.is_some_and(|current| Arc::ptr_eq(&current.region, line))
    }

    pub(super) fn heard(&mut self, peer: NodePublicKey, region: RegionId) {
        self.heard.insert(peer, region);
    }

    /// The relay of `region` says that `peer` is not there.
    pub(super) fn gone(&mut self, peer: &NodePublicKey, region: RegionId) {
        if self.heard.get(peer) == Some(&region) {
            self.heard.remove(peer);
        }
    }

    pub(super) fn lost(&mut self, region: RegionId) {
        self.heard.retain(|_, via| *via != region);
    }

    pub(super) fn retain_peers(&mut self, keep: impl Fn(&NodePublicKey) -> bool) {
        self.heard.retain(|peer, _| keep(peer));
    }

    /// By the connection to `home`, the peer's, if there is one, else by the one the peer was
    /// heard on; only then is a new one opened. `false` when the packet was dropped.
    pub(super) fn send(
        &mut self,
        home: Option<RegionId>,
        to: &NodePublicKey,
        packet: PacketMut,
        now: Instant,
    ) -> bool {
        let open = |id: &RegionId| self.lines.contains_key(id);
        let heard = self.heard.get(to).copied().filter(open);
        let Some(region) = home.filter(open).or(heard).or(home) else {
            return false;
        };
        let Some(line) = self.line(region, now) else {
            return false;
        };
        line.last_send = now;
        let sent = line.outgoing.try_send((*to, packet)).is_ok();
        if !sent {
            tracing::trace!(region, "[Tailscale] relay queue full");
        }
        sent
    }

    pub(super) fn close_idle(&mut self, now: Instant) {
        let home = self.home;
        self.lines
            .retain(|id, line| Some(*id) == home || now < line.last_send + IDLE);
    }

    pub(super) fn deadline(&self) -> Option<Instant> {
        self.lines
            .iter()
            .filter(|(id, _)| Some(**id) != self.home)
            .map(|(_, line)| line.last_send + IDLE)
            .min()
    }

    /// Cancel-safe.
    pub(super) async fn recv(&mut self, into: &mut Vec<Arrival>) {
        if self.arrived.recv_many(into, QUEUE).await == 0 {
            std::future::pending::<()>().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio_util::sync::CancellationToken;
    use tokio_util::task::TaskTracker;

    use super::*;
    use crate::testing::TestEnv;

    const HOME: RegionId = 1;
    const OTHER: RegionId = 2;

    #[tokio::test]
    async fn the_home_relay_stays_and_another_goes_a_minute_after_the_last_packet() {
        let stop = CancellationToken::new();
        let _stopped = stop.clone().drop_guard();
        let tasks = Tasks::current(TaskTracker::new(), stop);
        let report = watch::Sender::default().subscribe();
        let mut relays = Relays::new(Arc::new(TestEnv::new()), tasks, report);
        let now = Instant::now();
        let region = || Region {
            code: String::new(),
            no_measure_no_home: false,
            score: 1.0,
            nodes: Vec::new(),
        };
        let mut map = RelayMap::default();
        map.regions.extend([(HOME, region()), (OTHER, region())]);
        relays.set_key(Some(NodeKeyPair::random()), now);
        relays.set_map(Arc::new(map), now);
        relays.set_home(Some(HOME), now);
        assert_eq!(relays.deadline(), None);

        let sent = now + Duration::from_secs(10);
        let peer = NodeKeyPair::random().public;
        relays.send(Some(OTHER), &peer, PacketMut::from(&[1]), sent);
        assert_eq!(relays.deadline(), Some(sent + IDLE));

        relays.close_idle(sent + IDLE - Duration::from_secs(1));
        assert!(relays.lines.contains_key(&OTHER));
        relays.close_idle(now + Duration::from_secs(180));
        assert!(relays.lines.keys().eq([&HOME]));
    }

    #[tokio::test]
    async fn a_peer_is_answered_on_the_connection_it_was_heard_on() {
        let stop = CancellationToken::new();
        let _stopped = stop.clone().drop_guard();
        let tasks = Tasks::current(TaskTracker::new(), stop);
        let report = watch::Sender::default().subscribe();
        let mut relays = Relays::new(Arc::new(TestEnv::new()), tasks, report);
        let now = Instant::now();
        let region = || Region {
            code: String::new(),
            no_measure_no_home: false,
            score: 1.0,
            nodes: Vec::new(),
        };
        let mut map = RelayMap::default();
        map.regions.extend([(HOME, region()), (OTHER, region())]);
        relays.set_key(Some(NodeKeyPair::random()), now);
        relays.set_map(Arc::new(map), now);
        relays.set_home(Some(HOME), now);
        let peer = NodeKeyPair::random().public;
        let send = |relays: &mut Relays| {
            assert!(relays.send(Some(OTHER), &peer, PacketMut::from(&[1]), now));
            relays.lines.contains_key(&OTHER)
        };

        relays.heard(peer, HOME);
        assert!(!send(&mut relays));
        relays.gone(&peer, HOME);
        assert!(send(&mut relays));

        let old = relays.lines[&OTHER].region.clone();
        assert!(relays.is_current(OTHER, &old));
        relays.reconnect(now);
        assert!(!relays.is_current(OTHER, &old));
        assert!(send(&mut relays));
        assert!(!relays.is_current(OTHER, &old));
    }
}
