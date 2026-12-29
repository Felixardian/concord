use std::sync::Arc;
use std::time::Duration;

use concord_common::Network;
use indexmap::IndexMap;
use indexmap::map::Entry;

use super::flow::{FlowEnd, FlowRef};
use super::node::{NodeState, Rtt};
use super::owner::Probe;
use super::record::{self, Record};
use super::select::Summary;
use super::site::SiteBook;
use super::wait::{Level, millis};
use super::{
    Actions, Arbitrate, CandidateView, Cut, Learned, NO_RESPONSE, SITE_LIMIT, Salt, Settings,
    SiteKey, Stamp, TRIAL_MISSES,
};
use crate::members::Names;

#[cfg(test)]
std::thread_local! {
    static ALIGN_SCANS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn take_align_scans() -> usize {
    ALIGN_SCANS.with(|scans| scans.replace(0))
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub(super) struct Failure {
    pub node: Arc<str>,
    pub network: Network,
    pub site: Option<SiteKey>,
    pub site_level: bool,
    /// The attempt was given less time than it used to be: the first alone neither ejects nor demotes.
    pub cut: Cut,
}

struct Held {
    count: u32,
    elapsed: Duration,
    /// How many of `count` the running arbitration answers for; later ones wait for the next.
    covered: u32,
}

struct Running {
    token: u64,
    started: Stamp,
    witness: Option<Arc<str>>,
}

#[derive(Default)]
pub(super) struct Side {
    /// In member order once a touching pick synced it, so a pick reads each member's state by position.
    pub nodes: IndexMap<Arc<str>, NodeState>,
    synced_members: Option<u64>,
    names: Arc<Names>,
    /// The same probe table fixes both membership and delays. Only time-invariant scores qualify.
    cached: Option<(Arc<[Probe]>, Summary)>,
    pub sites: SiteBook,
    pub default: Option<Arc<str>>,
    runner_up: Option<Arc<str>>,
    pub misses: u8,
}

#[derive(Default)]
pub(super) struct Book {
    pub tcp: Side,
    pub udp: Side,
    pending: IndexMap<Failure, Held>,
    running: Option<Running>,
    tokens: u64,
    /// Flows below this id started on an earlier network.
    first_flow: u64,
    /// Witnesses that failed alongside their suspect, passed over until a test of theirs passes.
    failed_witnesses: Vec<Arc<str>>,
    outbox: Actions,
    salt: Salt,
    /// What the file holds of this network, until all members it may know are there to take it over: those of a
    /// provider come after the group. `None` before it was read.
    inherited: Option<Vec<u8>>,
}

impl Side {
    pub fn node_mut(&mut self, name: &Arc<str>, now: Stamp) -> &mut NodeState {
        match self.nodes.entry(name.clone()) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                self.synced_members = None;
                self.cached = None;
                entry.insert(NodeState::new(now))
            }
        }
    }

    /// Another member has taken the name of `node` since.
    fn is_replaced(&self, node: &Arc<str>) -> bool {
        let held = self.nodes.get_key_value(&**node);
        held.is_some_and(|(held, _)| !Arc::ptr_eq(held, node) && !self.names.is_current(node))
    }

    pub fn is_synced(&self, candidates: &CandidateView<'_>) -> bool {
        self.synced_members == Some(candidates.id()) && self.nodes.len() == candidates.len()
    }

    pub fn cached(&self, candidates: &CandidateView<'_>) -> Option<Summary> {
        let (scores, summary) = self.cached.as_ref()?;
        Arc::ptr_eq(scores, &candidates.base_scores).then_some(*summary)
    }

    pub fn remember(&mut self, candidates: &CandidateView<'_>, summary: Summary) {
        self.cached = (summary.stable && self.is_synced(candidates))
            .then(|| (candidates.base_scores.clone(), summary));
    }

    /// Ensures the book holds a state for each member in `candidates`, in order, and claims the
    /// snapshot ID when unique names already match so subsequent picks skip scanning.
    pub fn ensure_aligned(&mut self, candidates: &CandidateView<'_>, now: Stamp) -> bool {
        if self.is_synced(candidates) {
            return true;
        }
        self.cached = None;
        #[cfg(test)]
        ALIGN_SCANS.with(|scans| scans.set(scans.get() + 1));
        let matches = self.nodes.len() == candidates.len()
            && (0..candidates.len()).all(|index| {
                self.nodes
                    .get_index(index)
                    .zip(candidates.name(index))
                    .is_some_and(|((held, _), name)| Arc::ptr_eq(held, name))
            });
        if matches {
            self.synced_with(candidates);
            return true;
        }
        self.sync_members(candidates, now);
        self.nodes.len() == candidates.len()
    }

    /// Keeps a state for exactly the current members, in their order, so any of them can witness.
    pub fn sync_members(&mut self, candidates: &CandidateView<'_>, now: Stamp) {
        self.cached = None;
        let mut old = std::mem::take(&mut self.nodes);
        self.nodes.reserve(candidates.len());
        for name in (0..candidates.len()).filter_map(|index| candidates.name(index)) {
            let Entry::Vacant(entry) = self.nodes.entry(name.clone()) else {
                continue;
            };
            entry.insert(match old.swap_remove_entry(&**name) {
                Some((held, mut state)) => {
                    if !Arc::ptr_eq(&held, name) {
                        state.rebuilt(now);
                    }
                    state
                }
                None => NodeState::new(now),
            });
        }
        self.synced_with(candidates);
    }

    fn synced_with(&mut self, candidates: &CandidateView<'_>) {
        self.synced_members = Some(candidates.id());
        self.names = candidates.members.names().clone();
    }

    pub fn track_default_names(
        &mut self,
        default: Option<&Arc<str>>,
        runner_up: Option<&Arc<str>>,
        actions: &mut Actions,
    ) {
        if self.default.as_deref() != default.map(|name| &**name) {
            actions.refresh |= self.default.is_some() && default.is_some();
            self.default = default.cloned();
        }
        if self.runner_up.as_deref() != runner_up.map(|name| &**name) {
            self.runner_up = runner_up.cloned();
        }
    }

    /// For another start on the same network: what was waited stays, what failed is forgotten.
    fn forgive(&mut self, now: Stamp) {
        self.cached = None;
        self.sites.forgive();
        for state in self.nodes.values_mut() {
            state.forgive(now);
        }
    }

    /// A site-level failure of `node`; true when it counts as one more failure of the node.
    fn site_failure(&mut self, now: Stamp, site: SiteKey, node: &Arc<str>) -> bool {
        self.sites.demote(site, node);
        self.node_mut(node, now).site_failure(site)
    }

    fn node_failure(
        &mut self,
        now: Stamp,
        node: &Arc<str>,
        elapsed: Duration,
        cut: Cut,
        settings: &Settings,
        actions: &mut Actions,
    ) {
        self.cached = None;
        actions.refresh = true;
        if self
            .node_mut(node, now)
            .failure(now, elapsed, cut, settings)
        {
            actions.add_probe(node);
        }
    }

    /// Demotes `node` for `site` after a node-level failure, unless that was the first time in a row that a
    /// shortened attempt through it ran out.
    fn leave(&mut self, site: SiteKey, node: &Arc<str>, cut: Cut) {
        if cut != Cut::No
            && let Some(entry) = self.sites.get_mut(site)
            && !(entry.node == *node && std::mem::replace(&mut entry.cut, true))
        {
            return;
        }
        self.sites.demote(site, node);
    }
}

impl Book {
    pub fn new(salt: Salt) -> Book {
        Book {
            salt,
            ..Book::default()
        }
    }

    pub fn side(&self, network: Network) -> &Side {
        match network {
            Network::Tcp => &self.tcp,
            Network::Udp => &self.udp,
        }
    }

    pub fn side_mut(&mut self, network: Network) -> &mut Side {
        match network {
            Network::Tcp => &mut self.tcp,
            Network::Udp => &mut self.udp,
        }
    }

    pub fn finish(&mut self, mut actions: Actions) -> Actions {
        let stashed = std::mem::take(&mut self.outbox);
        actions.merge(stashed);
        actions
    }

    pub fn stash(&mut self, actions: Actions) {
        self.outbox.merge(actions);
    }

    pub fn ensure_aligned(
        &mut self,
        network: Network,
        candidates: &CandidateView<'_>,
        now: Stamp,
    ) -> bool {
        let synced = self.side(network).is_synced(candidates);
        let aligned = self.side_mut(network).ensure_aligned(candidates, now);
        if !synced {
            self.take_over(candidates, now);
        }
        let (tcp, udp) = (&self.tcp.nodes, &self.udp.nodes);
        self.failed_witnesses
            .retain(|name| tcp.contains_key(&**name) || udp.contains_key(&**name));
        aligned
    }

    fn take_over(&mut self, candidates: &CandidateView<'_>, now: Stamp) {
        let Some(inherited) = self.inherited.as_mut().filter(|held| !held.is_empty()) else {
            return;
        };
        if let Some(record) = Record::read(inherited) {
            let known = record::known(candidates, &self.salt);
            for (part, side) in [(record.tcp, &mut self.tcp), (record.udp, &mut self.udp)] {
                if part.is_empty() {
                    continue;
                }
                // `Part::of` leaves out whoever is not in `nodes`.
                side.ensure_aligned(candidates, now);
                part.adopt(side, &known, now);
                side.cached = None;
            }
        }
        if !candidates.awaits_provider {
            inherited.clear();
        }
    }

    pub fn recall(&mut self, stored: Option<&[u8]>) {
        if self.inherited.is_none() {
            self.inherited = Some(stored.unwrap_or_default().to_vec());
            self.tcp.synced_members = None;
            self.udp.synced_members = None;
        }
    }

    pub fn learned(&self) -> Learned {
        Learned {
            record: Record::of(&self.tcp, &self.udp, &self.salt).write(),
            whole: self.inherited.as_ref().is_some_and(Vec::is_empty),
        }
    }

    /// The network may have changed under what was learned; `stays` when it did not.
    pub fn reset(&mut self, first_flow: u64, stays: bool, now: Stamp) {
        self.first_flow = first_flow;
        if stays {
            self.tcp.forgive(now);
            self.udp.forgive(now);
        } else {
            self.tcp = Side::default();
            self.udp = Side::default();
            self.inherited = None;
        }
        self.pending.clear();
        self.running = None;
        self.failed_witnesses.clear();
        self.outbox = Actions::default();
    }

    pub fn drop_pending(&mut self) {
        self.pending.clear();
    }

    /// A node-level or site-level failure: booked at once when `corroborated`, otherwise held until a probe
    /// of the node and of a witness says the local network works.
    pub fn report(
        &mut self,
        now: Stamp,
        failure: Failure,
        elapsed: Duration,
        corroborated: bool,
        settings: &Settings,
    ) -> Actions {
        let mut actions = Actions::default();
        if self
            .side(failure.network)
            .nodes
            .get(&*failure.node)
            .is_some_and(|node| node.ejected(now))
        {
            return actions;
        }
        if corroborated {
            self.book(now, &failure, 1, elapsed, settings, &mut actions);
            return actions;
        }
        let (suspect, network) = (failure.node.clone(), failure.network);
        self.hold(failure, elapsed, settings);
        actions.arbitrate = self.arbitrate(now, suspect, network, settings);
        actions
    }

    /// Adds one held failure. The count stops at `max-failed-times`, which already ejects; when the book is
    /// full the oldest entry goes.
    fn hold(&mut self, failure: Failure, elapsed: Duration, settings: &Settings) {
        if !self.pending.contains_key(&failure) && self.pending.len() >= SITE_LIMIT {
            self.pending.shift_remove_index(0);
        }
        let held = self.pending.entry(failure).or_insert(Held {
            count: 0,
            elapsed: Duration::ZERO,
            covered: 0,
        });
        if held.count < settings.max_failed.max(1) {
            held.count += 1;
            held.elapsed = held.elapsed.saturating_add(elapsed);
        }
    }

    /// Starts an arbitration unless one is running. One that has not answered within twice the probe timeout
    /// (its two tests run side by side, each bounded by it) is taken as lost and replaced.
    fn arbitrate(
        &mut self,
        now: Stamp,
        suspect: Arc<str>,
        network: Network,
        settings: &Settings,
    ) -> Option<Arbitrate> {
        if let Some(running) = &self.running
            && now.since(&running.started) < settings.probe_timeout.saturating_mul(2)
        {
            return None;
        }
        self.tokens += 1;
        let witness = self.witness(now, &suspect, network);
        for held in self.pending.values_mut() {
            held.covered = held.count;
        }
        self.running = Some(Running {
            token: self.tokens,
            started: now,
            witness: witness.clone(),
        });
        Some(Arbitrate {
            suspect,
            witness,
            token: self.tokens,
        })
    }

    /// A node other than the suspect that is not ejected and has not just failed as a witness: the default, the
    /// runner-up, then the others by name, preferring one with no failure held against it.
    fn witness(&self, now: Stamp, suspect: &Arc<str>, network: Network) -> Option<Arc<str>> {
        let side = self.side(network);
        let mut names: Vec<&Arc<str>> = [&side.default, &side.runner_up]
            .into_iter()
            .flatten()
            .collect();
        let mut others: Vec<&Arc<str>> = side
            .nodes
            .keys()
            .filter(|name| !names.contains(name))
            .collect();
        others.sort();
        names.extend(others);
        let usable = |name: &&Arc<str>| {
            *name != suspect
                && !self.failed_witnesses.contains(*name)
                && !side
                    .nodes
                    .get(&***name)
                    .is_some_and(|node| node.ejected(now))
        };
        let held = |name: &&Arc<str>| self.pending.keys().any(|failure| failure.node == **name);
        let mut usable_names = names.into_iter().filter(usable);
        let first = usable_names.clone().next();
        usable_names.find(|name| !held(name)).or(first).cloned()
    }

    pub fn arbitrated(
        &mut self,
        now: Stamp,
        token: u64,
        answered: bool,
        settings: &Settings,
    ) -> Actions {
        let Some(running) = self.running.take_if(|running| running.token == token) else {
            return Actions::default();
        };
        if answered {
            return self.book_pending(now, settings);
        }
        if let Some(witness) = running.witness
            && !self.failed_witnesses.contains(&witness)
        {
            self.failed_witnesses.push(witness);
        }
        self.pending.retain(|_, held| {
            let left = held.count - held.covered;
            if left > 0 {
                held.elapsed = held.elapsed * left / held.count;
                held.count = left;
                held.covered = 0;
            }
            left > 0
        });
        let mut actions = Actions::default();
        if let Some((last, _)) = self.pending.last() {
            let (suspect, network) = (last.node.clone(), last.network);
            actions.arbitrate = self.arbitrate(now, suspect, network, settings);
        }
        actions
    }

    #[cfg(test)]
    pub fn arbitration_token(&self) -> Option<u64> {
        self.running.as_ref().map(|running| running.token)
    }

    #[cfg(test)]
    pub fn held(&self) -> (usize, u32) {
        (
            self.pending.len(),
            self.pending.values().map(|held| held.count).sum(),
        )
    }

    /// Books every held failure: the local network was shown to work.
    pub fn book_pending(&mut self, now: Stamp, settings: &Settings) -> Actions {
        let mut actions = Actions::default();
        for (failure, held) in std::mem::take(&mut self.pending) {
            let mean = held.elapsed / held.count.max(1);
            self.book(now, &failure, held.count, mean, settings, &mut actions);
        }
        actions
    }

    fn book(
        &mut self,
        now: Stamp,
        failure: &Failure,
        times: u32,
        elapsed: Duration,
        settings: &Settings,
        actions: &mut Actions,
    ) {
        let Failure {
            node,
            network,
            site,
            site_level,
            cut,
        } = failure;
        let side = self.side_mut(*network);
        if side.is_replaced(node) {
            return;
        }
        for _ in 0..times {
            match (*site, *site_level) {
                (Some(site), true) => {
                    if side.site_failure(now, site, node) {
                        side.node_failure(now, node, elapsed, *cut, settings, actions);
                    }
                }
                (site, _) => {
                    side.node_failure(now, node, elapsed, *cut, settings, actions);
                    if let Some(site) = site {
                        side.leave(site, node, *cut);
                    }
                }
            }
        }
    }

    /// A test of `node`, which speaks for TCP and, once UDP flows used the group, for them as well.
    pub fn tested(
        &mut self,
        now: Stamp,
        node: &Arc<str>,
        answered: bool,
        settings: &Settings,
        actions: &mut Actions,
    ) {
        if answered {
            self.failed_witnesses.retain(|name| name != node);
        }
        for network in [Network::Tcp, Network::Udp] {
            let side = self.side_mut(network);
            if network == Network::Udp && !side.nodes.contains_key(node) {
                continue;
            }
            if answered {
                let state = side.node_mut(node, now);
                actions.refresh |= state.penalized();
                state.probe_success(now, settings.half_life);
                if state.level.as_mut().is_some_and(|level| level.expire(now)) {
                    side.cached = None;
                    actions.refresh = true;
                }
            } else {
                let waited = settings.probe_timeout;
                side.node_failure(now, node, waited, Cut::No, settings, actions);
            }
        }
    }

    pub fn dial_succeeded(
        &mut self,
        now: Stamp,
        node: &Arc<str>,
        site: Option<(SiteKey, u64)>,
        elapsed: Duration,
    ) {
        if site.is_some_and(|(_, id)| id < self.first_flow) || self.tcp.is_replaced(node) {
            return;
        }
        let state = self.tcp.node_mut(node, now);
        state.cuts = 0;
        Rtt::observe(&mut state.connect, elapsed);
        if let Some((site, _)) = site
            && let Some(entry) = self.tcp.sites.get_mut(site)
            && entry.node == *node
        {
            entry.cut = false;
        }
    }

    pub fn dial_cut(&mut self, node: &Arc<str>) {
        if !self.tcp.is_replaced(node)
            && let Some(state) = self.tcp.nodes.get_mut(node)
        {
            state.cuts = state.cuts.saturating_add(1);
        }
    }

    pub fn judge_overdue(&mut self, now: Stamp, settings: &Settings) -> Actions {
        let mut actions = Actions::default();
        for network in [Network::Tcp, Network::Udp] {
            for (node, site, waited) in self.side_mut(network).sites.overdue(now, NO_RESPONSE) {
                let failure = Failure {
                    node,
                    network,
                    site: Some(site),
                    site_level: true,
                    cut: Cut::No,
                };
                actions.merge(self.report(now, failure, waited, false, settings));
            }
        }
        actions
    }

    /// A flow opened on an earlier network says nothing about its member on this one.
    pub fn flow_uploaded(&mut self, flow: &FlowRef<'_>, now: Stamp) {
        if flow.id >= self.first_flow {
            self.side_mut(flow.network)
                .sites
                .register(flow.site, flow.node, flow.id, now);
        }
    }

    /// Asks for a refresh when the node has failures for the success to weigh against, or when its level moved.
    pub fn flow_answered(
        &mut self,
        flow: &FlowRef<'_>,
        now: Stamp,
        settings: &Settings,
        elapsed: Option<Duration>,
    ) -> Actions {
        let earlier = flow.id < self.first_flow;
        let side = self.side_mut(flow.network);
        let gone = earlier || side.is_replaced(flow.node);
        let mut entry = side.sites.get_mut(flow.site);
        let judged = entry.as_mut().and_then(|entry| entry.unregister(flow.id));
        let Some(node) = side.nodes.get_mut(flow.node).filter(|_| !gone) else {
            return Actions::default();
        };
        let mut refresh = node.penalized();
        node.success(now, settings.half_life, true);
        if let Some(entry) = entry
            && judged == Some(false)
            && let Some((reply, dial)) = elapsed.zip(flow.dial)
        {
            let ms = millis(dial + reply);
            match entry.observe(flow.node, ms) {
                Some(true) => side.misses = 0,
                Some(false) => side.misses = (side.misses + 1).min(TRIAL_MISSES),
                None => {}
            }
            let level = node.level.get_or_insert_with(|| Box::new(Level::new(now)));
            if level.observe(now, flow.site, ms) {
                side.cached = None;
                refresh = true;
            }
        }
        Actions {
            refresh,
            ..Actions::default()
        }
    }

    pub fn flow_ended(
        &mut self,
        flow: &FlowRef<'_>,
        now: Stamp,
        answered: bool,
        end: &FlowEnd,
        settings: &Settings,
    ) -> Actions {
        if answered {
            return Actions::default();
        }
        if end.download > 0 {
            return self.flow_answered(flow, now, settings, None);
        }
        let judged = self
            .side_mut(flow.network)
            .sites
            .get_mut(flow.site)
            .and_then(|entry| entry.unregister(flow.id));
        let Some(waited) = self.unanswered_for(flow, now, judged, end) else {
            return Actions::default();
        };
        let failure = Failure {
            node: flow.node.clone(),
            network: flow.network,
            site: Some(flow.site),
            site_level: true,
            cut: Cut::No,
        };
        self.report(now, failure, waited, false, settings)
    }

    /// How long a flow that ended without a reply waited, when its end speaks against its member. `judged`
    /// is `Some` while the flow is registered as an unanswered handshake.
    fn unanswered_for(
        &self,
        flow: &FlowRef<'_>,
        now: Stamp,
        judged: Option<bool>,
        end: &FlowEnd,
    ) -> Option<Duration> {
        if judged == Some(true) || flow.id < self.first_flow {
            return None;
        }
        let failed = end.remote_failed;
        let waited = match flow.upload_at {
            Some(upload) => now.since(&upload),
            None => failed?,
        };
        let registered = flow.handshake && judged.is_some();
        if waited < NO_RESPONSE {
            (failed.is_some() || registered && end.remote_first == Some(true) && !end.cancelled)
                .then_some(waited)
        } else {
            registered.then_some(waited)
        }
    }
}
