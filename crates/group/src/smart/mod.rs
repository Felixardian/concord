//! The smart group's state machine: per-node failure evidence and ejection, and per-site node memory. It owns
//! no task, timer or socket; every entry point takes the time and returns what the caller must do.

#[cfg(test)]
mod arbitration_tests;
mod book;
#[cfg(test)]
mod diff_tests;
mod flow;
#[cfg(test)]
mod learning_tests;
mod memory;
#[cfg(test)]
mod memory_tests;
mod node;
mod owner;
mod record;
mod redial;
#[cfg(test)]
mod redial_tests;
#[cfg(test)]
mod replay_tests;
mod select;
mod site;
#[cfg(test)]
mod site_tests;
mod stamp;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod timeline_tests;
mod wait;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use concord_common::Network;
use concord_common::sync::lock;
use smallvec::SmallVec;
use std::sync::Mutex;

#[cfg(test)]
pub(crate) use book::take_align_scans;
use book::{Book, Failure};
pub use flow::{FlowEnd, FlowTap};
pub use memory::SmartMemory;
pub(crate) use memory::{Learned, Left, Salt, Stored, Unsaved};
#[cfg(test)]
pub(crate) use node::take_exp2_calls;
pub use owner::SmartFlow;
pub(crate) use owner::{CandidateView, Owner, answered, run};
#[cfg(test)]
pub(crate) use owner::{set_candidates_mid_scan, take_table_builds};
pub use redial::{Budget, Cut};
pub(crate) use redial::{Redial, Slow, Verdict};
#[cfg(test)]
pub(crate) use select::take_row_allocs;
use select::{Move, Row, Scorer, Summary};
pub use site::SiteKey;
pub(crate) use site::hashed;
pub use stamp::Stamp;
use wait::{UNKNOWN_SLOWER, Wait};

const DEFAULT_HALF_LIFE: Duration = Duration::from_secs(300);
const RTO_FLOOR: Duration = Duration::from_secs(1);
const RTO_VARIATION_MIN: Duration = Duration::from_millis(200);

const SITE_TTL: Duration = Duration::from_secs(3600);
const NO_RESPONSE: Duration = Duration::from_secs(3);
const SITE_LIMIT: usize = 4096;
const SITE_KEPT: usize = 1024;
const EJECT_BASE: Duration = Duration::from_secs(30);
const EJECT_MAX: Duration = Duration::from_secs(300);
const EJECT_DECAY: Duration = Duration::from_secs(10);
const RTT_ALPHA: f32 = 1.0 / 8.0;
const RTT_BETA: f32 = 1.0 / 4.0;
const T_FAIL_GAIN: f64 = 1.0 / 8.0;
const SITE_PROBLEM_NODES: usize = 3;
const ESCALATION_SITES: usize = 2;
const TRIAL_MISSES: u8 = 2;

#[derive(Clone, Copy, Debug)]
pub(crate) struct Settings {
    pub tolerance_ms: u16,
    /// The group's `max-failed-times`: consecutive node failures before ejection.
    pub max_failed: u32,
    /// The group's interval; the owner substitutes the profile default when it is 0.
    pub half_life: Duration,
    /// The group's test timeout, booked as the time a failed probe took.
    pub probe_timeout: Duration,
}

/// Test `suspect` and `witness` (only the suspect when there is none), then call `SmartState::arbitrated`
/// with `token`.
#[derive(Debug, PartialEq)]
pub(crate) struct Arbitrate {
    pub suspect: Arc<str>,
    pub witness: Option<Arc<str>>,
    pub token: u64,
}

#[derive(Default, Debug, PartialEq)]
pub(crate) struct Actions {
    pub probe: Vec<Arc<str>>,
    pub arbitrate: Option<Arbitrate>,
    pub revoke_pin: bool,
    pub refresh: bool,
}

impl Actions {
    pub(super) fn add_probe(&mut self, node: &Arc<str>) {
        if !self.probe.contains(node) {
            self.probe.push(node.clone());
        }
    }

    pub(super) fn merge(&mut self, other: Actions) {
        for node in &other.probe {
            self.add_probe(node);
        }
        if self.arbitrate.is_none() {
            self.arbitrate = other.arbitrate;
        }
        self.revoke_pin |= other.revoke_pin;
        self.refresh |= other.refresh;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FailKind {
    Timeout,
    /// The node's server answered the TCP connect with RST.
    Refused,
    /// The node reported that the target refused.
    TargetRefused,
    Other,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Failed {
    pub kind: FailKind,
    pub elapsed: Duration,
    pub cut: Cut,
}

#[derive(Clone, Copy, Debug)]
pub struct Traffic {
    pub network: Network,
    pub site: Option<SiteKey>,
}

pub(crate) struct SmartState {
    settings: Settings,
    book: Mutex<Book>,
    flows: AtomicU64,
}

impl SmartState {
    pub fn new(settings: Settings, salt: Salt) -> Arc<SmartState> {
        Arc::new(SmartState {
            settings,
            book: Mutex::new(Book::new(salt)),
            flows: AtomicU64::new(0),
        })
    }

    pub fn pick(
        &self,
        now: Stamp,
        flow: Traffic,
        candidates: &CandidateView<'_>,
        pin: Option<&str>,
        touch: bool,
    ) -> (usize, Actions) {
        let settings = &self.settings;
        let mut book = lock(&self.book);
        let mut actions = Actions::default();
        if touch {
            book.side_mut(flow.network).sites.expire(now);
            actions.merge(book.judge_overdue(now, settings));
        }
        let aligned = if touch {
            book.ensure_aligned(flow.network, candidates, now)
        } else {
            book.side(flow.network).is_synced(candidates)
        };
        let mut cached = book.side(flow.network).cached(candidates);
        if touch && cached.is_none() {
            let summary = self.summarize(&book, flow.network, aligned, candidates, now);
            let default = candidates.name(summary.global);
            let runner_up = summary.runner_up.and_then(|i| candidates.name(i));
            let side = book.side_mut(flow.network);
            side.track_default_names(default, runner_up, &mut actions);
            side.remember(candidates, summary);
            cached = Some(summary);
        }
        if touch && let Some(site) = flow.site {
            book.side_mut(flow.network).sites.renew(site, now);
        }
        if let Some(index) = pin.and_then(|pin| candidates.index_of(pin)) {
            if !self
                .scorer(&book, flow.network, aligned, candidates, now)
                .ejected(index)
            {
                return (index, finish(&mut book, touch, actions));
            }
            actions.revoke_pin |= touch;
        }
        let summary = || {
            cached.unwrap_or_else(|| self.summarize(&book, flow.network, aligned, candidates, now))
        };
        let choice = match flow.site {
            Some(site) => self.place(&book, flow.network, site, aligned, candidates, now, summary),
            None => Move::to(summary().global),
        };
        if touch
            && let Some(site) = flow.site
            && let Some(name) = candidates.name(choice.to)
        {
            let sites = &mut book.side_mut(flow.network).sites;
            let entry = if sites.get(site).is_some() {
                sites.get_mut(site)
            } else {
                Some(sites.insert(site, name, now))
            };
            if let Some(entry) = entry {
                entry.select(name, choice.trial);
            }
        }
        (choice.to, finish(&mut book, touch, actions))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "the parts of one pick, borrowed from different owners"
    )]
    fn place(
        &self,
        book: &Book,
        network: Network,
        site: SiteKey,
        aligned: bool,
        candidates: &CandidateView<'_>,
        now: Stamp,
        summary: impl Fn() -> Summary,
    ) -> Move {
        let side = book.side(network);
        let scorer = self.scorer(book, network, aligned, candidates, now);
        let tolerance = f64::from(self.settings.tolerance_ms);
        let Some(entry) = side.sites.get(site) else {
            let global = summary().global;
            return Move::to(
                self.beside_tcp(book, network, site, &scorer, global)
                    .unwrap_or(global),
            );
        };
        let default = side.cached(candidates).map(|summary| summary.global);
        let current = candidates
            .site_index(&entry.node, default)
            .filter(|&index| !scorer.ejected(index));
        if entry.is_aged(now) {
            let current = current.filter(|&index| candidates.is_alive(index));
            return Move::to(current.unwrap_or_else(|| summary().global));
        }
        if let Some(index) = current
            && (entry.is_problem() || !entry.is_demoted(&entry.node))
        {
            if entry.is_problem() || !entry.has_waited() || candidates.is_ambiguous(index) {
                return Move::to(index);
            }
            return scorer
                .better(entry, index, summary(), side.misses, tolerance)
                .unwrap_or(Move::to(index));
        }
        Move::to(select::site_choice(
            &scorer.rows(Some(entry)),
            entry,
            side.default.as_deref(),
            tolerance,
            summary().global,
        ))
    }

    /// The member TCP flows to the site use, for the first UDP flow to it, so that both leave by one address.
    /// Not when UDP has its own reasons for another default.
    fn beside_tcp(
        &self,
        book: &Book,
        network: Network,
        site: SiteKey,
        scorer: &Scorer<'_, '_>,
        global: usize,
    ) -> Option<usize> {
        if network == Network::Tcp || scorer.view.name(global) != book.tcp.default.as_ref() {
            return None;
        }
        let entry = book.tcp.sites.get(site)?;
        let index = scorer.view.index_of(&entry.node)?;
        (!entry.is_aged(scorer.now) && !scorer.ejected(index)).then_some(index)
    }

    fn scorer<'a, 'm>(
        &self,
        book: &'a Book,
        network: Network,
        aligned: bool,
        view: &'a CandidateView<'m>,
        now: Stamp,
    ) -> Scorer<'a, 'm> {
        Scorer {
            nodes: &book.side(network).nodes,
            aligned,
            view,
            now,
            half_life: self.settings.half_life,
        }
    }

    fn summarize(
        &self,
        book: &Book,
        network: Network,
        aligned: bool,
        candidates: &CandidateView<'_>,
        now: Stamp,
    ) -> Summary {
        let previous = book.side(network).default.as_ref();
        self.scorer(book, network, aligned, candidates, now)
            .summarize(
                previous.or(book.tcp.default.as_ref()).map(|name| &**name),
                f64::from(self.settings.tolerance_ms),
            )
    }

    #[cfg(test)]
    pub fn default_index(&self, now: Stamp, candidates: &CandidateView<'_>) -> usize {
        let book = lock(&self.book);
        let aligned = book.tcp.is_synced(candidates);
        self.summarize(&book, Network::Tcp, aligned, candidates, now)
            .global
    }

    pub fn dial_failed(
        &self,
        now: Stamp,
        node: &Arc<str>,
        flow: Traffic,
        failed: Failed,
        corroborated: bool,
    ) -> Actions {
        let mut book = lock(&self.book);
        if failed.cut != Cut::No {
            book.dial_cut(node);
        }
        let failure = Failure {
            node: node.clone(),
            network: flow.network,
            site: flow.site,
            site_level: failed.kind == FailKind::TargetRefused,
            cut: failed.cut,
        };
        let actions = match failed.kind {
            FailKind::TargetRefused if flow.site.is_none() => Actions::default(),
            kind => {
                let corroborated = corroborated || kind == FailKind::Refused;
                book.report(now, failure, failed.elapsed, corroborated, &self.settings)
            }
        };
        book.finish(actions)
    }

    pub fn dial_cut(&self, node: &Arc<str>) {
        lock(&self.book).dial_cut(node);
    }

    pub fn dial_succeeded(
        &self,
        now: Stamp,
        node: &Arc<str>,
        site: Option<(SiteKey, u64)>,
        elapsed: Duration,
    ) {
        lock(&self.book).dial_succeeded(now, node, site, elapsed);
    }

    pub fn probe_round(&self, now: Stamp, results: &[(Arc<str>, bool)]) -> Actions {
        let mut book = lock(&self.book);
        self.probe_round_in(&mut book, now, results)
    }

    /// A periodic or single-node test. A failed test of one node says nothing about the local network, so it is
    /// held like an uncorroborated dial failure. A round of several nodes in which every result failed says the
    /// local network is down: nothing is recorded and the held failures are dropped.
    fn probe_round_in(&self, book: &mut Book, now: Stamp, results: &[(Arc<str>, bool)]) -> Actions {
        let settings = &self.settings;
        let mut actions = Actions::default();
        if results.is_empty() {
            return book.finish(actions);
        }
        if let [(name, false)] = results {
            let failure = Failure {
                node: name.clone(),
                network: Network::Tcp,
                site: None,
                site_level: false,
                cut: Cut::No,
            };
            actions.merge(book.report(now, failure, settings.probe_timeout, false, settings));
            return book.finish(actions);
        }
        if results.iter().all(|(_, ok)| !ok) {
            book.drop_pending();
            return book.finish(actions);
        }
        actions.merge(book.book_pending(now, settings));
        for (name, ok) in results {
            book.tested(now, name, *ok, settings, &mut actions);
        }
        book.finish(actions)
    }

    /// The outcome of the probes `Actions::arbitrate` asked for: either one passing means the local network
    /// works, so every held failure is booked; both failing drops those held when it began. A result for an
    /// arbitration that is no longer the current one (the network changed, or it was given up) is ignored.
    pub fn arbitrated(
        &self,
        now: Stamp,
        token: u64,
        suspect_ok: bool,
        witness_ok: bool,
    ) -> Actions {
        let mut book = lock(&self.book);
        let actions = book.arbitrated(now, token, suspect_ok || witness_ok, &self.settings);
        book.finish(actions)
    }

    #[cfg(test)]
    pub fn held(&self) -> (usize, u32) {
        lock(&self.book).held()
    }

    #[cfg(test)]
    pub fn arbitrated_now(&self, now: Stamp, suspect_ok: bool, witness_ok: bool) -> Actions {
        let token = lock(&self.book).arbitration_token();
        token.map_or_else(Actions::default, |token| {
            self.arbitrated(now, token, suspect_ok, witness_ok)
        })
    }

    /// Forgets what failed, and on another network what was waited too, which it then returns.
    pub fn reset_network(&self, stays: bool) -> Option<Learned> {
        let mut book = lock(&self.book);
        let learned = (!stays).then(|| book.learned());
        book.reset(self.flows.load(Ordering::Relaxed), stays, Stamp::now());
        learned
    }

    /// What was learned on this network. The first time on it, `stored` is what the file holds of it.
    pub fn sync_memory(&self, stored: Option<&[u8]>) -> Learned {
        let mut book = lock(&self.book);
        let learned = book.learned();
        book.recall(stored);
        learned
    }

    /// How long until the choice a read-only pick without a site makes can change with time alone: the soonest
    /// end of an ejection, or the first time decaying penalties change the winner. `None`
    /// when only evidence, a test or a member change can change it.
    pub fn next_change(
        &self,
        now: Stamp,
        candidates: &CandidateView<'_>,
        pin: Option<&str>,
    ) -> Option<Duration> {
        let book = lock(&self.book);
        self.scorer(&book, Network::Tcp, false, candidates, now)
            .next_change(
                book.tcp.default.as_deref(),
                f64::from(self.settings.tolerance_ms),
                pin.and_then(|pin| candidates.index_of(pin)),
            )
    }

    pub fn connect_budget(&self, node: &str, site: Option<SiteKey>, tests: Option<u16>) -> Budget {
        let tested = f32::from(tests.unwrap_or(0)) * UNKNOWN_SLOWER;
        let duration = |ms: f32| Duration::try_from_secs_f32(ms / 1000.0).unwrap_or(RTO_FLOOR);
        let book = lock(&self.book);
        let state = book.tcp.nodes.get(node);
        let Some((state, connect)) = state.and_then(|state| Some((state, state.connect?))) else {
            return Budget {
                full: duration(tested).max(RTO_FLOOR),
                ..Budget::default()
            };
        };
        let full = duration(connect.rto_ms()).max(RTO_FLOOR);
        let usual = site
            .and_then(|site| book.tcp.sites.get(site)?.wait(node))
            .map_or(0.0, Wait::rto_ms);
        let ms = connect.short_rto_ms().max(usual).max(tested);
        let doubled = 1_u32.checked_shl(state.cuts.into()).unwrap_or(u32::MAX);
        let short = duration(ms).saturating_mul(doubled);
        Budget {
            short: Some(short.min(full)),
            full,
            cut: if state.cuts == 0 {
                Cut::First
            } else {
                Cut::Again
            },
        }
    }

    /// Snapshot the live alternatives through the first certain route. Walking a group
    /// can take another book lock, so the caller walks this prefix after unlocking.
    pub fn live_untried<'a>(
        &self,
        now: Stamp,
        names: impl Iterator<Item = &'a Arc<str>>,
        exclude: &[Arc<str>],
        certain_route: impl Fn(usize) -> bool,
    ) -> SmallVec<[usize; 1]> {
        let book = lock(&self.book);
        let mut live = SmallVec::new();
        for (index, name) in names.enumerate() {
            if exclude.contains(name)
                || select::state_of(&book.tcp.nodes, index, name)
                    .0
                    .is_some_and(|state| state.ejected(now))
            {
                continue;
            }
            live.push(index);
            if certain_route(index) {
                break;
            }
        }
        live
    }

    /// The order a redial tries the members in, without those named in `exclude`: the default, the other
    /// non-ejected members with a delay by score, those without a delay, then the ejected by the soonest end.
    pub fn retry_order(
        &self,
        now: Stamp,
        site: Option<SiteKey>,
        candidates: &CandidateView<'_>,
        exclude: &[Arc<str>],
    ) -> Vec<usize> {
        let book = lock(&self.book);
        let rows = self
            .scorer(&book, Network::Tcp, false, candidates, now)
            .rows(site.and_then(|site| book.tcp.sites.get(site)));
        let open = |row: &Row<'_>| !exclude.contains(row.name);
        let tolerance = f64::from(self.settings.tolerance_ms);
        let first = select::default_of(&rows, book.tcp.default.as_deref(), tolerance, open);
        let mut order: Vec<usize> = Vec::with_capacity(rows.len());
        if let Some(index) = first {
            order.push(index);
        }
        let mut scored: Vec<(usize, f64)> = rows
            .iter()
            .enumerate()
            .filter(|(_, row)| open(row) && !row.ejected)
            .filter_map(|(index, row)| row.score.map(|score| (index, score)))
            .collect();
        scored.sort_by(|a, b| a.1.total_cmp(&b.1));
        let unscored = rows
            .iter()
            .enumerate()
            .filter(|(_, row)| open(row) && !row.ejected && row.score.is_none())
            .map(|(index, _)| index);
        let mut ejected: Vec<(usize, Duration)> = rows
            .iter()
            .enumerate()
            .filter(|(_, row)| open(row) && row.ejected)
            .map(|(index, row)| (index, row.left))
            .collect();
        ejected.sort_by_key(|(_, left)| *left);
        let rest = scored
            .into_iter()
            .map(|(index, _)| index)
            .chain(unscored)
            .chain(ejected.into_iter().map(|(index, _)| index));
        order.extend(rest.filter(|&index| Some(index) != first));
        order
    }

    pub fn flow(
        self: &Arc<Self>,
        node: Arc<str>,
        site: SiteKey,
        network: Network,
        handshake: bool,
    ) -> FlowTap {
        let id = self.flows.fetch_add(1, Ordering::Relaxed);
        FlowTap::new(self.clone(), id, node, site, network, handshake)
    }

    pub(super) fn flow_uploaded(&self, flow: &flow::FlowRef<'_>, now: Stamp) {
        lock(&self.book).flow_uploaded(flow, now);
    }

    pub(super) fn flow_answered(
        &self,
        flow: &flow::FlowRef<'_>,
        now: Stamp,
        elapsed: Option<Duration>,
    ) -> Actions {
        let mut book = lock(&self.book);
        let actions = book.flow_answered(flow, now, &self.settings, elapsed);
        book.finish(actions)
    }

    pub(super) fn flow_ended(
        &self,
        flow: &flow::FlowRef<'_>,
        now: Stamp,
        answered: bool,
        end: &FlowEnd,
    ) -> Actions {
        let mut book = lock(&self.book);
        let actions = book.flow_ended(flow, now, answered, end, &self.settings);
        book.finish(actions)
    }

    pub(super) fn stash(&self, actions: Actions) {
        lock(&self.book).stash(actions);
    }
}

fn finish(book: &mut Book, touch: bool, actions: Actions) -> Actions {
    if touch {
        book.finish(actions)
    } else {
        Actions::default()
    }
}
