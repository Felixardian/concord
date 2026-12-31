use indexmap::IndexMap;
use std::sync::Arc;
use std::time::Duration;

use super::node::NodeState;
use super::site::Site;
use super::wait::{Level, Scale};
use super::{CandidateView, Stamp};

#[cfg(test)]
std::thread_local! {
    static ROW_ALLOCS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static SUMMARIES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn take_row_allocs() -> usize {
    ROW_ALLOCS.with(|allocs| allocs.replace(0))
}

type Nodes = IndexMap<Arc<str>, NodeState>;

pub(super) struct Row<'a> {
    pub name: &'a Arc<str>,
    /// Live score (`None` when unscored or ejected).
    pub score: Option<f64>,
    pub ejected: bool,
    pub left: Duration,
}

#[derive(Clone, Copy)]
pub(super) struct Summary {
    pub global: usize,
    pub runner_up: Option<usize>,
    pub stable: bool,
    scale: Scale,
}

/// The state of the member at `index`, read by position while the table is in member order, and whether it was.
pub(super) fn state_of<'n>(
    nodes: &'n Nodes,
    index: usize,
    name: &Arc<str>,
) -> (Option<&'n NodeState>, bool) {
    let at = nodes
        .get_index(index)
        .filter(|(held, _)| Arc::ptr_eq(held, name) || *held == name);
    match at {
        Some((_, state)) => (Some(state), true),
        None => (nodes.get(&**name), false),
    }
}

pub(super) struct Move {
    pub to: usize,
    /// The wait that sent it there, when it never went through that member before.
    pub trial: Option<f32>,
}

impl Move {
    pub fn to(to: usize) -> Move {
        Move { to, trial: None }
    }
}

pub(super) struct Scorer<'a, 'm> {
    pub nodes: &'a Nodes,
    /// `nodes` is in member order.
    pub aligned: bool,
    pub view: &'a CandidateView<'m>,
    pub now: Stamp,
    pub half_life: Duration,
}

impl<'a, 'm> Scorer<'a, 'm> {
    fn state(&self, index: usize) -> Option<&'a NodeState> {
        if self.aligned {
            return self.nodes.get_index(index).map(|(_, state)| state);
        }
        state_of(self.nodes, index, self.view.name(index)?).0
    }

    pub fn ejected(&self, index: usize) -> bool {
        self.ejection(index).0
    }

    /// An unavailable member stays ejected for good.
    fn ejection(&self, index: usize) -> (bool, Duration) {
        if self.view.is_unavailable(index) {
            return (true, Duration::MAX);
        }
        self.state(index)
            .map_or((false, Duration::ZERO), |state| state.ejection(self.now))
    }

    fn level(&self, index: usize) -> Option<&'a Level> {
        if self.view.is_ambiguous(index) {
            return None;
        }
        self.state(index)?.level.as_deref()
    }

    pub fn scale(&self) -> Scale {
        Scale::of(
            (0..self.view.len())
                .filter_map(|index| Some((self.level(index)?, self.view.probe_ms(index)?))),
        )
    }

    /// What the member's tests say, or its waits when they are clearly longer than that. Waits over a full
    /// window that are not outweigh slow tests.
    fn base(&self, index: usize, scale: Scale) -> Option<f64> {
        let ranked = self.view.base_score(index)?;
        let Some(level) = self.level(index) else {
            return Some(ranked);
        };
        match scale.corrected(level, self.view.probe_ms(index)?) {
            Some(ms) => Some(ms / self.view.factor(index)),
            None if level.is_full() => self.view.median_score(index),
            None => Some(ranked),
        }
    }

    /// The score, and whether time alone leaves it as it is.
    fn score(&self, index: usize, scale: Scale) -> (Option<f64>, bool) {
        let Some(base) = self.base(index, scale) else {
            return (None, true);
        };
        let penalty = self
            .state(index)
            .map_or(0.0, |state| state.penalty_ms(self.now, self.half_life));
        (Some(base + penalty), penalty == 0.0)
    }

    /// What a site the member has not carried should wait through it.
    fn usual(&self, index: usize, scale: Scale) -> Option<f64> {
        let tested = scale.waited(self.score(index, scale).0?);
        let level = self.level(index).and_then(Level::ms);
        Some(level.map_or(tested, |ms| {
            tested.max(f64::from(ms) / self.view.factor(index))
        }))
    }

    pub fn summarize(&self, previous: Option<&str>, tolerance: f64) -> Summary {
        #[cfg(test)]
        SUMMARIES.with(|count| count.set(count.get() + 1));
        let scale = self.scale();
        let mut default = DefaultRule::new(previous, tolerance);
        let mut soonest: Option<(usize, Duration)> = None;
        let mut top1: Option<(usize, f64)> = None;
        let mut top2: Option<(usize, f64)> = None;
        let mut stable = true;

        for index in 0..self.view.len() {
            let Some(name) = self.view.name(index) else {
                continue;
            };
            let (ejected, left) = self.ejection(index);
            if ejected {
                stable &= left == Duration::MAX;
                if soonest.is_none_or(|(_, least)| left < least) {
                    soonest = Some((index, left));
                }
                continue;
            }
            let (score, fixed) = self.score(index, scale);
            stable &= fixed;
            default.add(index, name, score);
            let key = score.unwrap_or(f64::INFINITY);
            if top1.is_none_or(|(_, k1)| key.total_cmp(&k1).is_lt()) {
                top2 = top1;
                top1 = Some((index, key));
            } else if top2.is_none_or(|(_, k2)| key.total_cmp(&k2).is_lt()) {
                top2 = Some((index, key));
            }
        }

        let global = default
            .choice()
            .or_else(|| soonest.map(|(index, _)| index))
            .unwrap_or(0);
        let runner_up = match top1 {
            Some((i1, _)) if i1 != global => Some(i1),
            Some(_) => top2.map(|(i2, _)| i2),
            None => None,
        };
        Summary {
            global,
            runner_up,
            stable,
            scale,
        }
    }

    /// The member a site on `current` should try instead: one that carried it before, the default or the
    /// runner-up, whichever should wait least, as long as the site waits clearly longer now. After trials that
    /// did not help (`misses`) an untried member has to promise more.
    pub fn better(
        &self,
        entry: &Site,
        current: usize,
        summary: Summary,
        misses: u8,
        tolerance: f64,
    ) -> Option<Move> {
        let slowed = self
            .state(current)
            .and_then(|state| state.level.as_deref())
            .is_some_and(Level::slowed);
        let waited = entry.waited(slowed)?;
        let ms = f64::from(waited) / self.view.factor(current);
        let mut best: Option<(f64, Move)> = None;
        let mut offer = |to, usual: f64, trial| {
            if ms - usual > tolerance && best.as_ref().is_none_or(|(least, _)| usual < *least) {
                best = Some((usual, Move { to, trial }));
            }
        };
        let open = |index: usize, name: &str| {
            index != current
                && !self.view.is_ambiguous(index)
                && !entry.is_demoted(name)
                && !self.ejected(index)
        };
        for wait in entry.waits() {
            if wait.node == entry.node {
                continue;
            }
            let Some(index) = self.view.index_of(&wait.node) else {
                continue;
            };
            let factor = self.view.factor(index);
            if ms > f64::from(wait.limit()) / factor
                && open(index, &wait.node)
                && (!wait.is_aged() || self.view.is_alive(index))
            {
                offer(index, f64::from(wait.ms()) / factor, None);
            }
        }
        let more = if slowed {
            1.0
        } else {
            f64::from(1_u32 << misses.min(super::TRIAL_MISSES))
        };
        for index in [Some(summary.global), summary.runner_up]
            .into_iter()
            .flatten()
        {
            let Some(name) = self.view.name(index) else {
                continue;
            };
            if entry.wait(name).is_none()
                && open(index, name)
                && let Some(usual) = self.usual(index, summary.scale)
                && ms > summary.scale.limit(usual) * more
            {
                offer(index, usual, Some(waited));
            }
        }
        best.map(|(_, to)| to)
    }

    /// Every member, scored by what `site` waited through it where that is known.
    pub fn rows(&self, site: Option<&Site>) -> Vec<Row<'m>> {
        #[cfg(test)]
        ROW_ALLOCS.with(|allocs| allocs.set(allocs.get() + 1));
        let scale = self.scale();
        (0..self.view.len())
            .filter_map(|index| {
                let name = self.view.name(index)?;
                let (ejected, left) = self.ejection(index);
                let waited = site
                    .and_then(|site| site.wait(name))
                    .filter(|wait| !wait.is_aged() && !self.view.is_ambiguous(index))
                    .map(|wait| scale.tested(wait.ms()) / self.view.factor(index));
                let score = (!ejected)
                    .then(|| waited.or_else(|| self.score(index, scale).0))
                    .flatten();
                Some(Row {
                    name,
                    score,
                    ejected,
                    left,
                })
            })
            .collect()
    }

    /// How long until `summarize` (with `previous`) or a live pin can give another member with nothing but time
    /// passing. See `SmartState::next_change`.
    pub fn next_change(
        &self,
        previous: Option<&str>,
        tolerance: f64,
        pin: Option<usize>,
    ) -> Option<Duration> {
        let scale = self.scale();
        let mut soonest: Option<Duration> = None;
        let mut live = Vec::new();
        let mut kept = None;
        let mut previous_seen = false;
        for index in 0..self.view.len() {
            let Some(name) = self.view.name(index) else {
                continue;
            };
            let state = self.state(index);
            let (ejected, left) = self.ejection(index);
            if ejected && left == Duration::MAX {
                continue;
            }
            if ejected {
                soonest = Some(soonest.map_or(left, |least| least.min(left)));
                continue;
            }
            if pin == Some(index) {
                return None;
            }
            let first_previous = !previous_seen && previous == Some(&**name);
            previous_seen |= first_previous;
            let Some(base) = self.base(index, scale) else {
                continue;
            };
            let (a, b) = state.map_or((0.0, 0.0), |s| s.curve(self.now, self.half_life));
            let curve = Curve { index, base, a, b };
            if first_previous {
                kept = Some(curve);
            }
            live.push(curve);
        }
        let decayed = (!self.half_life.is_zero())
            .then(|| crossing(&live, kept.as_ref(), tolerance))
            .flatten()
            .and_then(|u| {
                Duration::try_from_secs_f64(self.half_life.as_secs_f64() * u.log2()).ok()
            });
        match (soonest, decayed) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }
}

/// The least score among the members added, which are neither ejected nor barred, keeping `previous` while it is
/// within `tolerance` of the best (url-test's hysteresis). With no score anywhere, the first one added.
struct DefaultRule<'a> {
    previous: Option<&'a str>,
    tolerance: f64,
    first: Option<usize>,
    best: Option<(usize, f64)>,
    kept: Option<(usize, Option<f64>)>,
}

impl<'a> DefaultRule<'a> {
    fn new(previous: Option<&'a str>, tolerance: f64) -> Self {
        DefaultRule {
            previous,
            tolerance,
            first: None,
            best: None,
            kept: None,
        }
    }

    fn add(&mut self, index: usize, name: &str, score: Option<f64>) {
        self.first.get_or_insert(index);
        if let Some(score) = score
            && self.best.is_none_or(|(_, least)| score < least)
        {
            self.best = Some((index, score));
        }
        if self.kept.is_none() && self.previous == Some(name) {
            self.kept = Some((index, score));
        }
    }

    fn choice(&self) -> Option<usize> {
        let Some((best, least)) = self.best else {
            return self.first;
        };
        match self.kept {
            Some((kept, Some(score))) if score <= least + self.tolerance => Some(kept),
            _ => Some(best),
        }
    }
}

pub(super) fn default_of(
    rows: &[Row<'_>],
    previous: Option<&str>,
    tolerance: f64,
    allowed: impl Fn(&Row<'_>) -> bool,
) -> Option<usize> {
    let mut default = DefaultRule::new(previous, tolerance);
    for (index, row) in rows
        .iter()
        .enumerate()
        .filter(|(_, row)| !row.ejected && allowed(row))
    {
        default.add(index, row.name, row.score);
    }
    default.choice()
}

pub(super) fn soonest_ejected(
    rows: &[Row<'_>],
    allowed: impl Fn(&Row<'_>) -> bool,
) -> Option<usize> {
    rows.iter()
        .enumerate()
        .filter(|(_, row)| row.ejected && row.left < Duration::MAX && allowed(row))
        .min_by_key(|(_, row)| row.left)
        .map(|(index, _)| index)
}

fn least_wait(rows: &[Row<'_>], site: &Site, allowed: impl Fn(&Row<'_>) -> bool) -> Option<usize> {
    rows.iter()
        .enumerate()
        .filter(|(_, row)| allowed(row))
        .filter_map(|(index, row)| site.wait(row.name).map(|wait| (index, wait.ms())))
        .min_by(|a, b| a.1.total_cmp(&b.1))
        .map(|(index, _)| index)
}

fn position(rows: &[Row<'_>], node: &str) -> Option<usize> {
    rows.iter().position(|row| &**row.name == node)
}

/// What a flow to a site with a live entry uses. A node that failed for the site is skipped; a site that
/// has demoted every node, or that is a problem, stays where it is; with every node ejected the one whose
/// ejection ends first serves, and an unavailable one only when nothing else is left.
pub(super) fn site_choice(
    rows: &[Row<'_>],
    entry: &Site,
    previous: Option<&str>,
    tolerance: f64,
    global: usize,
) -> usize {
    let current = position(rows, &entry.node)
        .filter(|&index| rows.get(index).is_some_and(|row| !row.ejected));
    if entry.is_problem() {
        return current
            .or_else(|| least_wait(rows, entry, |row| !row.ejected))
            .unwrap_or(global);
    }
    if let Some(index) = current
        && !entry.is_demoted(&entry.node)
    {
        return index;
    }
    let open = |row: &Row<'_>| !entry.is_demoted(row.name);
    if let Some(index) = default_of(rows, previous, tolerance, open) {
        return index;
    }
    soonest_ejected(rows, open)
        .or_else(|| least_wait(rows, entry, |row| !row.ejected))
        .or(current)
        .unwrap_or(global)
}

/// A live member's score from now on: `base + a / (b + u)`, with `u = 2^(dt / half_life)` (1 now). A penalty
/// `F / (S + 1) * T` whose counts both decay by `2^(-dt / half_life)` has this form.
#[derive(Clone, Copy)]
struct Curve {
    index: usize,
    base: f64,
    a: f64,
    b: f64,
}

impl Curve {
    fn now(&self) -> f64 {
        self.base + self.a / (self.b + 1.0)
    }
}

/// The least `u >= 1` at which `x - y` reaches `gap`. Multiplying out the two denominators, both positive,
/// leaves a quadratic in `u`.
fn meets(x: &Curve, y: &Curve, gap: f64) -> Option<f64> {
    let d = x.base - y.base - gap;
    let (qa, qb, qc) = (
        d,
        d * (x.b + y.b) + x.a - y.a,
        d * x.b * y.b + x.a * y.b - y.a * x.b,
    );
    let roots = if qa == 0.0 {
        [(qb != 0.0).then(|| -qc / qb), None]
    } else {
        let disc = qb * qb - 4.0 * qa * qc;
        if disc < 0.0 {
            return None;
        }
        let q = -0.5 * (qb + qb.signum() * disc.sqrt());
        [Some(q / qa), (q != 0.0).then(|| qc / q)]
    };
    roots
        .into_iter()
        .flatten()
        .filter(|u| *u >= 1.0)
        .min_by(f64::total_cmp)
}

/// The `u` at which the choice among `live` first changes: with `previous` kept, when another member gets more
/// than `tolerance` below it; otherwise when another gets below the best, or `previous` comes back within
/// `tolerance` of it. Before then the order these depend on cannot change.
fn crossing(live: &[Curve], previous: Option<&Curve>, tolerance: f64) -> Option<f64> {
    let best = live.iter().fold(None::<&Curve>, |best, curve| match best {
        Some(best) if best.now() <= curve.now() => Some(best),
        _ => Some(curve),
    })?;
    match previous {
        Some(kept) if kept.now() <= best.now() + tolerance => live
            .iter()
            .filter(|other| other.index != kept.index)
            .filter_map(|other| meets(kept, other, tolerance))
            .min_by(f64::total_cmp),
        _ => live
            .iter()
            .filter(|other| other.index != best.index)
            .filter_map(|other| meets(other, best, 0.0))
            .chain(previous.and_then(|previous| meets(previous, best, tolerance)))
            .min_by(f64::total_cmp),
    }
}
