//! The network check: at which UDP addresses the world sees this node, and which relay region is
//! nearest. A state machine without sockets or a clock of its own.
//!
//! In a relay node an unspecified address stands for a family the relay map turns off.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;

use super::path::TxId;
use crate::types::{Region, RegionId, RelayMap, RelayNode};

const REPORT_TIMEOUT: Duration = Duration::from_secs(5); // net/netcheck/netcheck.go:61,74
const STUN_TIMEOUT: Duration = Duration::from_secs(3); // net/netcheck/netcheck.go:66
const ACTIVE_RETRANSMIT: Duration = Duration::from_millis(200); // net/netcheck/netcheck.go:81
const INITIAL_RETRANSMIT: Duration = Duration::from_millis(100); // net/netcheck/netcheck.go:87
const RETRY_SPREAD: Duration = Duration::from_millis(50); // net/netcheck/netcheck.go:547
const FULL_INTERVAL: Duration = Duration::from_secs(5 * 60); // net/netcheck/netcheck.go:1388
const ABSOLUTE_DIFF: Duration = Duration::from_millis(10); // net/netcheck/netcheck.go:1396
const FRAME_TIME: Duration = Duration::from_secs(8); // net/netcheck/netcheck.go:1401
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(2 * 60); // netcheck.go:1410, derp/derp.go:44
const RESTUN_MIN: Duration = Duration::from_secs(20); // wgengine/magicsock/magicsock.go:954
const RESTUN_MAX: Duration = Duration::from_secs(26); // wgengine/magicsock/magicsock.go:954
const ACTIVE_FOR: Duration = Duration::from_secs(45); // wgengine/magicsock/magicsock.go:4329

const ENOUGH_REGIONS: usize = 3; // net/netcheck/netcheck.go:292
const INCREMENTAL_REGIONS: usize = 3; // net/netcheck/netcheck.go:448
const FASTEST_REGIONS: usize = 2; // net/netcheck/netcheck.go:509
const FASTEST_TRIES: u32 = 2; // net/netcheck/netcheck.go:512
const HOME_TRIES: u32 = 4; // net/netcheck/netcheck.go:529
const INITIAL_TRIES: u32 = 3; // net/netcheck/netcheck.go:576
const STUN_PORT: u16 = 3478; // net/netcheck/netcheck.go:1690

/// How long after a report to run again. None once no packet has crossed the node for a while:
/// its mappings may then lapse.
pub(super) fn next_run_in(idle: Duration, has_peers: bool) -> Option<Duration> {
    (has_peers && idle <= ACTIVE_FOR).then(|| rand::random_range(RESTUN_MIN..RESTUN_MAX))
}

pub(super) struct Start {
    pub(super) map: Arc<RelayMap>,
    /// Whether there is a socket of the family.
    pub(super) v4: bool,
    pub(super) v6: bool,
    /// Measure every region although the last full run is recent.
    pub(super) full: bool,
}

pub(super) enum Input<'a> {
    /// While a run is in progress, the next one.
    Start(Start),
    Stun(TxId, SocketAddr),
    /// No address when the name does not resolve.
    Resolved(&'a str, &'a [IpAddr]),
    /// With whether it was over IPv6.
    Https(RegionId, Option<(Duration, bool)>),
    /// The relay of this region sent something.
    Heard(RegionId),
    Tick,
}

#[derive(Debug, PartialEq)]
pub(super) enum Output {
    Resolve(String),
    /// A binding request, from the socket of the address's family.
    Send(TxId, SocketAddr),
    /// Time a request to the region's relay over HTTPS.
    Https(RegionId),
    /// Nothing asked for before this is wanted any more.
    Done(Report),
}

#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct Report {
    pub(super) udp: bool,
    pub(super) v6: bool,
    /// The first is the one to prefer; each other was seen more than once.
    pub(super) global_v4: Vec<SocketAddr>,
    pub(super) global_v6: Vec<SocketAddr>,
    /// Over IPv4, between destinations; none until two answers could be compared.
    pub(super) mapping_varies: Option<bool>,
    pub(super) latency: BTreeMap<RegionId, Duration>,
    pub(super) v4_latency: BTreeMap<RegionId, Duration>,
    pub(super) v6_latency: BTreeMap<RegionId, Duration>,
    /// The lowest over the recent checks, most of which time only the nearest regions.
    pub(super) recent: BTreeMap<RegionId, Duration>,
    pub(super) preferred: Option<RegionId>,
}

#[derive(Clone, Copy)]
struct Probe {
    /// From the start of the run.
    delay: Duration,
    region: RegionId,
    node: usize,
    v6: bool,
}

/// The tries of one region over one family; none once answered or of no more use.
type Set = Option<VecDeque<Probe>>;

struct Run {
    start: Start,
    at: Instant,
    incremental: bool,
    sets: Vec<Set>,
    /// The set, the region and the time of each request.
    sent: HashMap<TxId, (usize, RegionId, Instant)>,
    /// None while the owner is resolving the name.
    hosts: HashMap<String, Option<Vec<IpAddr>>>,
    unresolved: Vec<(usize, Probe)>,
    early: Option<Instant>,
    seen_v4: Vec<(SocketAddr, u32)>,
    seen_v6: Vec<(SocketAddr, u32)>,
    last_v6: Option<SocketAddr>,
    /// The regions still to be measured, once UDP has given nothing.
    https: Option<Vec<RegionId>>,
    report: Report,
}

#[derive(Default)]
pub(super) struct Netcheck {
    run: Option<Run>,
    queued: Option<Start>,
    last: Option<Report>,
    last_full: Option<Instant>,
    history: VecDeque<(Instant, BTreeMap<RegionId, Duration>)>,
    heard: HashMap<RegionId, Instant>,
}

impl Netcheck {
    pub(super) fn on(&mut self, input: Input<'_>, now: Instant, out: &mut Vec<Output>) {
        match input {
            Input::Start(start) if self.run.is_none() => self.begin(start, now),
            Input::Start(mut start) => {
                start.full |= self.queued.as_ref().is_some_and(|queued| queued.full);
                self.queued = Some(start);
            }
            Input::Heard(region) => {
                self.heard.insert(region, now);
            }
            other => {
                if let Some(run) = &mut self.run {
                    run.on(other, now, out);
                }
            }
        }
        while let Some(run) = &mut self.run {
            if !run.advance(now, out) {
                break;
            }
            self.finish(now, out);
            if let Some(start) = self.queued.take() {
                self.begin(start, now);
            }
        }
    }

    /// Ends the check under way without a report.
    pub(super) fn abandon(&mut self) {
        (self.run, self.queued) = (None, None);
    }

    pub(super) fn deadline(&self) -> Option<Instant> {
        let run = self.run.as_ref()?;
        if run.https.is_some() {
            return Some(run.at + REPORT_TIMEOUT);
        }
        let probes = run
            .sets
            .iter()
            .filter_map(|set| set.as_ref()?.front())
            .map(|probe| run.at + probe.delay);
        Some(
            probes
                .chain(run.early)
                .fold(run.at + STUN_TIMEOUT, Instant::min),
        )
    }

    fn begin(&mut self, start: Start, now: Instant) {
        let full = start.full
            || self
                .last_full
                .is_none_or(|at| now.saturating_duration_since(at) > FULL_INTERVAL);
        if full {
            self.last_full = Some(now);
        }
        let last = self.last.as_ref().filter(|_| !full);
        let incremental = last.is_some();
        let sets = plan(&start, last);
        self.run = Some(Run {
            start,
            at: now,
            incremental,
            sets,
            sent: HashMap::new(),
            hosts: HashMap::new(),
            unresolved: Vec::new(),
            early: None,
            seen_v4: Vec::new(),
            seen_v6: Vec::new(),
            last_v6: None,
            https: None,
            report: Report::default(),
        });
    }

    fn finish(&mut self, now: Instant, out: &mut Vec<Output>) {
        let Some(mut run) = self.run.take() else {
            return;
        };
        let first_v4 = run.seen_v4.first().map(|(addr, _)| *addr);
        run.report.global_v4 = globals(first_v4, &run.seen_v4);
        run.report.global_v6 = globals(run.last_v6, &run.seen_v6);
        run.report.preferred = self.prefer(&run.report.latency, &run.start.map, run.at, now);
        run.report.recent = self.recent();
        self.last = Some(run.report.clone());
        out.push(Output::Done(run.report));
    }

    /// The region with the least latency of late, unless the one before is about as good.
    fn recent(&self) -> BTreeMap<RegionId, Duration> {
        let mut recent = BTreeMap::new();
        for (&id, &took) in self.history.iter().flat_map(|(_, past)| past) {
            lower(&mut recent, id, took);
        }
        recent
    }

    fn prefer(
        &mut self,
        current: &BTreeMap<RegionId, Duration>,
        map: &RelayMap,
        started: Instant,
        now: Instant,
    ) -> Option<RegionId> {
        let previous = self.last.as_ref().and_then(|last| last.preferred);
        let previous = previous.filter(|id| {
            map.regions
                .get(id)
                .is_some_and(|region| !region.no_measure_no_home)
        });
        self.history.push_back((now, current.clone()));
        // net/netcheck/netcheck.go:1425
        self.history
            .retain(|(at, _)| now.saturating_duration_since(*at) <= FULL_INTERVAL + REPORT_TIMEOUT);

        let recent = self.recent();
        let mut best: Option<(Duration, RegionId)> = None;
        let mut old = None;
        for (&id, &latency) in current {
            let Some(region) = map.regions.get(&id) else {
                continue;
            };
            if region.no_measure_no_home || !can_serve(region) {
                continue;
            }
            if previous == Some(id) {
                old = Some(scored(latency, region.score));
            }
            let recent = scored(recent.get(&id).copied().unwrap_or(latency), region.score);
            if best.is_none_or(|(least, _)| recent < least) {
                best = Some((recent, id));
            }
        }

        let preferred = best.map(|(_, id)| id);
        let heard = previous.and_then(|id| self.heard.get(&id)).copied();
        let heard_within =
            |window: Duration| heard.is_some_and(|at| now.saturating_duration_since(at) < window);
        if let Some(previous) = previous
            && preferred != Some(previous)
        {
            let alive =
                old.is_some() || heard.is_some_and(|at| at > started) || heard_within(FRAME_TIME);
            let least = best.map_or(Duration::ZERO, |(least, _)| least);
            let old = old.unwrap_or_default();
            // net/netcheck/netcheck.go:1516-1525
            if alive && (old.saturating_sub(least) < ABSOLUTE_DIFF || least > old / 3 * 2) {
                return Some(previous);
            }
        }
        preferred.or_else(|| previous.filter(|_| heard_within(KEEPALIVE_TIMEOUT)))
    }
}

impl Run {
    fn on(&mut self, input: Input<'_>, now: Instant, out: &mut Vec<Output>) {
        match input {
            Input::Stun(tx, mapped) => self.answered(tx, mapped, now),
            Input::Resolved(host, addrs) => self.resolved(host, addrs, now, out),
            Input::Https(region, took) => self.measured(region, took),
            Input::Start(_) | Input::Heard(_) | Input::Tick => {}
        }
    }

    /// Sends what is due, and says whether the run is over.
    fn advance(&mut self, now: Instant, out: &mut Vec<Output>) -> bool {
        let elapsed = now.saturating_duration_since(self.at);
        if elapsed >= REPORT_TIMEOUT {
            return true;
        }
        if let Some(waiting) = &self.https {
            return waiting.is_empty();
        }
        if elapsed < STUN_TIMEOUT && self.early.is_none_or(|early| now < early) {
            let mut due = Vec::new();
            for (index, set) in self.sets.iter_mut().enumerate() {
                while let Some(probes) = set
                    && probes.front().is_some_and(|next| next.delay <= elapsed)
                    && let Some(probe) = probes.pop_front()
                {
                    if would_help(&self.report, probe) {
                        due.push((index, probe));
                    } else {
                        *set = None;
                    }
                }
            }
            for (set, probe) in due {
                self.send(set, probe, now, out);
            }
            if self.sets.iter().any(Option::is_some) {
                return false;
            }
        }
        self.fall_back(out)
    }

    fn fall_back(&mut self, out: &mut Vec<Output>) -> bool {
        self.unresolved.clear();
        self.sets.iter_mut().flatten().for_each(VecDeque::clear);
        if self.report.udp {
            return true;
        }
        let waiting: Vec<RegionId> = measurable(&self.start.map)
            .filter(|(id, region)| can_serve(region) && !self.report.latency.contains_key(*id))
            .map(|(id, _)| *id)
            .collect();
        out.extend(waiting.iter().copied().map(Output::Https));
        let over = waiting.is_empty();
        self.https = Some(waiting);
        over
    }

    fn send(&mut self, set: usize, probe: Probe, now: Instant, out: &mut Vec<Output>) {
        let region = self.start.map.regions.get(&probe.region);
        let Some(node) = region.and_then(|region| region.nodes.get(probe.node)) else {
            return;
        };
        let Some(port) = node.stun_port else {
            return;
        };
        let ip = match declared(node, probe.v6) {
            Some(ip) => ip,
            None => match self.hosts.get(&node.host) {
                Some(Some(addrs)) => match addrs.iter().find(|ip| ip.is_ipv6() == probe.v6) {
                    Some(ip) => *ip,
                    None => return,
                },
                asked => {
                    if asked.is_none() {
                        out.push(Output::Resolve(node.host.clone()));
                        self.hosts.insert(node.host.clone(), None);
                    }
                    self.unresolved.push((set, probe));
                    return;
                }
            },
        };
        let tx = rand::random();
        self.sent.insert(tx, (set, probe.region, now));
        let port = if port == 0 { STUN_PORT } else { port };
        out.push(Output::Send(tx, SocketAddr::new(ip, port)));
    }

    fn resolved(&mut self, host: &str, addrs: &[IpAddr], now: Instant, out: &mut Vec<Output>) {
        let Some(known) = self.hosts.get_mut(host) else {
            return;
        };
        *known = Some(addrs.iter().map(IpAddr::to_canonical).collect());
        for (set, probe) in std::mem::take(&mut self.unresolved) {
            if self.sets.get(set).is_some_and(Option::is_some) {
                self.send(set, probe, now, out);
            }
        }
    }

    fn answered(&mut self, tx: TxId, mapped: SocketAddr, now: Instant) {
        let Some((set, region, at)) = self.sent.remove(&tx) else {
            return;
        };
        if let Some(set) = self.sets.get_mut(set) {
            *set = None;
        }
        let mapped = SocketAddr::new(mapped.ip().to_canonical(), mapped.port());
        let latency = now.saturating_duration_since(at);
        let report = &mut self.report;
        report.udp = true;
        lower(&mut report.latency, region, latency);
        if report.latency.len() == ENOUGH_REGIONS {
            let slowest = report.latency.values().copied().max().unwrap_or_default();
            // net/netcheck/netcheck.go:705-711
            let at = now + slowest * if self.incremental { 1 } else { 2 };
            self.early = Some(self.early.map_or(at, |early| early.min(at)));
        }
        if mapped.is_ipv6() {
            report.v6 = true;
            lower(&mut report.v6_latency, region, latency);
            observe(&mut self.seen_v6, mapped);
            self.last_v6 = Some(mapped);
        } else {
            lower(&mut report.v4_latency, region, latency);
            if let Some(&(first, _)) = self.seen_v4.first() {
                let differs = first != mapped;
                report.mapping_varies = Some(differs || report.mapping_varies == Some(true));
            }
            observe(&mut self.seen_v4, mapped);
        }
    }

    fn measured(&mut self, region: RegionId, took: Option<(Duration, bool)>) {
        let Some(waiting) = &mut self.https else {
            return;
        };
        let Some(at) = waiting.iter().position(|waited| *waited == region) else {
            return;
        };
        waiting.swap_remove(at);
        if let Some((latency, v6)) = took {
            self.report.v6 |= v6;
            lower(&mut self.report.latency, region, latency);
        }
    }
}

fn would_help(report: &Report, probe: Probe) -> bool {
    !report.latency.contains_key(&probe.region)
        || if probe.v6 {
            report.v6_latency.is_empty()
        } else {
            report.mapping_varies.is_none()
        }
}

fn lower(latencies: &mut BTreeMap<RegionId, Duration>, region: RegionId, latency: Duration) {
    let best = latencies.entry(region).or_insert(latency);
    *best = latency.min(*best);
}

fn observe(seen: &mut Vec<(SocketAddr, u32)>, addr: SocketAddr) {
    match seen.iter_mut().find(|(known, _)| *known == addr) {
        Some((_, count)) => *count += 1,
        None => seen.push((addr, 1)),
    }
}

/// An address seen once beside the preferred one is likely only a hard NAT's doing.
fn globals(preferred: Option<SocketAddr>, seen: &[(SocketAddr, u32)]) -> Vec<SocketAddr> {
    let repeated = seen
        .iter()
        .filter(|(addr, count)| *count > 1 && Some(*addr) != preferred)
        .map(|(addr, _)| *addr);
    preferred.into_iter().chain(repeated).collect()
}

/// The control server's score may be any number.
fn scored(latency: Duration, score: f64) -> Duration {
    if score > 0.0 {
        Duration::try_from_secs_f64(latency.as_secs_f64() * score).unwrap_or(Duration::MAX)
    } else {
        latency
    }
}

fn can_serve(region: &Region) -> bool {
    region.nodes.iter().any(|node| !node.stun_only)
}

fn measurable(map: &RelayMap) -> impl Iterator<Item = (&RegionId, &Region)> {
    map.regions
        .iter()
        .filter(|(_, region)| !region.no_measure_no_home)
}

fn declared(node: &RelayNode, v6: bool) -> Option<IpAddr> {
    if v6 {
        node.v6.map(IpAddr::V6)
    } else {
        node.v4.map(IpAddr::V4)
    }
}

/// Without a last report every region is tried alike. With one, only the fastest and the home,
/// which must not flap for one bad sample.
fn plan(start: &Start, last: Option<&Report>) -> Vec<Set> {
    let last = last.filter(|last| !last.latency.is_empty());
    let latency = |id: &RegionId| last.and_then(|last| last.latency.get(id).copied());
    let mut regions: Vec<_> = measurable(&start.map)
        .map(|(id, region)| (*id, region, latency(id)))
        .collect();
    regions.sort_by_key(|&(id, _, latency)| (latency.is_none(), latency, id));
    let preferred = last.and_then(|last| last.preferred);
    let had_v6 = last.is_none_or(|last| !last.v6_latency.is_empty());
    let had_both =
        start.v6 && last.is_some_and(|l| !l.v4_latency.is_empty() && !l.v6_latency.is_empty());
    let mut home_planned = preferred.is_none();
    let mut sets = Vec::new();
    for (rank, (region, config, latency)) in regions.into_iter().enumerate() {
        let (mut v4, mut v6) = (start.v4, start.v6);
        let (mut tries, mut every, mut spread) =
            (INITIAL_TRIES, INITIAL_RETRANSMIT, Duration::ZERO);
        if last.is_some() {
            let home = preferred == Some(region);
            if rank >= INCREMENTAL_REGIONS && !home {
                if home_planned {
                    break;
                }
                continue;
            }
            home_planned |= home;
            let fastest = rank < FASTEST_REGIONS;
            tries = match (home, fastest) {
                (true, _) => HOME_TRIES,
                (false, true) => FASTEST_TRIES,
                (false, false) => 1,
            };
            if !home && !fastest {
                v4 &= !had_both || rank % 2 == 0;
                v6 &= had_v6 && (!had_both || rank % 2 != 0);
            }
            // net/netcheck/netcheck.go:542-548
            let known = latency.filter(|latency| !latency.is_zero());
            every = known.map_or(ACTIVE_RETRANSMIT, |latency| latency * 6 / 5);
            spread = RETRY_SPREAD;
        }
        let (mut over_v4, mut over_v6) = (VecDeque::new(), VecDeque::new());
        for (attempt, (node, about)) in (0..tries).zip(config.nodes.iter().enumerate().cycle()) {
            v6 &= attempt == 0 || had_v6;
            let extra = if attempt > 1 { spread } else { Duration::ZERO };
            let delay = (every + extra) * attempt;
            for (queue, v6, wanted) in [(&mut over_v4, false, v4), (&mut over_v6, true, v6)] {
                if wanted && declared(about, v6).is_none_or(|ip| !ip.is_unspecified()) {
                    queue.push_back(Probe {
                        delay,
                        region,
                        node,
                        v6,
                    });
                }
            }
        }
        let tried = [over_v4, over_v6].into_iter();
        sets.extend(tried.filter(|probes| !probes.is_empty()).map(Some));
    }
    sets
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    const MAPPED: &str = "1.2.3.4:5";

    fn node(id: RegionId) -> RelayNode {
        RelayNode {
            name: format!("{id}a"),
            host: "relay.test".into(),
            cert_name: String::new(),
            v4: Some(Ipv4Addr::new(10, 0, 0, u8::try_from(id).unwrap())),
            v6: None,
            stun_port: Some(STUN_PORT),
            stun_only: false,
            port: 443,
        }
    }

    fn map_of(nodes: Vec<(RegionId, RelayNode, f64)>) -> Arc<RelayMap> {
        let regions = nodes.into_iter().map(|(id, node, score)| {
            let region = Region {
                code: id.to_string(),
                no_measure_no_home: false,
                score,
                nodes: vec![node],
            };
            (id, region)
        });
        Arc::new(RelayMap {
            regions: regions.collect(),
        })
    }

    fn map(ids: &[RegionId]) -> Arc<RelayMap> {
        map_of(ids.iter().map(|&id| (id, node(id), 0.0)).collect())
    }

    fn start(map: &Arc<RelayMap>) -> Input<'static> {
        Input::Start(Start {
            map: map.clone(),
            v4: true,
            v6: false,
            full: false,
        })
    }

    fn mapped(addr: &str) -> SocketAddr {
        addr.parse().unwrap()
    }

    struct Net {
        check: Netcheck,
        now: Instant,
    }

    impl Net {
        fn new() -> Self {
            Self {
                check: Netcheck::default(),
                now: Instant::now(),
            }
        }

        fn on(&mut self, input: Input<'_>) -> Vec<Output> {
            let mut out = Vec::new();
            self.check.on(input, self.now, &mut out);
            out
        }

        /// Runs to the report. `udp` gives a region's round trip and the address it saw.
        fn run(
            &mut self,
            map: &Arc<RelayMap>,
            udp: impl Fn(RegionId) -> Option<(u64, &'static str)>,
            https: impl Fn(RegionId) -> Option<u64>,
        ) -> (Report, Vec<Output>) {
            let mut queue: Vec<(Instant, Input<'static>)> = Vec::new();
            let mut log = Vec::new();
            let mut out = self.on(start(map));
            loop {
                for output in out.drain(..) {
                    match &output {
                        Output::Send(tx, to) => {
                            let IpAddr::V4(ip) = to.ip() else {
                                panic!("no IPv6 socket");
                            };
                            if let Some((after, seen)) = udp(RegionId::from(ip.octets()[3])) {
                                let at = self.now + Duration::from_millis(after);
                                queue.push((at, Input::Stun(*tx, mapped(seen))));
                            }
                        }
                        &Output::Https(region) => {
                            let latency = https(region).map(Duration::from_millis);
                            let at = self.now + latency.unwrap_or_default();
                            let took = latency.map(|latency| (latency, true));
                            queue.push((at, Input::Https(region, took)));
                        }
                        Output::Done(report) => return (report.clone(), log),
                        Output::Resolve(_) => {}
                    }
                    log.push(output);
                }
                let deadline = self.check.deadline().expect("a run has a deadline");
                let next = queue.iter().enumerate().min_by_key(|(_, (at, _))| *at);
                out = match next.map(|(index, (at, _))| (index, *at)) {
                    Some((index, at)) if at <= deadline => {
                        self.now = at;
                        let (_, input) = queue.swap_remove(index);
                        self.on(input)
                    }
                    _ => {
                        self.now = deadline;
                        self.on(Input::Tick)
                    }
                };
            }
        }

        fn preferred(&mut self, map: &Arc<RelayMap>, one: u64, two: u64) -> Option<RegionId> {
            let udp = |region: RegionId| Some((if region == 1 { one } else { two }, MAPPED));
            self.run(map, udp, |_| None).0.preferred
        }
    }

    fn sends_to(log: &[Output], region: u8) -> usize {
        log.iter()
            .filter(|output| {
                matches!(output, Output::Send(_, to) if to.ip() == IpAddr::from([10, 0, 0, region]))
            })
            .count()
    }

    #[test]
    fn blocked_udp_falls_back_to_https() {
        let mut net = Net::new();
        let began = net.now;
        let https = |region: RegionId| match region {
            1 => Some(40),
            2 => Some(20),
            _ => None,
        };
        let (report, log) = net.run(&map(&[1, 2, 3]), |_| None, https);
        assert!(!report.udp);
        assert!(report.global_v4.is_empty());
        assert_eq!(report.latency.len(), 2);
        assert_eq!(report.latency[&2], Duration::from_millis(20));
        assert_eq!(report.preferred, Some(2));
        for region in [1, 2, 3] {
            assert!(log.contains(&Output::Https(region)));
        }
        assert_eq!(net.now - began, STUN_TIMEOUT + Duration::from_millis(40));
        assert_eq!(net.check.deadline(), None);
    }

    #[test]
    fn a_lossy_region_is_retried_and_left_without_latency() {
        let mut net = Net::new();
        let began = net.now;
        let udp = |region: RegionId| (region == 1).then_some((10, MAPPED));
        let (report, log) = net.run(&map(&[1, 2]), udp, |_| None);
        assert!(report.udp);
        assert_eq!(report.latency.keys().collect::<Vec<_>>(), [&1]);
        assert_eq!((sends_to(&log, 1), sends_to(&log, 2)), (1, 3));
        assert!(!log.iter().any(|out| matches!(out, Output::Https(_))));
        assert_eq!(net.now - began, STUN_TIMEOUT);
    }

    #[test]
    fn three_answers_cut_the_wait_for_the_rest() {
        let mut net = Net::new();
        let began = net.now;
        let udp = |region: RegionId| (region < 4).then(|| (u64::from(region) * 10, MAPPED));
        let (report, _) = net.run(&map(&[1, 2, 3, 4]), udp, |_| None);
        assert_eq!(report.latency.len(), 3);
        assert_eq!(net.now - began, Duration::from_millis(30 + 2 * 30));
    }

    #[test]
    fn a_mapping_that_varies_by_destination_is_seen() {
        const OTHER: &str = "1.2.3.4:6";
        let udp = |region: RegionId| {
            let seen = if region == 1 { MAPPED } else { OTHER };
            Some((u64::from(region), seen))
        };
        let (report, _) = Net::new().run(&map(&[1, 2, 3]), udp, |_| None);
        assert_eq!(report.mapping_varies, Some(true));
        assert_eq!(report.global_v4, [mapped(MAPPED), mapped(OTHER)]);

        let (report, _) = Net::new().run(&map(&[1, 2]), udp, |_| None);
        assert_eq!(report.global_v4, [mapped(MAPPED)]);

        let same = |region: RegionId| Some((u64::from(region), MAPPED));
        let (report, _) = Net::new().run(&map(&[1, 2]), same, |_| None);
        assert_eq!(report.mapping_varies, Some(false));
        assert_eq!(report.global_v4, [mapped(MAPPED)]);

        let (report, _) = Net::new().run(&map(&[1]), same, |_| None);
        assert_eq!(report.mapping_varies, None);
    }

    #[test]
    fn the_preferred_region_holds_until_another_is_clearly_better() {
        let (mut net, map) = (Net::new(), map(&[1, 2]));
        let later = Duration::from_secs(6 * 60);
        assert_eq!(net.preferred(&map, 20, 30), Some(1));
        net.now += later;
        assert_eq!(net.preferred(&map, 30, 25), Some(1), "under 10 ms");
        net.now += later;
        assert_eq!(net.preferred(&map, 100, 80), Some(1), "over two thirds");
        net.now += later;
        assert_eq!(net.preferred(&map, 60, 20), Some(2));
        net.now += Duration::from_secs(20);
        assert_eq!(net.preferred(&map, 60, 70), Some(2), "best of late");
        let recent = [(1, 60), (2, 20)].map(|(id, ms)| (id, Duration::from_millis(ms)));
        assert_eq!(net.check.recent(), recent.into());
    }

    #[test]
    fn a_score_scales_the_latency() {
        let map = map_of(vec![(1, node(1), 0.0), (2, node(2), 0.1)]);
        assert_eq!(Net::new().preferred(&map, 20, 30), Some(2));
    }

    #[test]
    fn a_heard_relay_stays_preferred_without_answers() {
        let (mut net, map) = (Net::new(), map(&[1]));
        assert_eq!(net.preferred(&map, 20, 20), Some(1));
        net.now += Duration::from_secs(20);
        net.on(Input::Heard(1));
        assert_eq!(net.run(&map, |_| None, |_| None).0.preferred, Some(1));
        net.now += KEEPALIVE_TIMEOUT;
        assert_eq!(net.run(&map, |_| None, |_| None).0.preferred, None);
    }

    #[test]
    fn an_answer_to_an_earlier_run_is_ignored() {
        let (mut net, map) = (Net::new(), map(&[1]));
        let out = net.on(start(&map));
        let Some(&Output::Send(tx, _)) = out.first() else {
            panic!("{out:?}");
        };
        net.now += REPORT_TIMEOUT;
        net.on(Input::Tick);
        net.on(start(&map));
        assert!(net.on(Input::Stun(tx, mapped(MAPPED))).is_empty());
        net.now += REPORT_TIMEOUT;
        let out = net.on(Input::Tick);
        let [Output::Done(report)] = out.as_slice() else {
            panic!("{out:?}");
        };
        assert!(!report.udp && report.latency.is_empty());
    }

    #[test]
    fn a_start_during_a_run_follows_it() {
        let (mut net, map) = (Net::new(), map(&[1]));
        net.on(start(&map));
        assert!(net.on(start(&map)).is_empty());
        net.now += REPORT_TIMEOUT;
        let out = net.on(Input::Tick);
        assert!(matches!(out[..], [Output::Done(_), Output::Send(..)]));
    }

    #[test]
    fn a_name_is_resolved_once_and_a_family_turned_off_is_not_probed() {
        let mut unaddressed = node(1);
        unaddressed.v4 = None;
        unaddressed.stun_port = Some(0);
        let mut net = Net::new();
        let out = net.on(start(&map_of(vec![(1, unaddressed, 0.0)])));
        assert_eq!(out, [Output::Resolve("relay.test".into())]);
        net.now += INITIAL_RETRANSMIT;
        assert!(net.on(Input::Tick).is_empty());
        let addrs = [IpAddr::from([10, 0, 0, 1])];
        let out = net.on(Input::Resolved("relay.test", &addrs));
        let to = SocketAddr::new(addrs[0], STUN_PORT);
        assert!(matches!(out[..], [Output::Send(_, a), Output::Send(_, b)] if a == to && b == to));

        let mut off = node(1);
        off.v4 = Some(Ipv4Addr::UNSPECIFIED);
        let out = Net::new().on(start(&map_of(vec![(1, off, 0.0)])));
        assert_eq!(out, [Output::Https(1)]);
    }

    #[test]
    fn a_region_without_stun_is_measured_over_https_alone() {
        let mut silent = node(1);
        silent.stun_port = None;
        let map = map_of(vec![(1, silent, 0.0)]);
        let (report, log) = Net::new().run(&map, |_| None, |_| Some(30));
        assert_eq!(log, [Output::Https(1)]);
        assert_eq!(report.preferred, Some(1));
        assert!(report.v6 && report.v6_latency.is_empty());
    }

    #[test]
    fn an_incremental_run_probes_the_fastest_and_the_home() {
        let latency = (1..=5).map(|id| (id, Duration::from_millis(u64::from(id) * 50)));
        let last = Report {
            latency: latency.collect(),
            preferred: Some(5),
            ..Report::default()
        };
        let Input::Start(begin) = start(&map(&[1, 2, 3, 4, 5])) else {
            unreachable!();
        };
        let sets: Vec<_> = plan(&begin, Some(&last)).into_iter().flatten().collect();
        let planned: Vec<_> = sets.iter().map(|set| (set[0].region, set.len())).collect();
        assert_eq!(planned, [(1, 2), (2, 2), (3, 1), (5, 4)]);
        let delays: Vec<_> = sets[3].iter().map(|probe| probe.delay).collect();
        assert_eq!(delays, [0, 300, 700, 1050].map(Duration::from_millis));
    }

    #[test]
    fn it_runs_again_only_while_the_node_is_active() {
        let next = next_run_in(Duration::ZERO, true).unwrap();
        assert!((RESTUN_MIN..RESTUN_MAX).contains(&next));
        assert_eq!(next_run_in(ACTIVE_FOR + Duration::from_secs(1), true), None);
        assert_eq!(next_run_in(Duration::ZERO, false), None);
    }
}
