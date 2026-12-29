//! The path to one peer, as a state machine without sockets or a clock of its own.
//!
//! Addresses a socket reports may be IPv4-mapped; they are unmapped here.

use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use rand::seq::IndexedRandom as _;
use tokio::time::Instant;
use ts_keys::DiscoPublicKey;

use crate::types::RegionId;

const HEARTBEAT: Duration = Duration::from_secs(3); // wgengine/magicsock/magicsock.go:4345
const TRUST: Duration = Duration::from_millis(6500); // wgengine/magicsock/magicsock.go:4349
const SESSION_IDLE: Duration = Duration::from_secs(45); // wgengine/magicsock/magicsock.go:4329
const UPGRADE_INTERVAL: Duration = Duration::from_secs(60); // wgengine/magicsock/magicsock.go:4333
const GOOD_ENOUGH: Duration = Duration::from_millis(5); // wgengine/magicsock/magicsock.go:4353
pub(super) const PING_TIMEOUT: Duration = Duration::from_secs(5); // tsconst/ping.go:11
const PING_INTERVAL: Duration = Duration::from_secs(5); // tsconst/ping.go:15
const WIREGUARD_ROUND: Duration = Duration::from_secs(10); // wgengine/magicsock/endpoint.go:1478
const WIREGUARD_PICK_TRUST: Duration = Duration::from_secs(1); // wgengine/magicsock/endpoint.go:707
const WIREGUARD_HEARD_TRUST: Duration = Duration::from_secs(5); // wgengine/magicsock/endpoint.go:586
const MAX_CANDIDATES: usize = 100; // wgengine/magicsock/endpoint.go:1863
// One ping a candidate, as tsconst/ping.go:11 and :15 are equal, and one round a user asked for.
const MAX_SENT: usize = 2 * MAX_CANDIDATES;

const LOOPBACK_POINTS: u128 = 50; // wgengine/magicsock/endpoint.go:2137
const LINK_LOCAL_POINTS: u128 = 30; // wgengine/magicsock/endpoint.go:2139
const PRIVATE_POINTS: u128 = 20; // wgengine/magicsock/endpoint.go:2141
const V6_POINTS: u128 = 10; // wgengine/magicsock/endpoint.go:2154
const STICKY_POINTS: u128 = 1; // wgengine/magicsock/endpoint.go:2168

pub(crate) type TxId = [u8; 12];

pub(crate) enum Input<'a> {
    /// The application or a handshake has something for the peer.
    Send,
    /// A ping the user asked for, under a token that [`Output::Answered`] gives back.
    UserPing(u64),
    Ping {
        tx: TxId,
        from: From,
    },
    Pong {
        tx: TxId,
        from: From,
    },
    CallMeMaybe(From, &'a [SocketAddr]),
    /// An authenticated `WireGuard` packet.
    Received(From),
    /// The round trip [`Output::Echo`] asked for.
    Echoed(SocketAddr, Duration),
    /// Sending to the address failed with "host unreachable".
    Unreachable(SocketAddr),
    Endpoints(&'a [SocketAddr]),
    DiscoKey(Option<DiscoPublicKey>),
    HomeRelay(Option<RegionId>),
    Silent(bool),
    /// The node's own sockets were bound anew.
    Rebound,
    Tick,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum From {
    Direct(SocketAddr),
    Relay(RegionId),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Output {
    Ping {
        tx: TxId,
        to: From,
    },
    Pong {
        tx: TxId,
        to: From,
    },
    CallMeMaybe {
        via: RegionId,
    },
    /// Measure with an ICMP echo: a `WireGuard`-only peer answers no disco.
    Echo {
        to: SocketAddr,
    },
    /// The first pong to a user's ping: its token, the way pinged and the round trip.
    Answered(u64, From, Duration),
}

/// Where the peer's packets go now; both while a direct path is no longer trusted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Ways {
    pub(crate) direct: Option<SocketAddr>,
    pub(crate) relayed: bool,
}

struct Candidate {
    addr: SocketAddr,
    /// In the network map.
    listed: bool,
    /// In the last call-me-maybe.
    offered: bool,
    /// The last ping from an address first learnt that way.
    heard: Option<Instant>,
    last_ping: Option<Instant>,
    latency: Option<Duration>,
}

impl Candidate {
    fn stale(&self, now: Instant) -> bool {
        !self.offered
            && match self.heard {
                Some(at) => now.saturating_duration_since(at) > SESSION_IDLE,
                None => !self.listed,
            }
    }
}

struct Sent {
    tx: TxId,
    to: From,
    at: Instant,
    user: Option<u64>,
}

#[derive(Clone, Copy)]
struct Best {
    addr: SocketAddr,
    latency: Duration,
    until: Option<Instant>,
}

impl Best {
    fn new(addr: SocketAddr, latency: Duration, until: Instant) -> Self {
        let until = Some(until);
        Self {
            addr,
            latency,
            until,
        }
    }
}

struct Step<'a> {
    now: Instant,
    out: &'a mut Vec<Output>,
}

impl Step<'_> {
    fn ping(&mut self, sent: &mut VecDeque<Sent>, to: From, user: Option<u64>) {
        let tx = rand::random();
        if sent.len() >= MAX_SENT {
            sent.pop_front();
        }
        sent.push_back(Sent {
            tx,
            to,
            at: self.now,
            user,
        });
        self.out.push(Output::Ping { tx, to });
    }
}

#[derive(Default)]
pub(crate) struct Path {
    wireguard_only: bool,
    silent: bool,
    disco: Option<DiscoPublicKey>,
    home: Option<RegionId>,
    candidates: Vec<Candidate>,
    /// Oldest first.
    sent: VecDeque<Sent>,
    best: Option<Best>,
    last_send: Option<Instant>,
    full_ping: Option<Instant>,
    heartbeat: Option<Instant>,
}

impl Path {
    pub(crate) fn new(wireguard_only: bool, silent: bool) -> Self {
        Self {
            wireguard_only,
            silent,
            ..Self::default()
        }
    }

    pub(crate) fn on(&mut self, input: Input<'_>, now: Instant, out: &mut Vec<Output>) {
        let mut step = Step { now, out };
        match input {
            Input::Send => self.send(&mut step),
            Input::UserPing(token) => self.user_ping(token, &mut step),
            Input::Ping { tx, from } => self.pinged(tx, from, &mut step),
            Input::Pong { tx, from } => self.ponged(tx, from, &mut step),
            Input::CallMeMaybe(from, endpoints) => self.called(from, endpoints, &mut step),
            Input::Received(from) => self.received(from, now),
            Input::Echoed(from, latency) => self.echoed(from, latency),
            Input::Unreachable(addr) => self.unreachable(addr),
            Input::Endpoints(endpoints) => self.listed(endpoints, now),
            Input::DiscoKey(key) => self.rekey(key),
            Input::HomeRelay(region) => self.home = region,
            Input::Silent(silent) => self.silent = silent,
            Input::Rebound => self.rebound(),
            Input::Tick => self.tick(&mut step),
        }
    }

    /// For a `WireGuard`-only peer, [`Input::Send`] comes first: it picks the address.
    pub(crate) fn ways(&self, now: Instant) -> Ways {
        let trusted = self.trusted(now);
        let direct = trusted.or_else(|| self.best.map(|best| best.addr));
        let relayed = trusted.is_none() && self.disco.is_some();
        Ways { direct, relayed }
    }

    pub(crate) fn home(&self) -> Option<RegionId> {
        self.home
    }

    /// When it next wants a [`Input::Tick`].
    pub(crate) fn deadline(&self) -> Option<Instant> {
        let timeout = self.sent.front().map(|sent| sent.at + PING_TIMEOUT);
        [timeout, self.heartbeat].into_iter().flatten().min()
    }

    fn trusted(&self, now: Instant) -> Option<SocketAddr> {
        let best = self.best.filter(|b| b.until.is_some_and(|u| now <= u));
        best.map(|best| best.addr)
    }

    fn send(&mut self, step: &mut Step<'_>) {
        if self.wireguard_only {
            self.pick_wireguard(step);
        } else if self.disco.is_none() {
            return;
        } else if self.trusted(step.now).is_none() {
            self.ping_all(true, step);
        }
        self.sending(step.now);
    }

    fn sending(&mut self, now: Instant) {
        self.last_send = Some(now);
        if !self.silent && !self.wireguard_only {
            self.heartbeat.get_or_insert(now + HEARTBEAT);
        }
    }

    fn pick_wireguard(&mut self, step: &mut Step<'_>) {
        let now = step.now;
        if self.trusted(now).is_some() || self.candidates.is_empty() {
            return;
        }
        let fastest = self
            .candidates
            .iter()
            .filter_map(|c| Some((c.latency?, !c.addr.is_ipv6(), c.addr)))
            .min_by_key(|&(latency, v4, _)| (latency, v4))
            .map(|(_, _, addr)| addr);
        let picked = fastest.or_else(|| self.candidates.choose(&mut rand::rng()).map(|c| c.addr));
        let trust = now + WIREGUARD_PICK_TRUST;
        self.best = picked.map(|addr| Best::new(addr, Duration::ZERO, trust));
        let unmeasured = self.candidates.len() > 1
            && self.candidates.iter().any(|c| {
                c.last_ping
                    .is_none_or(|at| now.saturating_duration_since(at) > PING_INTERVAL)
            });
        let due = self
            .full_ping
            .is_none_or(|at| now.saturating_duration_since(at) > WIREGUARD_ROUND);
        if unmeasured && due {
            self.full_ping = Some(now);
            for candidate in &mut self.candidates {
                candidate.last_ping = Some(now);
                step.out.push(Output::Echo { to: candidate.addr });
            }
        }
    }

    fn ping_all(&mut self, call: bool, step: &mut Step<'_>) {
        let now = step.now;
        self.full_ping = Some(now);
        self.prune(now);
        let mut any = false;
        for candidate in &mut self.candidates {
            let recent = candidate
                .last_ping
                .is_some_and(|at| now.saturating_duration_since(at) < PING_INTERVAL);
            if recent {
                continue;
            }
            candidate.last_ping = Some(now);
            any = true;
            step.ping(&mut self.sent, From::Direct(candidate.addr), None);
        }
        if any
            && call
            && let Some(via) = self.home
        {
            step.out.push(Output::CallMeMaybe { via });
        }
    }

    fn user_ping(&mut self, token: u64, step: &mut Step<'_>) {
        if self.disco.is_none() {
            return;
        }
        let before = step.out.len();
        if let Some(addr) = self.trusted(step.now) {
            step.ping(&mut self.sent, From::Direct(addr), Some(token));
        } else {
            if let Some(home) = self.home {
                step.ping(&mut self.sent, From::Relay(home), Some(token));
            }
            for candidate in &self.candidates {
                step.ping(&mut self.sent, From::Direct(candidate.addr), Some(token));
            }
        }
        if step.out.len() > before {
            self.sending(step.now);
        }
    }

    fn pinged(&mut self, tx: TxId, from: From, step: &mut Step<'_>) {
        if self.disco.is_none() {
            return;
        }
        match from {
            From::Direct(addr) => {
                if let Some((candidate, fresh)) = self.slot(unmapped(addr), step.now)
                    && (fresh || candidate.heard.is_some())
                {
                    candidate.heard = Some(step.now);
                }
            }
            From::Relay(_) => {}
        }
        step.out.push(Output::Pong { tx, to: from });
    }

    fn ponged(&mut self, tx: TxId, from: From, step: &mut Step<'_>) {
        let answers = |to: From| match (to, from) {
            // A peer with several links may answer from another of its addresses.
            (From::Direct(_), From::Direct(_)) | (From::Relay(_), From::Relay(_)) => true,
            _ => false,
        };
        let found = self.sent.iter().position(|s| s.tx == tx && answers(s.to));
        let Some(sent) = found.and_then(|at| self.sent.remove(at)) else {
            return;
        };
        let now = step.now;
        let latency = now.saturating_duration_since(sent.at);
        if let From::Direct(to) = sent.to {
            let Some(candidate) = self.candidate(to) else {
                return;
            };
            candidate.latency = Some(latency);
        }
        if let Some(token) = sent.user {
            step.out.push(Output::Answered(token, sent.to, latency));
            for other in self.sent.iter_mut().filter(|s| s.user == Some(token)) {
                other.user = None;
            }
        }
        let From::Direct(to) = sent.to else {
            return;
        };
        let untrusted = self.trusted(now).is_none();
        let rival = self.best.filter(|best| best.addr != to);
        if rival.is_none_or(|b| untrusted || better((to, latency), (b.addr, b.latency))) {
            self.best = Some(Best::new(to, latency, now + TRUST));
        }
    }

    fn called(&mut self, from: From, endpoints: &[SocketAddr], step: &mut Step<'_>) {
        if self.disco.is_none() || !matches!(from, From::Relay(_)) {
            return;
        }
        // A link-local IPv6 address names no interface to leave by.
        let offered = || {
            let all = endpoints.iter().map(|&addr| unmapped(addr));
            all.filter(|addr| !matches!(addr.ip(), IpAddr::V6(ip) if ip.is_unicast_link_local()))
                .take(MAX_CANDIDATES)
        };
        self.retain(|c| !c.offered || offered().any(|addr| addr == c.addr));
        for addr in offered() {
            if let Some((candidate, _)) = self.slot(addr, step.now) {
                candidate.offered = true;
            }
        }
        self.forget_pings();
        self.ping_all(false, step);
    }

    fn received(&mut self, from: From, now: Instant) {
        match from {
            From::Relay(_) => {}
            From::Direct(addr) if self.wireguard_only => {
                let trust = now + WIREGUARD_HEARD_TRUST;
                self.best = Some(Best::new(unmapped(addr), Duration::ZERO, trust));
            }
            From::Direct(addr) => {
                if self.silent
                    && let Some(best) = &mut self.best
                    && best.addr == unmapped(addr)
                {
                    best.until = Some(now + TRUST);
                }
            }
        }
    }

    fn candidate(&mut self, addr: SocketAddr) -> Option<&mut Candidate> {
        self.candidates.iter_mut().find(|c| c.addr == addr)
    }

    fn echoed(&mut self, from: SocketAddr, latency: Duration) {
        if let Some(candidate) = self.candidate(unmapped(from)) {
            candidate.latency = Some(latency);
        }
    }

    fn unreachable(&mut self, addr: SocketAddr) {
        let addr = unmapped(addr);
        self.best = self.best.filter(|best| best.addr != addr);
        if let Some(candidate) = self.candidate(addr) {
            candidate.last_ping = None;
            candidate.latency = None;
        }
    }

    fn listed(&mut self, endpoints: &[SocketAddr], now: Instant) {
        let listed = || {
            let all = endpoints.iter().take(MAX_CANDIDATES);
            all.map(|&addr| unmapped(addr))
        };
        for candidate in &mut self.candidates {
            candidate.listed = listed().any(|addr| addr == candidate.addr);
        }
        self.prune(now);
        for addr in listed() {
            if let Some((candidate, _)) = self.slot(addr, now) {
                candidate.listed = true;
            }
        }
    }

    /// The candidate at `addr`, and whether it is new; `None` when there is no room.
    fn slot(&mut self, addr: SocketAddr, now: Instant) -> Option<(&mut Candidate, bool)> {
        if let Some(at) = self.candidates.iter().position(|c| c.addr == addr) {
            return self.candidates.get_mut(at).map(|c| (c, false));
        }
        if self.candidates.len() >= MAX_CANDIDATES {
            self.prune(now);
        }
        if self.candidates.len() >= MAX_CANDIDATES {
            let best = self.best.map(|best| best.addr);
            let (oldest, _) = self
                .candidates
                .iter()
                .enumerate()
                .filter(|(_, c)| !c.listed && !c.offered && c.heard.is_some())
                .filter(|(_, c)| Some(c.addr) != best)
                .min_by_key(|(_, c)| c.heard)?;
            self.candidates.remove(oldest);
        }
        self.candidates.push(Candidate {
            addr,
            listed: false,
            offered: false,
            heard: None,
            last_ping: None,
            latency: None,
        });
        self.candidates.last_mut().map(|c| (c, true))
    }

    fn prune(&mut self, now: Instant) {
        self.retain(|c| !c.stale(now));
    }

    fn retain(&mut self, keep: impl Fn(&Candidate) -> bool) {
        let best = self.best.map(|best| best.addr);
        let mut lost = false;
        self.candidates.retain(|c| {
            let kept = keep(c);
            lost |= !kept && Some(c.addr) == best;
            kept
        });
        if lost {
            self.best = None;
        }
    }

    fn rekey(&mut self, key: Option<DiscoPublicKey>) {
        if self.wireguard_only || self.disco == key {
            return;
        }
        if key.is_none() {
            let home = self.home;
            *self = Self::new(false, self.silent);
            self.home = home;
            return;
        }
        self.disco = key;
        // The best address stays in use beside the relay until a pong confirms a path again.
        self.best = self.best.map(|best| Best {
            until: None,
            ..best
        });
        self.last_send = None;
        self.full_ping = None;
        self.heartbeat = None;
        self.sent.clear();
        self.forget_pings();
    }

    fn forget_pings(&mut self) {
        for candidate in &mut self.candidates {
            candidate.last_ping = None;
        }
    }

    fn rebound(&mut self) {
        self.best = None;
        self.sent.clear();
        for candidate in &mut self.candidates {
            candidate.last_ping = None;
            candidate.latency = None;
        }
    }

    fn tick(&mut self, step: &mut Step<'_>) {
        let now = step.now;
        while let Some(sent) = self.sent.front()
            && now.saturating_duration_since(sent.at) >= PING_TIMEOUT
        {
            let lost = |best: Best| From::Direct(best.addr) == sent.to;
            if self.best.is_some_and(lost) && self.trusted(now).is_none() {
                self.best = None;
            }
            self.sent.pop_front();
        }
        if self.heartbeat.is_some_and(|at| now >= at) {
            self.beat(step);
        }
    }

    fn beat(&mut self, step: &mut Step<'_>) {
        let now = step.now;
        self.heartbeat = None;
        let idle = self
            .last_send
            .is_none_or(|at| now.saturating_duration_since(at) > SESSION_IDLE);
        if self.silent || idle {
            return;
        }
        if let Some(best) = self.best
            && let Some(candidate) = self.candidate(best.addr)
        {
            candidate.last_ping = Some(now);
            step.ping(&mut self.sent, From::Direct(best.addr), None);
        }
        if self.wants_full_ping(now) {
            self.ping_all(true, step);
        }
        self.heartbeat = Some(now + HEARTBEAT);
    }

    fn wants_full_ping(&self, now: Instant) -> bool {
        let (Some(best), Some(last)) = (self.best, self.full_ping) else {
            return true;
        };
        self.trusted(now).is_none()
            || (best.latency > GOOD_ENOUGH
                && now.saturating_duration_since(last) >= UPGRADE_INTERVAL)
    }
}

fn unmapped(addr: SocketAddr) -> SocketAddr {
    match addr.ip() {
        IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), addr.port()),
            None => addr,
        },
        IpAddr::V4(_) => addr,
    }
}

/// Whether the path `a` displaces the trusted path `b` to another address.
fn better(a: (SocketAddr, Duration), b: (SocketAddr, Duration)) -> bool {
    let (slow_a, slow_b) = (a.1.as_nanos(), b.1.as_nanos());
    let (mut points_a, mut points_b) = (0, 0);
    if slow_a > slow_b {
        points_b = 100 - slow_b * 100 / slow_a;
    } else if let Some(share) = (slow_a * 100).checked_div(slow_b) {
        points_a = 100 - share;
    }
    points_a += preference(a.0.ip());
    points_b += preference(b.0.ip());
    if points_a <= STICKY_POINTS && points_b == 0 {
        return false;
    }
    points_a > points_b
}

fn preference(ip: IpAddr) -> u128 {
    let (link_local, private, v6) = match ip {
        IpAddr::V4(ip) => (ip.is_link_local(), ip.is_private(), 0),
        IpAddr::V6(ip) => (ip.is_unicast_link_local(), ip.is_unique_local(), V6_POINTS),
    };
    let reach = if ip.is_loopback() {
        LOOPBACK_POINTS
    } else if link_local {
        LINK_LOCAL_POINTS
    } else if private {
        PRIVATE_POINTS
    } else {
        0
    };
    reach + v6
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    const HOME: RegionId = 1;

    fn at(a: u8, b: u8, port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(a, b, 0, 1)), port)
    }

    fn public() -> SocketAddr {
        at(198, 51, 41641)
    }

    fn lan() -> SocketAddr {
        at(192, 168, 41641)
    }

    fn key(n: u8) -> DiscoPublicKey {
        DiscoPublicKey::from_bytes([n; 32])
    }

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    fn ways(direct: Option<SocketAddr>, relayed: bool) -> Ways {
        Ways { direct, relayed }
    }

    fn tx_to(out: &[Output], addr: SocketAddr) -> Option<TxId> {
        out.iter().find_map(|o| match *o {
            Output::Ping { tx, to } if to == From::Direct(addr) => Some(tx),
            _ => None,
        })
    }

    struct Sim {
        path: Path,
        now: Instant,
    }

    impl Sim {
        fn new(endpoints: &[SocketAddr]) -> Self {
            let mut sim = Self {
                path: Path::new(false, false),
                now: Instant::now(),
            };
            sim.on(Input::DiscoKey(Some(key(1))));
            sim.on(Input::HomeRelay(Some(HOME)));
            sim.on(Input::Endpoints(endpoints));
            sim
        }

        fn on(&mut self, input: Input<'_>) -> Vec<Output> {
            let mut out = Vec::new();
            self.path.on(input, self.now, &mut out);
            out
        }

        fn ways(&self) -> Ways {
            self.path.ways(self.now)
        }

        fn pong(&mut self, tx: TxId, from: SocketAddr) -> Vec<Output> {
            let from = From::Direct(from);
            self.on(Input::Pong { tx, from })
        }

        fn answer(&mut self, out: &[Output], addr: SocketAddr, after: u64) {
            self.now += ms(after);
            let tx = tx_to(out, addr).expect("no ping to the address");
            self.pong(tx, addr);
        }

        fn connected() -> Self {
            let mut sim = Self::new(&[public()]);
            let out = sim.on(Input::Send);
            sim.answer(&out, public(), 20);
            sim
        }
    }

    #[test]
    fn relay_carries_until_a_pong_makes_the_direct_path() {
        let mut sim = Sim::new(&[public()]);
        let out = sim.on(Input::Send);
        assert_eq!(sim.ways(), ways(None, true));
        assert!(out.contains(&Output::CallMeMaybe { via: HOME }));
        sim.answer(&out, public(), 20);
        assert_eq!(sim.ways(), ways(Some(public()), false));
        assert_eq!(sim.path.candidates[0].latency, Some(ms(20)));
        assert!(sim.on(Input::Send).is_empty());
    }

    #[test]
    fn an_expired_trust_sends_both_ways_and_pings_again() {
        let mut sim = Sim::connected();
        sim.now += TRUST + ms(1);
        let out = sim.on(Input::Send);
        assert_eq!(sim.ways(), ways(Some(public()), true));
        assert!(tx_to(&out, public()).is_some());
    }

    #[test]
    fn a_pong_speaks_for_the_address_that_was_pinged() {
        let mut sim = Sim::new(&[public()]);
        let out = sim.on(Input::Send);
        let tx = tx_to(&out, public()).unwrap();
        sim.pong([9; 12], public());
        assert_eq!(sim.ways(), ways(None, true));
        sim.pong(tx, lan());
        assert_eq!(sim.ways(), ways(Some(public()), false));
    }

    #[test]
    fn call_me_maybe_is_taken_from_a_relay_and_replaces_the_last() {
        let mut sim = Sim::new(&[]);
        let out = sim.on(Input::CallMeMaybe(From::Direct(lan()), &[lan()]));
        assert!(out.is_empty());
        for offered in [lan(), public()] {
            let out = sim.on(Input::CallMeMaybe(From::Relay(HOME), &[offered]));
            assert!(tx_to(&out, offered).is_some());
            assert_eq!(out.len(), 1);
        }
    }

    #[test]
    fn the_better_path_wins_whichever_answers_first() {
        for order in [[public(), lan()], [lan(), public()]] {
            let mut sim = Sim::new(&[public(), lan()]);
            let out = sim.on(Input::Send);
            sim.answer(&out, order[0], 20);
            sim.answer(&out, order[1], 1);
            assert_eq!(sim.ways(), ways(Some(lan()), false));
        }
    }

    #[test]
    fn heartbeats_end_with_an_idle_session() {
        let mut sim = Sim::connected();
        let mut beats = 0;
        while let Some(due) = sim.path.deadline() {
            sim.now = due;
            let out = sim.on(Input::Tick);
            if tx_to(&out, public()).is_some() {
                beats += 1;
                sim.answer(&out, public(), 10);
            }
        }
        assert_eq!(beats, 15);
    }

    #[test]
    fn a_new_disco_key_ends_the_trust_and_old_pings() {
        let mut sim = Sim::connected();
        sim.now += HEARTBEAT;
        let beat = sim.on(Input::Tick);
        sim.on(Input::DiscoKey(Some(key(2))));
        sim.answer(&beat, public(), 10);
        assert_eq!(sim.ways(), ways(Some(public()), true));
    }

    #[test]
    fn a_rebind_goes_back_to_the_relay_and_pings_at_once() {
        let mut sim = Sim::connected();
        sim.on(Input::Rebound);
        assert_eq!(sim.ways(), ways(None, true));
        let out = sim.on(Input::Send);
        assert!(tx_to(&out, public()).is_some());
    }

    #[test]
    fn a_flood_of_pings_leaves_the_state_bounded() {
        let mut sim = Sim::connected();
        for port in 1..1000 {
            let from = From::Direct(at(203, 0, port));
            let out = sim.on(Input::Ping { tx: [0; 12], from });
            assert_eq!(
                out,
                [Output::Pong {
                    tx: [0; 12],
                    to: from
                }]
            );
        }
        assert_eq!(sim.path.candidates.len(), MAX_CANDIDATES);
        assert_eq!(sim.ways(), ways(Some(public()), false));
        for _ in 0..4 {
            sim.on(Input::UserPing(1));
            sim.now += TRUST;
        }
        assert!(sim.path.sent.len() <= MAX_SENT);
    }

    #[test]
    fn a_user_ping_is_answered_once() {
        let mut sim = Sim::new(&[public()]);
        let out = sim.on(Input::UserPing(7));
        let answered = sim.pong(tx_to(&out, public()).unwrap(), public());
        assert!(matches!(answered[..], [Output::Answered(7, ..)]));
        let from = From::Relay(HOME);
        let relayed = out.iter().find_map(|o| match *o {
            Output::Ping { tx, to } if to == from => Some(tx),
            _ => None,
        });
        let tx = relayed.unwrap();
        assert!(sim.on(Input::Pong { tx, from }).is_empty());
    }

    #[test]
    fn a_silent_peer_has_no_heartbeat_and_data_keeps_its_path() {
        let mut sim = Sim::connected();
        sim.on(Input::Silent(true));
        sim.now += TRUST - ms(1);
        assert!(sim.on(Input::Tick).is_empty());
        sim.on(Input::Received(From::Direct(public())));
        sim.now += TRUST - ms(1);
        assert_eq!(sim.ways(), ways(Some(public()), false));
    }

    #[test]
    fn an_unanswered_ping_drops_an_untrusted_path() {
        let mut sim = Sim::connected();
        sim.now += TRUST + ms(1);
        sim.on(Input::Send);
        sim.now += PING_TIMEOUT;
        sim.on(Input::Tick);
        assert_eq!(sim.ways(), ways(None, true));
    }

    #[test]
    fn a_wireguard_only_peer_is_sent_straight_to_the_fastest() {
        let mut sim = Sim::new(&[]);
        sim.path = Path::new(true, false);
        sim.on(Input::Endpoints(&[public(), lan()]));
        let out = sim.on(Input::Send);
        assert_eq!(out.len(), 2);
        assert!(out.iter().all(|o| matches!(o, Output::Echo { .. })));
        assert!(sim.ways().direct.is_some() && !sim.ways().relayed);
        sim.on(Input::Echoed(public(), ms(50)));
        sim.on(Input::Echoed(lan(), ms(5)));
        sim.now += WIREGUARD_PICK_TRUST + ms(1);
        sim.on(Input::Send);
        assert_eq!(sim.ways(), ways(Some(lan()), false));
        sim.on(Input::Received(From::Direct(at(203, 0, 9))));
        assert_eq!(sim.ways(), ways(Some(at(203, 0, 9)), false));
        assert_eq!(sim.path.deadline(), None);
    }
}
