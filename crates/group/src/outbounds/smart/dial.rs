use std::io;
use std::sync::Arc;
use std::time::Duration;

use concord_common::{BoxStream, FlowMeta, Network, OutboundKind};
use tokio::time::Instant;

use super::{DialFailure, Outbounds, Route};
use crate::smart::{Cut, Redial, Slow, SmartFlow, Traffic, Verdict};

/// Of different members. Those left early are dialed once more after them.
const MAX_ATTEMPTS: usize = 5;

/// What a dial's failure is judged against, read as the dial begins. `proxied` is what all proxied flows downloaded.
#[derive(Clone, Copy)]
pub struct Before {
    pub epoch: u64,
    proxied: u64,
}

impl Before {
    pub fn new(outbounds: &Outbounds, proxied: impl FnOnce() -> u64) -> Self {
        Before {
            epoch: outbounds.network_epoch(),
            proxied: proxied(),
        }
    }

    pub fn corroborated(self, proxied: u64) -> bool {
        proxied > self.proxied
    }
}

struct Held {
    chain: Box<[Arc<str>]>,
    kind: OutboundKind,
    before: Before,
}

/// One dial of a flow whose chain has a smart group: after a node-level failure it goes on with the group's next
/// member within the same overall time, and then with those it had left early.
pub struct SmartDial<'a, P> {
    outbounds: &'a Outbounds,
    proxied: P,
    /// Its failures reach the groups.
    reports: bool,
    traffic: Traffic,
    overall: Instant,
    redial: Redial<Held>,
    member: Option<Arc<str>>,
    tried: Vec<Arc<str>>,
    try_others: bool,
}

pub struct SmartAttempt<'d, 'a, P> {
    dial: &'d mut SmartDial<'a, P>,
    tap: Option<SmartFlow>,
    started: Instant,
    deadline: Instant,
    before: Option<Before>,
}

impl Outbounds {
    pub fn smart_dial<P: Fn() -> u64>(
        &self,
        chain: &[Arc<str>],
        meta: &FlowMeta,
        host: Option<&str>,
        timeout: Duration,
        reports: bool,
        proxied: P,
    ) -> SmartDial<'_, P> {
        let member = self.smart_member(chain).unwrap_or_default();
        SmartDial {
            outbounds: self,
            proxied,
            reports,
            traffic: self.smart_traffic(meta, host),
            overall: Instant::now() + timeout,
            redial: Redial::default(),
            tried: vec![member.clone()],
            member: Some(member),
            try_others: true,
        }
    }
}

impl<'a, P: Fn() -> u64> SmartDial<'a, P> {
    pub fn attempt(
        &mut self,
        chain: &[Arc<str>],
        meta: &FlowMeta,
        host: Option<&str>,
    ) -> SmartAttempt<'_, 'a, P> {
        let outbounds = self.outbounds;
        let tap = outbounds.smart_flow(chain, self.traffic);
        let started = Instant::now();
        let budget = outbounds.smart_budget(chain, self.traffic);
        let more = self.tried.len() < MAX_ATTEMPTS
            && outbounds.smart_has_more(chain, meta, host, &self.tried);
        let room = self.overall - started;
        let limit = self.redial.begin(budget.unwrap_or_default(), more, room);
        SmartAttempt {
            tap,
            started,
            deadline: limit.map_or(self.overall, |limit| started + limit),
            before: None,
            dial: self,
        }
    }

    fn next(
        &mut self,
        chain: &[Arc<str>],
        meta: &FlowMeta,
        host: Option<&str>,
        room: Duration,
    ) -> Option<(Route, Arc<str>)> {
        let outbounds = self.outbounds;
        (self.try_others && self.tried.len() < MAX_ATTEMPTS && self.redial.has_time(room))
            .then(|| outbounds.smart_retry(chain, meta, host, &self.tried))
            .flatten()
            .or_else(|| {
                std::iter::from_fn(|| self.redial.go_back())
                    .find_map(|left| outbounds.smart_return(chain, meta, host, &left))
            })
    }

    fn report(
        &self,
        chain: &[Arc<str>],
        kind: OutboundKind,
        before: Before,
        failure: &DialFailure<'_>,
    ) {
        if !self.reports {
            return;
        }
        self.outbounds
            .smart_dial_failed(before.epoch, chain, self.traffic, failure);
        self.outbounds
            .note_dial_failed(chain, kind, Network::Tcp, failure.err);
    }

    /// A node that let its budget run out while another member then connected did not answer a network
    /// that works: a corroborated failure. When nothing connected, each stands on its own evidence. While the
    /// local network was slow none failed, but those left early get longer next time.
    fn settle(&self, verdict: Verdict<Held>, connected: bool) {
        let err = &io::Error::from(io::ErrorKind::TimedOut);
        let Verdict { slow, local } = verdict;
        for Slow {
            elapsed,
            cut,
            shortened,
            held,
            ..
        } in slow
        {
            if local {
                if shortened {
                    self.outbounds
                        .smart_dial_cut(held.before.epoch, &held.chain);
                }
                continue;
            }
            let failure = DialFailure {
                err,
                elapsed,
                cut,
                corroborated: connected || held.before.corroborated((self.proxied)()),
            };
            self.report(&held.chain, held.kind, held.before, &failure);
        }
    }
}

impl<'d, P: Fn() -> u64> SmartAttempt<'d, '_, P> {
    pub fn deadline(&self) -> Instant {
        self.deadline
    }

    /// Whether the dial has been through another member than its first, which may need another target.
    pub fn has_moved(&self) -> bool {
        self.dial.tried.len() > 1
    }

    /// The target is known and the member is dialed now. A failure before this says nothing about the member.
    pub fn begin(&mut self) {
        self.before = Some(Before::new(self.dial.outbounds, &self.dial.proxied));
    }

    /// `chain` is what connected: when the joined network took the attempt over, the smart group hears nothing of it.
    pub fn connected(
        self,
        chain: &[Arc<str>],
        kind: OutboundKind,
        remote: BoxStream,
    ) -> (BoxStream, Option<SmartFlow>) {
        let elapsed = self.started.elapsed();
        let SmartAttempt { dial, tap, .. } = self;
        let tap = tap.filter(|_| dial.outbounds.has_smart(chain));
        let verdict = std::mem::take(&mut dial.redial).connected(elapsed);
        let local = verdict.local;
        dial.settle(verdict, true);
        if !local {
            dial.outbounds
                .smart_dial_succeeded(chain, tap.as_ref(), elapsed);
        }
        (dial.outbounds.watch_first_write(chain, kind, remote), tap)
    }

    /// The route to dial next and the member it goes through, or `None` when the dial is over.
    pub fn failed(
        self,
        chain: &[Arc<str>],
        kind: OutboundKind,
        meta: &FlowMeta,
        host: Option<&str>,
        err: &io::Error,
    ) -> Option<(Route, &'d str)> {
        let elapsed = self.started.elapsed();
        let now = Instant::now();
        let dial = self.dial;
        match self.before {
            Some(before) if err.kind() == io::ErrorKind::TimedOut && now >= self.deadline => {
                let held = Held {
                    chain: chain.into(),
                    kind,
                    before,
                };
                let member = dial.member.take().unwrap_or_default();
                dial.redial.ran_out(member, elapsed, held);
            }
            before => {
                dial.redial.failed();
                if let Some(before) = before {
                    let failure = DialFailure {
                        err,
                        elapsed,
                        cut: Cut::No,
                        corroborated: before.corroborated((dial.proxied)()),
                    };
                    dial.report(chain, kind, before, &failure);
                }
            }
        }
        dial.try_others &= Outbounds::smart_retryable(err);
        let next = (now < dial.overall && Outbounds::smart_returnable(err))
            .then(|| dial.next(chain, meta, host, dial.overall - now))
            .flatten();
        let Some((route, to)) = next else {
            let verdict = std::mem::take(&mut dial.redial).gave_up();
            dial.settle(verdict, false);
            return None;
        };
        if !dial.tried.contains(&to) {
            dial.tried.push(to.clone());
        }
        let to: &'d str = dial.member.insert(to);
        Some((route, to))
    }
}
