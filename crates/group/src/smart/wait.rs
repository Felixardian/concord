//! How long a new connection waits through a member: its dial and its first reply taken together, since some
//! protocols do their handshake in the dial and others in the first reply.

use std::sync::Arc;
use std::time::Duration;

use smallvec::SmallVec;

use super::node::Rtt;
use super::{SITE_TTL, SiteKey, Stamp};
use crate::health::Delays;

const LEVEL_WINDOW: usize = 10;
const LEVEL_SITES: usize = 3;
const LEVEL_STEP: f32 = 1.0 / 8.0;
pub(super) const CLEARLY_SLOWER: f32 = 1.5;
pub(super) const UNKNOWN_SLOWER: f32 = 3.0;

pub(super) fn millis(elapsed: Duration) -> f32 {
    elapsed.as_secs_f32() * 1000.0
}

/// A member's tests as one delay: their median, or the third slowest of a full history once that many are slow.
pub(super) fn ranked_delay(delays: Delays, tolerance: u16) -> u16 {
    let (tail, usual) = (delays.third_slowest, delays.low_median);
    if usual > 0 && f32::from(tail) > f32::from(usual) * UNKNOWN_SLOWER && tail - usual > tolerance
    {
        delays.median.max(tail)
    } else {
        delays.median
    }
}

pub(super) struct Wait {
    pub node: Arc<str>,
    usual: Rtt,
    /// From another hour, network or run: the next wait replaces it.
    aged: bool,
}

impl Wait {
    pub fn first(node: Arc<str>, ms: f32) -> Wait {
        Wait {
            node,
            usual: Rtt::first_ms(ms),
            aged: false,
        }
    }

    pub fn recalled(node: Arc<str>, usual: Rtt) -> Wait {
        Wait {
            node,
            usual,
            aged: true,
        }
    }

    pub fn usual(&self) -> Rtt {
        self.usual
    }

    pub fn update(&mut self, ms: f32) {
        if std::mem::take(&mut self.aged) {
            self.usual = Rtt::first_ms(ms);
        } else {
            self.usual.update_ms(ms);
        }
    }

    pub fn age(&mut self) {
        self.aged = true;
    }

    pub fn is_aged(&self) -> bool {
        self.aged
    }

    pub fn ms(&self) -> f32 {
        self.usual.srtt
    }

    pub fn limit(&self) -> f32 {
        self.usual.rto_ms().max(self.usual.srtt * CLEARLY_SLOWER)
    }

    pub fn rto_ms(&self) -> f32 {
        self.usual.rto_ms()
    }
}

#[derive(Clone, Copy)]
pub(super) struct Usual {
    pub ms: f32,
    pub spread: f32,
}

impl Usual {
    pub const NONE: Usual = Usual {
        ms: 0.0,
        spread: 0.0,
    };

    fn slower(self) -> f32 {
        CLEARLY_SLOWER.max(1.0 + 4.0 * self.spread)
    }
}

/// A member's usual wait across sites. It moves only by an eighth or more, so that a steady member leaves the
/// group's choice cached.
pub(super) struct Level {
    recent: SmallVec<[(SiteKey, f32); LEVEL_WINDOW]>,
    held: Option<Usual>,
    low: Option<(Usual, Stamp)>,
    seen: Stamp,
}

impl Level {
    pub fn new(now: Stamp) -> Level {
        Level {
            recent: SmallVec::new(),
            held: None,
            low: None,
            seen: now,
        }
    }

    pub fn recalled(usual: Usual, now: Stamp) -> Level {
        Level {
            held: Some(usual),
            low: Some((usual, now)),
            ..Level::new(now)
        }
    }

    pub fn recall(&mut self, usual: Usual, now: Stamp) {
        if self.held.is_none() && !self.recent.is_empty() {
            (self.held, self.low) = (Some(usual), Some((usual, now)));
        }
    }

    pub fn usual(&self) -> Option<Usual> {
        self.held
    }

    /// Once no site waited through the member for `SITE_TTL`, only its tests speak for it, until `LEVEL_SITES`
    /// do.
    pub fn expire(&mut self, now: Stamp) -> bool {
        if now.since(&self.seen) < SITE_TTL {
            return false;
        }
        self.recent.clear();
        self.low = None;
        self.held.take().is_some()
    }

    pub fn observe(&mut self, now: Stamp, site: SiteKey, ms: f32) -> bool {
        self.seen = now;
        let filled = self.is_full();
        if let Some(at) = self.recent.iter().position(|(held, _)| *held == site) {
            self.recent.remove(at);
        } else if filled {
            self.recent.remove(0);
        }
        self.recent.push((site, ms));
        if self.recent.len() < LEVEL_SITES {
            return false;
        }
        let median = self.median();
        let moved = self
            .held
            .is_none_or(|held| (median - held.ms).abs() > held.ms * LEVEL_STEP);
        if moved {
            let off: f32 = self.recent.iter().map(|(_, ms)| (ms - median).abs()).sum();
            self.held = Some(Usual {
                ms: median,
                spread: off / self.recent.len() as f32 / median,
            });
        }
        if let Some(held) = self.held
            && self
                .low
                .is_none_or(|(low, at)| held.ms < low.ms || now.since(&at) >= SITE_TTL)
        {
            self.low = Some((held, now));
        }
        moved || filled != self.is_full()
    }

    fn median(&self) -> f32 {
        let mut sorted: SmallVec<[f32; LEVEL_WINDOW]> =
            self.recent.iter().map(|(_, ms)| *ms).collect();
        sorted.sort_unstable_by(f32::total_cmp);
        let at = |index: usize| sorted.get(index).copied().unwrap_or_default();
        let count = sorted.len();
        // Tests count in whole milliseconds, and so does what is held against them.
        ((at(count / 2) + at(count.saturating_sub(1) / 2)) / 2.0).max(1.0)
    }

    pub fn is_full(&self) -> bool {
        self.recent.len() == LEVEL_WINDOW
    }

    pub fn ms(&self) -> Option<f32> {
        self.usual().map(|held| held.ms)
    }

    pub fn slowed(&self) -> bool {
        self.usual()
            .zip(self.low)
            .is_some_and(|(held, (low, _))| held.ms > low.ms * low.slower())
    }
}

/// How the waits of a group's members compare with their tests, taken from the member whose waits are the
/// lowest for its tests. Two members have to be known: one alone may just be slow.
#[derive(Clone, Copy)]
pub(super) struct Scale {
    ratio: f32,
    slower: f32,
}

impl Scale {
    pub fn of<'a>(members: impl Iterator<Item = (&'a Level, u16)>) -> Scale {
        let mut known = 0;
        let mut least = Scale {
            ratio: f32::INFINITY,
            slower: UNKNOWN_SLOWER,
        };
        for (level, tests) in members {
            let Some((held, (low, _))) = level.held.zip(level.low) else {
                continue;
            };
            if tests == 0 {
                continue;
            }
            known += 1;
            let ratio = held.ms.min(low.ms) / f32::from(tests);
            if ratio < least.ratio {
                least = Scale {
                    ratio,
                    slower: held.slower(),
                };
            }
        }
        if known < 2 {
            return Scale {
                ratio: 1.0,
                slower: UNKNOWN_SLOWER,
            };
        }
        least
    }

    pub fn limit(self, usual: f64) -> f64 {
        usual * f64::from(self.slower)
    }

    pub fn waited(self, tests: f64) -> f64 {
        tests * f64::from(self.ratio)
    }

    pub fn tested(self, ms: f32) -> f64 {
        f64::from(ms) / f64::from(self.ratio)
    }

    pub fn corrected(self, level: &Level, tests: u16) -> Option<f64> {
        let ms = level.ms()?;
        let tests = f64::from(tests);
        (f64::from(ms) > self.limit(self.waited(tests))).then(|| self.tested(ms).max(tests))
    }
}
