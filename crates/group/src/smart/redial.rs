use std::sync::Arc;
use std::time::Duration;

use super::RTO_FLOOR;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Cut {
    No,
    /// The first in a row to run out of less than `Budget::full`.
    First,
    Again,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    /// `None` before the first connect sample. Each attempt in a row that ran out of it doubles it, up to `full`.
    pub short: Option<Duration>,
    pub full: Duration,
    pub cut: Cut,
}

impl Default for Budget {
    fn default() -> Self {
        Budget {
            short: None,
            full: RTO_FLOOR,
            cut: Cut::No,
        }
    }
}

pub struct Slow<T> {
    pub member: Arc<str>,
    pub elapsed: Duration,
    pub cut: Cut,
    pub shortened: bool,
    pub held: T,
}

pub struct Verdict<T> {
    pub slow: Vec<Slow<T>>,
    /// The local network was slow, as while a phone's radio wakes, and no member is to blame.
    pub local: bool,
}

struct Owed {
    member: Arc<str>,
    /// What it left of its full budget; nothing for one without a connect sample, which goes last.
    kept: Duration,
}

/// A member that a shortened attempt left early gets the rest of its full budget once the others had theirs.
pub struct Redial<T> {
    slow: Vec<Slow<T>>,
    owed: Vec<Owed>,
    back: Option<Owed>,
    budget: Budget,
    limit: Option<Duration>,
}

impl<T> Default for Redial<T> {
    fn default() -> Self {
        Redial {
            slow: Vec::new(),
            owed: Vec::new(),
            back: None,
            budget: Budget::default(),
            limit: None,
        }
    }
}

impl<T> Redial<T> {
    fn kept(&self) -> Duration {
        self.owed.iter().map(|owed| owed.kept).sum()
    }

    /// `None` gives the attempt all of `room`. `more` says that another member could take over from it.
    pub fn begin(&mut self, budget: Budget, more: bool, room: Duration) -> Option<Duration> {
        let (kept, full) = (self.kept(), budget.full);
        let limit = match &self.back {
            Some(back) => (!self.owed.is_empty() && !back.kept.is_zero()).then_some(back.kept),
            None if !more => (!kept.is_zero()).then(|| room.saturating_sub(kept).max(full)),
            None if self.slow.len() > 1 => Some(full),
            None => budget.short.or((!self.slow.is_empty()).then_some(full)),
        };
        self.budget = budget;
        self.limit = limit.filter(|limit| *limit < room);
        self.limit
    }

    pub fn failed(&mut self) {
        self.back = None;
    }

    pub fn ran_out(&mut self, member: Arc<str>, elapsed: Duration, held: T) {
        let Budget { short, full, cut } = self.budget;
        let cut = match self.limit {
            Some(limit) if limit < full => cut,
            _ => Cut::No,
        };
        let limited = cut != Cut::No || short.is_none() && self.limit.is_some();
        if self.back.take().is_none() && limited {
            self.owed.push(Owed {
                member: member.clone(),
                kept: full.saturating_sub(elapsed),
            });
        }
        let before = self.slow.iter().position(|slow| slow.member == member);
        let before = before.map(|at| self.slow.remove(at));
        self.slow.push(Slow {
            member,
            elapsed,
            cut,
            shortened: cut != Cut::No || before.is_some_and(|slow| slow.shortened),
            held,
        });
    }

    pub fn has_time(&self, room: Duration) -> bool {
        room > self.kept()
    }

    pub fn go_back(&mut self) -> Option<Arc<str>> {
        let measured = self.owed.iter().position(|owed| !owed.kept.is_zero());
        let at = measured.or((!self.owed.is_empty()).then_some(0))?;
        let owed = self.owed.remove(at);
        let member = owed.member.clone();
        self.back = Some(owed);
        Some(member)
    }

    fn is_local(&self) -> bool {
        self.slow.len() > 1 && self.slow.iter().any(|slow| slow.shortened)
    }

    pub fn connected(mut self, elapsed: Duration) -> Verdict<T> {
        let usual = self.budget.short.unwrap_or(self.budget.full);
        let local = self.is_local() || !self.slow.is_empty() && elapsed > usual;
        if let Some(back) = self.back.filter(|_| !local) {
            self.slow.retain(|slow| slow.member != back.member);
        }
        Verdict {
            slow: self.slow,
            local,
        }
    }

    pub fn gave_up(self) -> Verdict<T> {
        Verdict {
            local: self.is_local(),
            slow: self.slow,
        }
    }
}
