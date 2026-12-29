use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use concord_common::sync::lock;

use super::*;

/// One policy rule on the fake host, and whether deleting it is refused.
#[derive(Clone, Copy, Debug)]
pub struct FakeRule {
    pub priority: u32,
    pub refuse: bool,
}

/// Holds the `at`-th operation of kind `op` after its effect is logged and before it
/// returns: `reached` fires, and it waits for `release`.
pub struct Gate {
    pub op: Op,
    pub at: usize,
    pub reached: tokio::sync::Notify,
    pub release: tokio::sync::Notify,
}

impl Gate {
    pub fn new(op: Op, at: usize) -> Arc<Self> {
        Arc::new(Gate {
            op,
            at,
            reached: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SweepPoint {
    List,
    DeleteRule,
}

/// Holds the first sweep that reaches `point`, before its effect there: `reached` fires,
/// and it waits for `release`.
pub struct SweepHold {
    point: SweepPoint,
    taken: AtomicBool,
    pub reached: tokio::sync::Notify,
    pub release: tokio::sync::Notify,
}

impl SweepHold {
    pub fn new(point: SweepPoint) -> Arc<Self> {
        Arc::new(SweepHold {
            point,
            taken: AtomicBool::new(false),
            reached: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        })
    }

    async fn pass(&self, point: SweepPoint) {
        if self.point == point && !self.taken.swap(true, Ordering::SeqCst) {
            self.reached.notify_one();
            self.release.notified().await;
        }
    }
}

#[derive(Clone, Default)]
pub struct Recorder {
    pub log: Arc<Mutex<Vec<(Op, String)>>>,
    pub fail_add_at: Option<usize>,
    pub fail_delete_of: Option<usize>,
    pub rules: Arc<Mutex<Vec<FakeRule>>>,
    pub unlisted: bool,
    pub gate: Option<Arc<Gate>>,
    pub sweep_hold: Option<Arc<SweepHold>>,
    /// Fires for each rule another program deletes.
    pub deleted: Arc<tokio::sync::Notify>,
}

#[async_trait]
impl RouteBackend for Recorder {
    async fn apply(&mut self, op: Op, step: &Step) -> io::Result<()> {
        let (index, fail) = {
            let mut log = lock(&self.log);
            let index = log.iter().filter(|(done, _)| *done == op).count();
            log.push((op, step.describe()));
            let fail = match op {
                Op::Add => self.fail_add_at == Some(index),
                Op::Delete => self.fail_delete_of == Some(index),
            };
            (index, fail)
        };
        if let Some(gate) = &self.gate
            && gate.op == op
            && gate.at == index
        {
            gate.reached.notify_one();
            gate.release.notified().await;
        }
        if fail {
            return Err(io::Error::other("boom"));
        }
        Ok(())
    }

    async fn sweep_rules(&mut self, priorities: RuleRange) -> io::Result<Swept> {
        lock(&self.log).push((Op::Delete, sweep_name(priorities)));
        if self.unlisted {
            return Err(io::Error::from_raw_os_error(105));
        }
        let mut table = FakeTable {
            rules: Arc::clone(&self.rules),
            hold: self.sweep_hold.clone(),
        };
        sweep(&mut table, priorities).await
    }

    fn rule_deletions(&mut self, _priorities: Vec<u32>) -> io::Result<BoxStream<'static, ()>> {
        let deleted = Arc::clone(&self.deleted);
        Ok(Box::pin(futures_util::stream::unfold(
            deleted,
            async |deleted| {
                deleted.notified().await;
                Some(((), deleted))
            },
        )))
    }
}

struct FakeTable {
    rules: Arc<Mutex<Vec<FakeRule>>>,
    hold: Option<Arc<SweepHold>>,
}

#[async_trait]
impl RuleTable for FakeTable {
    type Rule = u32;

    async fn list(&mut self) -> io::Result<Vec<(u32, u32)>> {
        if let Some(hold) = &self.hold {
            hold.pass(SweepPoint::List).await;
        }
        Ok(lock(&self.rules)
            .iter()
            .map(|rule| (rule.priority, rule.priority))
            .collect())
    }

    async fn delete(&mut self, priority: u32) -> io::Result<bool> {
        if let Some(hold) = &self.hold {
            hold.pass(SweepPoint::DeleteRule).await;
        }
        let mut rules = lock(&self.rules);
        let Some(at) = rules.iter().position(|rule| rule.priority == priority) else {
            return Ok(false);
        };
        if rules.get(at).is_some_and(|rule| rule.refuse) {
            return Err(io::Error::from_raw_os_error(1));
        }
        rules.remove(at);
        Ok(true)
    }
}
