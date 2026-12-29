use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, TryLockError};

use concord_common::Tasks;
use concord_common::sync::lock;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tokio_util::task::task_tracker::TaskTrackerToken;

use crate::launch::ManagedNode;
use crate::probe::{Point, Probes};
use crate::slot::{ExitReason, LifecycleReceipt, TailnetSlot};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GateStage {
    Unstarted,
    Launching,
    Open,
    Revoked,
}

struct NodeSlotInner {
    stage: GateStage,
    node: Option<ManagedNode>,
    scope: Option<TaskTrackerToken>,
}

impl NodeSlotInner {
    fn node(&self) -> Result<&ManagedNode, GateReject> {
        if self.stage != GateStage::Open {
            return Err(GateReject::Revoked);
        }
        self.node.as_ref().ok_or(GateReject::Revoked)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GateReject {
    Revoked,
    StaleRev,
}

/// Lock order: never acquired under another of the mesh's locks.
pub(crate) struct NodeSlot {
    rev: AtomicU64,
    inner: Mutex<NodeSlotInner>,
    pub(crate) probes: Probes,
}

impl NodeSlot {
    pub(crate) fn empty(tracker: &TaskTracker) -> Arc<Self> {
        Arc::new(Self {
            rev: AtomicU64::new(0),
            inner: Mutex::new(NodeSlotInner {
                stage: GateStage::Unstarted,
                node: None,
                scope: Some(tracker.token()),
            }),
            probes: Probes::default(),
        })
    }

    /// Writes the slot's current view revision (`SeqCst`) under `SlotInner.state`; Gate 2/3 read
    /// it inside `NodeSlot.inner` without introducing a lock edge.
    pub(crate) fn set_rev(&self, rev: u64) {
        self.rev.store(rev, Ordering::SeqCst);
    }

    pub(crate) fn drain(&self) {
        if let Err(TryLockError::WouldBlock) = self.inner.try_lock() {
            self.probes.hit(Point::DrainWaits);
            drop(lock(&self.inner));
        }
    }

    /// One-way revocation (Step 2 of teardown). Idempotent; must be called off slot/current locks.
    pub(crate) fn revoke(&self) {
        lock(&self.inner).stage = GateStage::Revoked;
    }

    /// `None` when the attempt was revoked before or during `start`; its teardown drops the node.
    pub(crate) fn launch<T>(&self, start: impl FnOnce() -> (ManagedNode, T)) -> Option<T> {
        {
            let mut inner = lock(&self.inner);
            if inner.stage != GateStage::Unstarted {
                return None;
            }
            inner.stage = GateStage::Launching;
        }
        let (node, left) = start();
        let mut inner = lock(&self.inner);
        inner.node = Some(node);
        if inner.stage == GateStage::Revoked {
            return None;
        }
        inner.stage = GateStage::Open;
        Some(left)
    }

    pub(crate) fn with<R>(&self, f: impl FnOnce(&ManagedNode) -> R) -> io::Result<R> {
        lock(&self.inner)
            .node()
            .map(f)
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))
    }

    fn admitted_node<'a>(
        &self,
        inner: &'a NodeSlotInner,
        rev: u64,
    ) -> Result<&'a ManagedNode, GateReject> {
        let node = inner.node()?;
        if self.rev.load(Ordering::SeqCst) != rev {
            return Err(GateReject::StaleRev);
        }
        Ok(node)
    }

    pub(crate) fn with_admitted_rev<R>(
        &self,
        rev: u64,
        f: impl FnOnce(&ManagedNode) -> R,
    ) -> Result<R, GateReject> {
        let inner = lock(&self.inner);
        let node = self.admitted_node(&inner, rev)?;
        self.probes.hit(Point::AdmittedCall);
        Ok(f(node))
    }

    /// Runs `f` under the gate while the node is open, so revocation waits for it. `f` may only
    /// read the published view: no slot lock, no waiting.
    pub(crate) fn while_open<R>(&self, f: impl FnOnce() -> R) -> Result<R, GateReject> {
        lock(&self.inner).node().map(|_| f())
    }

    pub(crate) fn close(&self) {
        let (node, scope) = {
            let mut inner = lock(&self.inner);
            inner.stage = GateStage::Revoked;
            (inner.node.take(), inner.scope.take())
        };
        drop(node);
        drop(scope);
    }
}

#[derive(Clone)]
pub(crate) struct Attempt {
    pub(crate) id: u64,
    pub(crate) generation: u64,
    pub(crate) stop: CancellationToken,
    pub(crate) node: Arc<NodeSlot>,
    pub(crate) receipt: LifecycleReceipt,
}

impl Attempt {
    pub(crate) fn new(id: u64, tasks: &Tasks) -> (Self, Tasks) {
        let stop = tasks.child_token();
        let (node_tasks, receipt) = tasks.child_scope(stop.clone());
        let node = NodeSlot::empty(&receipt);
        receipt.close();
        (
            Self {
                id,
                generation: 0,
                stop,
                node,
                receipt,
            },
            node_tasks,
        )
    }

    pub(crate) fn revoke(&self) {
        self.node.revoke();
    }

    pub(crate) fn teardown(&self) -> Teardown {
        Teardown(Some(self.clone()))
    }
}

#[must_use]
#[derive(Default)]
pub(crate) struct Teardown(Option<Attempt>);

impl Teardown {
    /// Off the current and slot locks, as `Attempt::revoke` is.
    pub(crate) fn revoke(self) -> Revoked {
        Revoked(self.0.map(|attempt| {
            attempt.revoke();
            attempt.id
        }))
    }

    pub(crate) fn into_stop(self) -> Option<CancellationToken> {
        self.0.map(|attempt| attempt.stop)
    }
}

#[must_use]
#[derive(Clone, Copy)]
pub(crate) struct Revoked(Option<u64>);

impl Revoked {
    pub(crate) fn is(self, attempt: &Attempt) -> bool {
        self.0 == Some(attempt.id)
    }
}

struct AttemptExitState {
    slot: TailnetSlot,
    attempt: Attempt,
    drop_reason: ExitReason,
}

/// Sole teardown owner for one start attempt: constructed BEFORE `node_tasks.spawn(run_start(..))`
/// and transferred synchronously into `supervise` inside `Launch::spawn_supervise`. Runs the
/// shared 3-step teardown (declare if still Active -> off-lock revoke -> idempotent publish)
pub(crate) struct AttemptExit(Option<AttemptExitState>);

impl AttemptExit {
    pub(crate) fn for_start(slot: TailnetSlot, attempt: Attempt) -> Self {
        Self(Some(AttemptExitState {
            slot,
            attempt,
            drop_reason: ExitReason::StartCancelled,
        }))
    }

    pub(crate) fn into_supervisor(mut self) -> Self {
        if let Some(state) = self.0.as_mut() {
            state.drop_reason = ExitReason::SupervisorDropped;
        }
        self
    }

    fn finalize(&mut self, reason: ExitReason) {
        let Some(state) = self.0.take() else {
            return;
        };
        state.slot.complete_attempt_exit(&state.attempt, reason);
        state.attempt.node.close();
    }

    pub(crate) fn finish(mut self, reason: ExitReason) {
        self.finalize(reason);
    }
}

impl Drop for AttemptExit {
    fn drop(&mut self) {
        let reason = self
            .0
            .as_ref()
            .map_or(ExitReason::SupervisorDropped, |state| {
                state.drop_reason.clone()
            });
        self.finalize(reason);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl AttemptExit {
        pub(crate) fn inert() -> Self {
            Self(None)
        }
    }

    impl NodeSlot {
        pub(crate) fn new_for_test(node: ManagedNode) -> Arc<Self> {
            Self::new_for_test_with_receipt(node).0
        }

        pub(crate) fn new_for_test_with_receipt(
            node: ManagedNode,
        ) -> (Arc<Self>, LifecycleReceipt) {
            let tracker = TaskTracker::new();
            let slot = Self::empty(&tracker);
            tracker.close();
            assert!(slot.launch(|| (node, ())).is_some());
            (slot, tracker)
        }
    }
}
