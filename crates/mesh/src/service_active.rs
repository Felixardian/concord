//! The active slot read through `Mesh`; a core reads the slot of the generation it staged.

use std::sync::Arc;

use concord_common::sync::lock;

use super::Mesh;
use crate::probe::{Point, Probes};
use crate::tailnet::Snapshot;

impl Mesh {
    pub fn link_changed(&self) {
        self.inner.active.load().link_changed(&*self.platform);
    }

    pub fn snapshot(&self) -> Arc<Snapshot> {
        self.inner.active.load().snapshot()
    }

    pub fn configured(&self) -> bool {
        lock(&self.inner.current).spec.is_some()
    }

    pub fn running(&self) -> bool {
        self.inner.active.load().is_running()
    }

    pub async fn wait_for_settled_waiters(&self, target: usize) {
        self.inner
            .active
            .load_full()
            .probes()
            .reached(Point::NameWaits, target)
            .await;
    }

    pub fn stage_probes(&self) -> &Probes {
        self.probes()
    }

    pub fn active_starting_receipt(&self) -> Option<tokio_util::task::TaskTracker> {
        self.inner.active.load().starting_receipt()
    }
}
