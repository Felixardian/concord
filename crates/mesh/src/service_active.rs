//! The active slot read through `Mesh`; a core reads the slot of the generation it staged.

use std::sync::Arc;

use concord_common::sync::lock;

use super::Mesh;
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
}
