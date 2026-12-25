use std::io;
use std::path::Path;
use std::sync::Arc;

use concord_common::mesh::MeshClaims;
use concord_config::mesh::TailscaleMesh;

use super::{CurrentState, Mesh};
use crate::probe::Point;
use crate::remembered::{PendingDirStage, StateFile, SuffixBacking, SuffixStore, read_state_file};
use crate::service_start::{Staged, StagedToken};
use crate::slot::{StagedGuard, TailnetSlot};
use crate::slot_view::{NodeIdentity, canonical_dir_key};
use crate::tailnet::Tailnet;

impl Mesh {
    fn bind_candidate_locked(
        &self,
        current: &CurrentState,
        canonical_dir: &Path,
        identity: &NodeIdentity,
        make_store: impl FnOnce() -> Arc<SuffixStore>,
    ) -> (u64, TailnetSlot, Arc<StagedGuard>) {
        let epoch = current.epoch;
        let matching = current
            .spec
            .as_ref()
            .filter(|cur| cur.identity() == identity)
            .and_then(|cur| {
                cur.slot()
                    .stage_lease_if_healthy()
                    .map(|guard| (cur.slot().clone(), guard))
            });
        let (slot, guard) = matching.unwrap_or_else(|| {
            let tailnet = Tailnet::from_store(make_store());
            let slot = TailnetSlot::for_mesh(
                tailnet,
                canonical_dir.to_path_buf(),
                self.inner.receipts.clone(),
                self.tasks.clone(),
                self.inner.changes.clone(),
            );
            let guard = slot.stage_lease();
            (slot, guard)
        });
        (epoch, slot, guard)
    }

    async fn stage_persistent(
        &self,
        canonical_dir: &Path,
        identity: &NodeIdentity,
        file: Arc<dyn StateFile>,
    ) -> (u64, TailnetSlot, Arc<StagedGuard>) {
        loop {
            let pending = {
                let mut current = self.lock_current();
                match current.dirs.begin_stage(canonical_dir) {
                    Ok(store) => {
                        return self.bind_candidate_locked(
                            &current,
                            canonical_dir,
                            identity,
                            || store,
                        );
                    }
                    Err(pending) => pending,
                }
            };
            match pending {
                PendingDirStage::WaitDraining { ver, mut rx } => {
                    let _ = rx.wait_for(|idle| *idle).await;
                    self.probes().pause(Point::WritesEnded).await;
                    self.lock_current().dirs.settle_draining(canonical_dir, ver);
                }
                PendingDirStage::LoadDisk { ver } => {
                    let loaded = read_state_file(&*file);
                    self.probes().pause(Point::StateRead).await;
                    let mut current = self.lock_current();
                    if let Some(store) = current.dirs.publish_loaded(
                        canonical_dir,
                        ver,
                        file.clone(),
                        loaded,
                        self.probes().clone(),
                    ) {
                        return self.bind_candidate_locked(
                            &current,
                            canonical_dir,
                            identity,
                            || store,
                        );
                    }
                }
            }
        }
    }

    /// Side-effect-free candidate staging: never stops or awaits the active
    /// node. Storage backing is fixed once at entry: `Ephemeral` always builds a private fileless
    /// store and never touches `dirs`; `Persistent` binds via the versioned directory protocol.
    pub async fn stage(
        self: &Arc<Self>,
        config: &TailscaleMesh,
        state_dir: &Path,
        custom_root_cas: &[Vec<u8>],
        remembered: Option<Arc<dyn StateFile>>,
    ) -> io::Result<Staged> {
        let canonical_dir = canonical_dir_key(state_dir);
        let identity = NodeIdentity::new(config, &canonical_dir, custom_root_cas);
        let backing = match (config.ephemeral, remembered) {
            (true, _) => SuffixBacking::Ephemeral,
            (false, Some(file)) => SuffixBacking::Persistent(file),
            (false, None) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "persistent tailscale mesh staging requires a suffix state file",
                ));
            }
        };
        let (epoch, slot, guard) = match backing {
            SuffixBacking::Ephemeral => {
                let current = self.lock_current();
                self.bind_candidate_locked(
                    &current,
                    &canonical_dir,
                    &identity,
                    SuffixStore::ephemeral,
                )
            }
            SuffixBacking::Persistent(file) => {
                self.stage_persistent(&canonical_dir, &identity, file).await
            }
        };
        let claims: Arc<dyn MeshClaims> = Arc::new(slot.clone());
        let outbound = self.outbound_for(slot.clone(), &identity.config);
        Ok(Staged {
            token: StagedToken {
                owner_id: self.inner.id,
                epoch,
                identity,
                state_dir: state_dir.to_path_buf(),
                slot,
                guard,
            },
            claims,
            outbound,
        })
    }
}
