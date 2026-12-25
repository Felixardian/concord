use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use arc_swap::ArcSwap;
use concord_common::{Change, Origin};
use concord_group::{Outbounds, SelectError, Staged};
use concord_platform::StringMapFile;
use concord_tunnel::Tunnel;
use tokio::sync::Mutex;

use super::Exclusive;
use super::events::{Changes, Numbering};
use super::proxies::SelectFailure;
use super::selected_file::SelectedFile;
use crate::accepted::Target;
use crate::views::ConfigWarnings;

/// Async lock order: `turn`, `target` and MITM `gate`, `changes`. A task may hold both of the
/// middle two only while it holds `turn`: a replay takes them in the other order.
pub(crate) struct Config {
    pub(crate) turn: Arc<Mutex<Exclusive>>,
    /// What the config in force was accepted as, under a host.
    pub(super) target: Arc<Mutex<Option<Target>>>,
    pub(crate) changes: Changes,
    pub(crate) started_from: StdMutex<Option<(concord_platform::CallerScope, std::path::PathBuf)>>,
    pub(super) selected_file: SelectedFile,
    standalone: AtomicBool,
    warnings: ArcSwap<ConfigWarnings>,
}

pub(super) struct Picked {
    pub outbounds: Arc<Outbounds>,
    pub staged: Staged,
    pub file: Option<Arc<StringMapFile>>,
    pub made: u64,
}

impl Config {
    pub(super) fn new(exclusive: Exclusive, numbering: Numbering) -> Self {
        Self {
            turn: Arc::new(Mutex::new(exclusive)),
            target: Arc::default(),
            changes: Arc::new(Mutex::new(numbering)),
            standalone: AtomicBool::new(false),
            started_from: Default::default(),
            selected_file: Default::default(),
            warnings: ArcSwap::default(),
        }
    }

    pub(super) fn is_standalone(&self) -> bool {
        self.standalone.load(Ordering::Relaxed)
    }

    pub(super) fn set_standalone(&self, standalone: bool) {
        self.standalone.store(standalone, Ordering::Relaxed);
    }

    pub(super) fn warnings(&self) -> Arc<ConfigWarnings> {
        self.warnings.load_full()
    }

    pub(super) fn put_in_force(
        &self,
        warnings: ConfigWarnings,
        picks: Option<Arc<StringMapFile>>,
        outbounds: &Outbounds,
    ) {
        self.warnings.store(Arc::new(warnings));
        self.selected_file.install(picks, outbounds);
    }

    pub(super) async fn clear(&self) {
        *self.target.lock().await = None;
        self.warnings.store(Arc::default());
    }

    /// Holds the target's lock throughout, so no apply replaces it or the groups in between, but
    /// not `turn`, so it is answered while an apply is still applying.
    pub(super) async fn pick(
        &self,
        tunnel: &Tunnel,
        origin: Origin,
        group: &str,
        proxy: &str,
    ) -> Result<Picked, SelectFailure> {
        let mut target = match self.is_standalone() {
            true => None,
            false => Some(self.target.lock().await),
        };
        let runtime = tunnel.runtime().ok_or(SelectError::NoGroup)?;
        let outbounds = runtime.outbounds.clone();
        let prepared = outbounds.prepare_selection(group, proxy)?;
        if let Some(target) = target.as_deref_mut().and_then(Option::as_mut) {
            let mut header = target.header.clone();
            if proxy.is_empty() {
                header.selection.remove(group);
            } else {
                header.selection.insert(group.to_owned(), proxy.to_owned());
            }
            target.commit(header).await?;
        }
        let mut changes = self.changes.lock().await;
        let before = outbounds.selection(group);
        let staged = outbounds.publish_selection(prepared);
        let after = outbounds.selection(group);
        if after != before {
            let group = group.to_string();
            changes.publish(
                origin,
                Change::Selected {
                    group,
                    proxy: after,
                },
            );
        }
        let file = self.selected_file.record(group, proxy);
        Ok(Picked {
            outbounds,
            staged,
            file,
            made: changes.last(),
        })
    }
}
