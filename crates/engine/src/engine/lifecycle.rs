use std::path::Path;
use std::sync::Arc;

use concord_platform::HomeDir;
use concord_tunnel::TunnelStatus;
use tokio::sync::watch;

use super::life::{Claim, Teardown};
use super::mitm::HostSettings;
use super::{Engine, SHUTDOWN_GRACE, Standing};
use crate::error::Failure;

impl Engine {
    fn home_for(&self, home_dir: &str) -> HomeDir {
        #[cfg(windows)]
        if self.config.is_standalone() {
            return HomeDir::unprivileged(home_dir);
        }
        HomeDir::new(home_dir)
    }

    /// Initializes (or switches) the engine's home directory, once the config commit in
    /// progress, if any, has finished. A caller that goes away before then leaves the home as it
    /// was.
    ///
    /// Requires the engine's Tokio runtime to stay alive until initialization finishes; runtime
    /// shutdown mid-switch is a process-exit path and surfaces as an `init switch task aborted`
    /// error without guaranteeing restoration of the previous active home.
    pub async fn init_async(
        self: &Arc<Self>,
        home_dir: &str,
        sdk_version: i32,
    ) -> Result<(), Failure> {
        self.init_with_home(self.home_for(home_dir), sdk_version)
            .await
    }

    /// `init_async` for a home whose access policy the caller chose.
    pub async fn init_with_home(
        self: &Arc<Self>,
        home: HomeDir,
        sdk_version: i32,
    ) -> Result<(), Failure> {
        self.life.reopen_once_ended().await?;
        let state = self.config.turn.clone().lock_owned().await;
        self.life.reopen_queued()?;
        let engine = Arc::clone(self);
        self.own
            .spawn_independent(async move {
                let switched = engine.run_init_switch(home, sdk_version).await;
                engine.publish_standing();
                drop(state);
                switched
            })
            .await
            .map_err(|_| Failure::core("init switch task aborted"))?
    }

    async fn run_init_switch(&self, mut home: HomeDir, sdk: i32) -> Result<(), Failure> {
        home.validate_root()?;
        let home = match self.home() {
            Some(current) if same_directory(current.root(), home.root()) => {
                if !current.same_access(&home) {
                    return Err(Failure::core(
                        "cannot re-initialize same home directory with a different access policy",
                    ));
                }
                current
            }
            _ => {
                let home = Arc::new(home);
                let options = self.env.options.current.load_full();
                let settings = HostSettings {
                    running: self.is_running(),
                    capture: options.mitm_capture,
                    trusted_ca: options.mitm_trusted_ca.clone(),
                };
                self.mitm
                    .start(
                        &home,
                        &self.env.tunnel,
                        self.env.proxy_tasks.tasks(),
                        self.memory.pressure(),
                        &self.env.host.resources,
                        settings,
                    )
                    .await;
                if let Some(hooks) = self.mitm.script_hooks() {
                    self.env.scripts.set(hooks);
                }
                self.config.selected_file.close().await;
                home
            }
        };
        // Before the first init this engine has no TUN, and later ones remove their own rules.
        if !self.is_initialized() {
            concord_tun::remove_stale_redirect().await;
        }
        self.resources.open(&home);
        home.reclaim();
        self.life.initialized(home, sdk);
        Ok(())
    }

    pub(super) fn set_running(&self, running: bool) {
        self.life.set_running(running);
        self.mitm.set_running(running);
    }

    /// Changes when what [`Engine::read_standing`] reads may have.
    pub fn standing(&self) -> watch::Receiver<()> {
        self.status.subscribe()
    }

    pub fn read_standing(&self) -> Standing {
        self.status.read()
    }

    pub(super) fn publish_standing(&self) {
        self.status.publish();
    }

    /// Ends the lifetime from the first poll: its tickets are refused and its pressure is
    /// cleared there. The teardown runs on a task of its own, so a caller that stops waiting,
    /// such as one bounded by a timeout at exit, leaves it to finish.
    pub async fn shutdown(self: &Arc<Self>) {
        match self.memory.pressure().seal() {
            None => {}
            Some(Claim::Ours(teardown)) => {
                let engine = Arc::clone(self);
                let task = self
                    .own
                    .spawn_independent(async move { engine.teardown(teardown).await });
                if let Err(err) = task.await {
                    tracing::error!("[Engine] shutdown ended before its teardown finished: {err}");
                }
            }
            Some(Claim::Theirs) => {
                let owed = self.life.left_owed().await;
                if owed {
                    tracing::error!("[Engine] the teardown this shutdown joined is still owed");
                }
            }
        }
        self.publish_standing();
    }

    pub(super) async fn teardown(&self, teardown: Teardown) {
        let mut state = self.config.turn.lock().await;
        // Rebound to drop before the lock does: an unfinished teardown is owed before an init
        // can take the config.
        let teardown = teardown;
        self.memory.stop();
        self.env.mesh.halt();
        self.set_running(false);
        self.mitm.shutdown().await;
        self.route.watch(false);
        state.listeners.stop().await;
        state.tun.close().await;
        state.dns.stop().await;
        self.env.mesh.drained().await;
        self.resources.close();
        if let Some(applied) = &state.applied {
            applied.stop.cancel();
        }
        self.set_applied(&mut state.applied, None);
        self.config.clear().await;
        self.env.proxy_tasks.stop();
        self.table.close_all();
        self.env.tunnel.set_status(TunnelStatus::Suspended);
        {
            let _changes = self.config.changes.lock().await;
            self.env.tunnel.clear();
        }
        self.config.selected_file.close().await;
        self.tasks.close();
        if tokio::time::timeout(SHUTDOWN_GRACE, self.tasks.wait())
            .await
            .is_err()
        {
            tracing::warn!(
                "[Engine] {} background tasks still running {SHUTDOWN_GRACE:?} into shutdown",
                self.tasks.len()
            );
        }
        self.tasks.reopen();
        teardown.finish();
        self.publish_standing();
    }
}

pub(crate) fn same_home(a: &HomeDir, b: &HomeDir) -> bool {
    same_directory(a.root(), b.root()) && a.same_access(b)
}

/// However each is spelled: a second store on a directory would sweep the files of the first.
fn same_directory(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    let identity = |dir: &Path| {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(dir).map(|meta| (meta.dev(), meta.ino()))
    };
    #[cfg(not(unix))]
    let identity = |dir: &Path| std::fs::canonicalize(dir);
    a == b || matches!((identity(a), identity(b)), (Ok(a), Ok(b)) if a == b)
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::same_directory;

    #[test]
    fn a_directory_is_known_by_its_identity_whatever_its_path() {
        // Not under `TMPDIR`, which may already be spelled through the firmlink.
        let dir = tempfile::tempdir_in("/private/tmp").unwrap();
        let canonical = std::fs::canonicalize(dir.path()).unwrap();
        let mut firmlink = std::ffi::OsString::from("/System/Volumes/Data");
        firmlink.push(&canonical);
        let firmlink = std::path::PathBuf::from(firmlink);
        assert_ne!(std::fs::canonicalize(&firmlink).unwrap(), canonical);
        assert!(same_directory(&canonical, &firmlink));
        assert!(!same_directory(&canonical, &canonical.join("new")));
    }
}
