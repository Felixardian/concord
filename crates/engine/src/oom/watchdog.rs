use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use concord_common::sync::lock;
use concord_common::{CoreOptions, Tasks};
use concord_config::general::General;
use concord_tunnel::{ConnTable, Tunnel};
use tokio_util::sync::CancellationToken;

use super::arbiter::PressureArbiter;
use super::host::{EngineWatchdogHost, release_shared_pools};
use super::sampler::{RunArgs, run_loop};
use super::{ActivePolicy, MemorySource, PlatformMemory, PolicyResolution, WatchdogConfig};
use crate::engine::{Lifecycle, MitmService};
use crate::host::ResourceProfile;

struct Running {
    config: WatchdogConfig,
    stop: CancellationToken,
}

/// What a configuration asks of the watchdog, decided before the commit that installs it.
pub(crate) enum WatchdogPlan {
    Keep,
    Stop,
    Start(WatchdogConfig, ActivePolicy),
}

/// The watchdog changes only under the engine's config lock, and as the engine drops.
pub(crate) struct Memory {
    host: Arc<EngineWatchdogHost>,
    source: Arc<dyn MemorySource>,
    /// The host profile's budget, or the command line's once that is set.
    startup: ArcSwap<CoreOptions>,
    slot: Mutex<Option<Running>>,
}

impl Memory {
    pub(crate) fn for_engine(
        table: Arc<ConnTable>,
        tunnel: Tunnel,
        mitm: Arc<MitmService>,
        tasks: Tasks,
        life: Arc<Lifecycle>,
        resources: &ResourceProfile,
    ) -> Self {
        let host = EngineWatchdogHost {
            table,
            tunnel,
            pressure: Arc::new(PressureArbiter::new(mitm, tasks.clone(), life)),
            tasks,
            release_tailscale: resources
                .tailscale
                .map(|_| concord_mesh::release_tailscale_memory as fn()),
        };
        let memory = Self::new(host, Arc::new(PlatformMemory));
        memory.startup.store(Arc::new(resources.startup_options()));
        memory
    }

    pub(super) fn new(host: EngineWatchdogHost, source: Arc<dyn MemorySource>) -> Self {
        Self {
            host: Arc::new(host),
            source,
            startup: ArcSwap::default(),
            slot: Mutex::new(None),
        }
    }

    pub(crate) fn pressure(&self) -> &Arc<PressureArbiter> {
        &self.host.pressure
    }

    pub(crate) fn set_startup(&self, options: &CoreOptions) {
        self.startup.store(Arc::new(CoreOptions {
            memory_watchdog: options.memory_watchdog,
            memory_limit: options.memory_limit,
            memory_safety_margin: options.memory_safety_margin,
            memory_report_only: options.memory_report_only,
            ..Default::default()
        }));
    }

    pub(crate) fn wanted(
        &self,
        running: bool,
        options: &CoreOptions,
        general: &General,
    ) -> Option<WatchdogConfig> {
        running.then(|| WatchdogConfig::from_sources(options, &self.startup.load(), general))
    }

    pub(crate) fn active_config(&self) -> Option<WatchdogConfig> {
        lock(&self.slot).as_ref().map(|live| live.config)
    }

    /// `None` is a state in which no watchdog runs. One already running the same configuration
    /// is kept without probing again.
    pub(crate) fn prepare(&self, config: Option<WatchdogConfig>) -> WatchdogPlan {
        let Some(config) = config else {
            return WatchdogPlan::Stop;
        };
        if self.active_config() == Some(config) {
            return WatchdogPlan::Keep;
        }
        match ActivePolicy::select(config, || self.source.available_supported()) {
            PolicyResolution::Run(policy) => WatchdogPlan::Start(config, policy),
            PolicyResolution::Disable => WatchdogPlan::Stop,
            PolicyResolution::Unavailable => {
                tracing::warn!(
                    "[OOM] the candidate configuration cannot start the watchdog: available memory \
                     is unreadable or unsupported here (set memory-limit)"
                );
                WatchdogPlan::Stop
            }
        }
    }

    /// Stops what `plan` does not keep and withdraws its pressure.
    pub(crate) fn retire(&self, plan: &WatchdogPlan) {
        if !matches!(plan, WatchdogPlan::Keep) {
            self.stop();
        }
    }

    pub(crate) fn start(&self, plan: WatchdogPlan) {
        if let WatchdogPlan::Start(config, policy) = plan {
            let running = self.spawn(config, policy);
            *lock(&self.slot) = Some(running);
        }
    }

    pub(crate) fn apply(&self, config: Option<WatchdogConfig>) {
        let plan = self.prepare(config);
        self.retire(&plan);
        self.start(plan);
    }

    pub(crate) fn stop(&self) {
        if let Some(live) = lock(&self.slot).take() {
            self.host.pressure.retire_watchdog(&live.stop);
        }
    }

    fn spawn(&self, config: WatchdogConfig, policy: ActivePolicy) -> Running {
        let stop = CancellationToken::new();
        self.host.tasks.spawn_to_end(run_loop(RunArgs {
            host: Arc::clone(&self.host),
            source: Arc::clone(&self.source),
            config,
            policy,
            stop: stop.clone(),
            wake: Arc::clone(self.host.pressure.wake()),
        }));
        Running { config, stop }
    }

    pub(super) fn set_host_level(&self, level: i32) {
        self.host.pressure.set_host_with_actions(level, || {
            release_shared_pools();
            self.host
                .tasks
                .spawn_blocking(concord_platform::release_free_memory);
            self.host.collect_tailscale();
            self.notify_external_pressure();
        });
    }

    pub(super) fn collect_tailscale(&self) {
        self.host.collect_tailscale();
    }

    pub(super) fn notify_external_pressure(&self) {
        if lock(&self.slot).is_some() {
            self.host.pressure.wake().notify_one();
        }
    }
}
