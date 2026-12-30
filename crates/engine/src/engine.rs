use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use arc_swap::ArcSwap;
use concord_common::mesh::{MeshClaims, MeshControl};
use concord_common::sync::lock;
use concord_common::{
    Address, ClockOffset, CoreOptions, EventSink, Network, Origin, RouteView, Tasks,
};
use concord_config::Profile;
use concord_dns::{QueryError, QueryView};
use concord_group::{Outbounds, SelectionStore};
use concord_net::{LoopbackGuard, Sockets};
use concord_platform::{CallerScope, HomeDir, Platform};
use concord_proxy::BuildCtx;
use concord_rules::geo::GeoStore;
use concord_tls::TrustStore;
use concord_tun::{StackStats, StatsSnapshot};
use concord_tunnel::{ConnTable, RouteMatch, Tunnel, TunnelStatus};
use tokio::sync::watch;
use tokio_util::sync::{CancellationToken, DropGuard};
use tokio_util::task::TaskTracker;

use crate::apply::{self, Applied, BuildEnv, Options};
use crate::error::Failure;
use crate::oom::Memory;
use crate::ops;
use crate::probe::Prober;
use crate::probe_env::TunnelProbes;
use crate::proxy_tasks::ProxyTasks;
use crate::resources::{BoundedGeoOpener, GeoUpdater, Identity, TunnelFetcher};
use crate::route::RouteCounters;
use crate::trust::TrustCache;

mod candidate;
#[cfg(test)]
pub(crate) mod commit_tests;
mod config;
mod connections;
#[cfg(test)]
mod dns_reload_tests;
mod events;
#[cfg(test)]
mod fetch_tests;
#[cfg(test)]
mod idle_tests;
mod install;
mod life;
mod lifecycle;
#[cfg(test)]
mod lifecycle_tests;
mod listeners;
#[cfg(test)]
mod mesh_tests;
mod mitm;
mod peer_ports;
mod providers;
mod proxies;
mod reconcile;
mod resource_ops;
mod resources;
#[cfg(test)]
mod saved_tests;
mod selected_file;
mod setup;
mod source;
mod status;
#[cfg(any(test, feature = "test-support"))]
mod test_support;
#[cfg(test)]
pub(crate) mod tests;
mod tun;
#[cfg(all(test, unix))]
mod tun_tests;
use config::Config;
use listeners::{DnsListen, ListenerSet};
pub(crate) use resources::Resources;
use status::Status;
use tun::TunDevice;
mod update;
mod views;

pub use crate::accepted::{ControllerPatch, GeneralPatch, GeoPatch, SavedController, TunPatch};
pub use peer_ports::PeerAdmission;
pub use providers::ListedProxyProvider;

pub use life::LifeTicket;
pub(crate) use life::{Claim, Lifecycle};
pub(crate) use lifecycle::same_home;
pub use mitm::{
    ConnectionExchanges, FailureReason, FetchFailure, MitmService, ModuleStatus, ResourceState,
    ResourceStatus,
};
pub use providers::Providers;
pub use proxies::SelectFailure;
pub use status::Standing;
pub use update::UpdateRequest;

pub struct EngineConfig {
    pub sink: Arc<dyn EventSink>,
    pub host: crate::HostProfile,
    pub platform: Arc<dyn Platform>,
}

/// Where an apply reads its profile.
pub enum ProfileSource {
    /// The working profile; one that cannot be read or loaded leaves the built-in default.
    Working,
    /// The file [`Engine::set_started_from`] names, else the working profile.
    Started,
    /// A whole profile that replaces the working one once installed. One that is empty or does
    /// not load changes nothing.
    Text(Vec<u8>),
    File(ProfileFile),
    /// A file that is a host's whole profile, inside the home for a core running elevated. One
    /// that does not load leaves the built-in default; one without the digest `sha256` changes
    /// nothing.
    Whole {
        path: String,
        sha256: Option<String>,
    },
    /// The built-in default, for a profile a host could not make; `reason` says why.
    Fallback {
        reason: String,
    },
    /// What the home's saved apply holds, as it was accepted. While the home holds none that
    /// reads, `legacy` runs the working profile with the parameters a host kept for it, and
    /// saves nothing.
    Replay {
        legacy: Option<Legacy>,
    },
}

/// The parameters a host kept for the working profile before its applies were saved, checked
/// only for a replay that runs them.
pub struct Legacy {
    pub selected: BTreeMap<String, String>,
    pub options: CoreOptions,
    /// The TCP and UDP ports of the table tailnet peers may reach, as the host sent them.
    pub tailscale_inbound: (Vec<i64>, Vec<i64>),
    pub controller: crate::accepted::ControllerPatch,
}

/// A profile file read before its apply waited for the config, and the home it was read in.
pub struct ProfileFile {
    pub(crate) bytes: Vec<u8>,
    home: Arc<HomeDir>,
}

#[derive(Debug)]
pub struct Installed {
    pub warnings: Vec<crate::views::WarningView>,
    /// What was picked in the config it replaced, up to where it did.
    pub replaced: Option<concord_common::Picks>,
}

pub struct SetupRequest {
    pub source: ProfileSource,
    pub selected: BTreeMap<String, String>,
    pub options: CoreOptions,
}

/// How a commit a request handed over ended.
pub enum Outcome<'a> {
    Installed {
        general: &'a concord_config::general::General,
        external_ui: Option<&'a concord_net::file_server::ServedDir>,
    },
    /// The commit stopped before it installed anything.
    Failed(&'a Failure),
}

/// Run by the task that commits a config once its outcome is settled: a setup's as soon as the
/// config is in force, while the service handover may still be going on; an update's after its
/// own reconcile. The config guard is still held, so callbacks run in commit order whether or
/// not their request still waits. It may change its caller's own state and make synchronous
/// engine calls; an engine method that waits for the config guard never returns.
pub type OnCommitted = Box<dyn FnOnce(Outcome<'_>) + Send>;

/// What a host sets on whichever runtime is in force. The lock is held while a value is
/// written there and while a committed config's runtime is installed, so that one misses no
/// change.
#[derive(Default)]
struct RuntimeSettings {
    system_dns: Option<Vec<SocketAddr>>,
    /// True while the external controller is configured; gates per-rule stats allocation.
    rule_stats: bool,
}

/// What only the holder of the config guard reaches.
pub(crate) struct Exclusive {
    applied: Option<Applied>,
    dns: DnsListen,
    listeners: ListenerSet,
    tun: TunDevice,
}

pub struct Engine {
    status: Arc<Status>,
    route: Arc<RouteCounters>,
    pub(crate) env: BuildEnv,
    pub(crate) resources: Resources,
    pub(crate) table: Arc<ConnTable>,
    pub(crate) config: Config,
    tun_stats: watch::Receiver<Option<Arc<StackStats>>>,
    runtime_settings: StdMutex<RuntimeSettings>,
    dns_update_seq: AtomicU64,
    pub(crate) mitm: Arc<MitmService>,
    pub(super) life: Arc<Lifecycle>,
    pub(crate) memory: Memory,
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) pause_after_setup_read_before_prepare: StdMutex<
        Option<(
            tokio::sync::oneshot::Sender<()>,
            tokio::sync::oneshot::Receiver<()>,
        )>,
    >,
    /// The engine's own tasks on its tracker, which only the end of the work they do stops.
    pub(crate) own: Tasks,
    prober: Prober,
    /// Every background task the engine starts; shutdown ends them and waits, so nothing
    /// outlives the engine.
    tasks: TaskTracker,
    usage: Arc<crate::usage::UsageStore>,
}

pub(crate) const NOT_INITIALIZED: &str = "not initialized";

/// Past this, shutdown reports the tasks still running and returns rather than hang on one.
pub(crate) const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

impl Engine {
    /// Call inside the runtime that should carry the flows.
    pub fn new(config: EngineConfig) -> Arc<Self> {
        let tcp_buffers = config.host.resources.tcp_buffers;
        Self::build_with(config, None, |platform, tasks| {
            concord_mesh::Mesh::new(platform, tasks, tcp_buffers)
        })
    }

    /// The device's mesh controller for `mesh.*` status, watch, and runtime controls.
    /// Always available: reports `Stopped` when `mesh.tailscale` is not enabled.
    pub fn mesh_control(&self) -> Arc<dyn MeshControl> {
        self.env.mesh.clone()
    }

    pub(crate) fn build_with(
        config: EngineConfig,
        mesh: Option<Arc<dyn MeshClaims>>,
        make_mesh: impl FnOnce(Arc<dyn Platform>, Tasks) -> Arc<concord_mesh::Mesh>,
    ) -> Arc<Self> {
        let events = config.sink;
        let life = Arc::<Lifecycle>::default();
        let route = Arc::new(RouteCounters::new(events.clone(), life.clone()));
        let loopback_guard = LoopbackGuard::new(config.host.loopback_guard);
        let loopback = config.host.loopback_guard.then(|| loopback_guard.clone());
        let sockets = Sockets::new(config.platform.clone());
        let sockets = Arc::new(sockets.with_udp_buffer(config.host.resources.udp_socket_buffer));
        let tasks = TaskTracker::new();
        let own = Tasks::current(tasks.clone(), CancellationToken::new());
        let table = ConnTable::new(events.clone(), own.clone());
        let udp_flows = config.host.resources.udp_flows;
        let tunnel = Tunnel::with_udp_flows(table.clone(), loopback_guard, own.clone(), udp_flows);
        let options = Arc::new(ArcSwap::from_pointee(CoreOptions::default()));
        let fetcher = Arc::new(TunnelFetcher {
            tunnel: tunnel.clone(),
            options: options.clone(),
            identity: ArcSwap::from_pointee(Identity {
                user_agent: "clash.meta".to_string(),
                trust: TrustStore::from_parts(Vec::new(), &[], Vec::new()),
            }),
        });
        let geo_store = Arc::new(GeoStore::new(".").with_opener(BoundedGeoOpener::direct()));
        let proxy_tasks = Arc::new(ProxyTasks::new(own.clone()));
        let prober = Prober::new(Arc::new(TunnelProbes {
            tunnel: tunnel.clone(),
            tasks: proxy_tasks.clone(),
            route: route.clone(),
            fetcher: fetcher.clone(),
        }));
        let clock = Arc::new(ClockOffset::default());
        let ordered_events = events::OrderedEvents::new(events.clone(), own.clone());
        let mitm = Arc::new(MitmService::new(
            table.clone(),
            fetcher.clone(),
            ordered_events.clone(),
        ));
        let numbering = events::Numbering::new(ordered_events);
        let memory = Memory::for_engine(
            table.clone(),
            tunnel.clone(),
            mitm.clone(),
            own.clone(),
            life.clone(),
            &config.host.resources,
        );
        let trust = TrustCache::new(clock.clone());
        let geo = GeoUpdater::new(geo_store, events.clone(), route.clone(), tasks.clone());
        let resources = Resources::new(geo, fetcher);
        let env = BuildEnv {
            mesh: make_mesh(config.platform.clone(), own.clone()),
            platform: config.platform.clone(),
            sockets,
            loopback,
            peer_handler: Arc::new(tunnel.clone()),
            tunnel,
            route: route.clone(),
            options: Arc::new(Options::new(options)),
            trust,
            clock,
            events,
            dns_endpoint: Default::default(),
            fake_ip_store: Arc::default(),
            smart_store: Arc::default(),
            host: config.host,
            proxy_tasks,
            scripts: Arc::default(),
            test_mesh: mesh,
            network: Arc::new(arc_swap::ArcSwapOption::empty()),
        };
        let status = Status::new(life.clone(), env.mesh.clone());
        let endpoint = env.dns_endpoint.clone();
        let dns = DnsListen::new(endpoint, status.clone(), own.clone());
        let listeners = ListenerSet::new(config.platform, status.clone(), own.clone());
        let tun = TunDevice::new(status.clone(), own.clone());
        let tun_stats = tun.watch_stats();
        let exclusive = Exclusive {
            applied: None,
            dns,
            listeners,
            tun,
        };
        Arc::new(Engine {
            status,
            route,
            env,
            resources,
            table: table.clone(),
            tun_stats,
            config: Config::new(exclusive, numbering),
            runtime_settings: StdMutex::default(),
            dns_update_seq: AtomicU64::new(0),
            mitm,
            life,
            memory,
            #[cfg(any(test, feature = "test-support"))]
            pause_after_setup_read_before_prepare: StdMutex::new(None),
            own,
            prober,
            tasks,
            usage: Default::default(),
        })
    }

    /// Reads a regular file inside the home directory for
    /// [`ProfileSource::File`]. The apply waits for no file under the config guard, and refuses
    /// the file if the home has changed since.
    pub async fn read_profile_file(&self, path: String) -> Result<ProfileFile, Failure> {
        let (home, bytes) = self
            .read_in_home(move |home| {
                let read = home
                    .confine(&path)
                    .and_then(|at| home.read_bounded(&at, ops::PROFILE_FILE_LIMIT));
                read.map_err(|source| Failure::Open { path, source })
            })
            .await?;
        Ok(ProfileFile {
            bytes: bytes?,
            home,
        })
    }

    /// What `read` returns, and the home that was in force when it was asked.
    pub(crate) async fn read_in_home<T: Send + 'static>(
        &self,
        read: impl FnOnce(&HomeDir) -> T + Send + 'static,
    ) -> Result<(Arc<HomeDir>, T), Failure> {
        let home = self.home().ok_or_else(|| Failure::core(NOT_INITIALIZED))?;
        let reader = home.clone();
        let read = self
            .env
            .proxy_tasks
            .tasks()
            .spawn_blocking_independent(move || read(&reader))
            .await
            .map_err(|err| Failure::core(err.to_string()))?;
        Ok((home, read))
    }

    /// The file a reload that names none reads again; without one it reads the working profile.
    pub fn set_started_from(&self, file: Option<(CallerScope, PathBuf)>) {
        *lock(&self.config.started_from) = file;
    }

    /// Before the core has a home, nodes are only parsed: the files they name are relative to it.
    pub async fn validate_proxies(
        &self,
        proxies: Vec<concord_config::Map>,
    ) -> Result<Vec<crate::ValidationIssue>, Failure> {
        let ctx = self.home().map(|home| {
            let trust = TrustStore::from_parts(Vec::new(), &[], Vec::new());
            BuildCtx::new(trust, self.env.proxy_tasks.tasks()).with_home(home)
        });
        ops::blocking(move || ops::validate_proxies(&proxies, ctx.as_ref())).await
    }

    /// The context a profile this engine applies is loaded in.
    pub fn load_context(&self) -> crate::ops::LoadContext {
        crate::ops::LoadContext {
            home: self.home(),
            platform: self.env.host.platform,
            mitm: self.env.host.resources.mitm,
        }
    }

    fn runtime(&self) -> Option<Arc<concord_tunnel::Runtime>> {
        self.env.tunnel.runtime()
    }

    pub(crate) fn outbounds(&self) -> Option<Arc<Outbounds>> {
        self.runtime().map(|runtime| runtime.outbounds.clone())
    }

    pub fn mitm(&self) -> &MitmService {
        &self.mitm
    }
    pub fn is_initialized(&self) -> bool {
        self.life.is_initialized()
    }

    /// Whether a config, the one applied or the fallback for one rejected, is in force.
    pub fn is_configured(&self) -> bool {
        self.status.is_configured()
    }

    fn set_applied(&self, state: &mut Option<Applied>, applied: Option<Applied>) {
        *state = applied;
        self.status.set_configured(state.is_some());
    }

    fn tun_stats(&self) -> Option<StatsSnapshot> {
        self.tun_stats.borrow().as_ref().map(|s| s.snapshot())
    }

    pub fn sdk_version(&self) -> i32 {
        self.life.sdk()
    }

    /// The first download a config needs goes through the tunnel, so there must be
    /// a route before the first config is in force.
    async fn ensure_bootstrap(&self, home: &Arc<HomeDir>) -> Result<(), Failure> {
        if self.runtime().is_some() {
            return Ok(());
        }
        let built = apply::build(
            &self.env,
            &self.resources,
            None,
            home,
            Profile::rejected_empty(),
            &Arc::new(SelectionStore::new()),
            &CoreOptions::default(),
        )
        .await
        .map_err(|err| Failure::core(err.to_string()))?;
        built.globals.put_in_force(&self.env, &self.resources);
        self.install_runtime(&built.runtime);
        self.env.tunnel.set_status(TunnelStatus::Inner);
        Ok(())
    }

    /// Waits for the first apply only until that has put the built-in empty config's route in
    /// place; a download made while the apply goes on takes that route.
    async fn ensure_own_route(&self) -> Result<(), Failure> {
        if self.runtime().is_some() {
            return Ok(());
        }
        let _state = self.config.turn.lock().await;
        let home = self.home().ok_or_else(|| Failure::core(NOT_INITIALIZED))?;
        self.ensure_bootstrap(&home).await
    }

    /// Where work the host starts for the engine runs, such as a delay run; shutdown stops it.
    pub fn tasks(&self) -> Tasks {
        self.env.proxy_tasks.tasks()
    }

    pub fn is_running(&self) -> bool {
        self.life.is_running()
    }

    /// `handleUpdateDns`: the newest value wins however the tasks interleave, and a config
    /// installed meanwhile starts with it.
    pub fn update_system_dns(self: &Arc<Self>, value: String) {
        let seq = self.dns_update_seq.fetch_add(1, Ordering::SeqCst) + 1;
        let engine = self.clone();
        let servers: Vec<SocketAddr> = value
            .split(',')
            .filter(|server| !server.is_empty())
            .filter_map(|server| {
                let parsed = server.parse().ok();
                if parsed.is_none() {
                    tracing::warn!("[DNS] updateDns: invalid address {server}");
                }
                parsed
            })
            .collect();
        // Here and not in the task: the network change this comes with tells networks apart by it.
        let addresses = servers.iter().map(SocketAddr::ip).collect();
        self.env.smart_store.set_dns(addresses);
        let update = async move {
            let mut held = lock(&engine.runtime_settings);
            if engine.dns_update_seq.load(Ordering::SeqCst) != seq {
                return;
            }
            tracing::info!("[DNS] updateDns {value}");
            held.system_dns = Some(servers.clone());
            if let Some(runtime) = engine.runtime() {
                runtime.dns.set_system_servers(servers);
            }
        };
        self.own.spawn_to_end(update);
    }

    /// Holds back the outcome of the first load of every provider the next
    /// apply makes until the guard drops, so a host that answers its own caller
    /// after the apply hears of a provider only once it knows of it.
    pub fn hold_first_loads(&self) -> DropGuard {
        self.resources.hold_first_loads()
    }

    /// Whether the profile's `external-controller` and `secret` count, as they do when the core
    /// runs on its own; a host sets them through `config.patch`.
    pub fn set_profile_controller(&self, owned: bool) {
        self.config.set_standalone(owned);
    }

    pub async fn dns_query(&self, name: &str, qtype: &str) -> Result<QueryView, Failure> {
        let runtime = self
            .runtime()
            .ok_or_else(|| Failure::core("config is not applied"))?;
        runtime
            .dns
            .query(name, qtype)
            .await
            .map_err(|err| match err {
                QueryError::Exchange(err) => Failure::Io(err),
                other => Failure::InvalidQuery(other),
            })
    }

    pub async fn match_route(
        &self,
        target: Address,
        network: Network,
    ) -> Result<RouteMatch, Failure> {
        let found = self.env.tunnel.match_route(target, network).await;
        found.map_err(Failure::Io)
    }

    pub fn flush_fake_ip(&self) {
        if let Some(runtime) = self.runtime() {
            runtime.dns.flush_fake_ip();
        }
    }

    pub fn providers(&self) -> Providers<'_> {
        Providers { engine: self }
    }

    pub fn reset_resolver_connections(&self) {
        if let Some(runtime) = self.runtime() {
            runtime.dns.reset_connections();
        }
    }

    pub fn clear_dns_cache(&self) {
        if let Some(runtime) = self.runtime() {
            runtime.dns.clear_cache();
        }
    }

    /// A DNS connection opened over the network the device left may stay open and never answer,
    /// so the upstream connections go with the cached answers.
    pub fn network_changed(&self) {
        self.forget_network();
        if let Some(outbounds) = self.outbounds() {
            outbounds.network_changed(self.network_name().as_deref());
        }
        self.resources.retry_first_loads();
    }

    fn forget_network(&self) {
        self.env.platform.network_changed();
        self.reset_resolver_connections();
        self.clear_dns_cache();
        self.mitm.network_changed();
    }

    fn network_name(&self) -> Option<String> {
        let gateway = self.env.platform.gateway();
        let gateway = gateway.map(|(router, _)| router);
        self.env.smart_store.network(gateway)
    }

    /// Takes effect with the network update it comes with.
    pub fn set_gateway(&self, gateway: Option<Ipv4Addr>) {
        self.env.platform.set_gateway(gateway);
    }

    pub fn network_updated(&self, interface_changed: bool, link_changed: bool) {
        if interface_changed {
            return self.reset_network();
        }
        self.network_changed();
        if link_changed && let Some(outbounds) = self.outbounds() {
            outbounds.link_changed();
        }
    }

    /// For a device about to sleep, whose radio their keepalives would wake.
    pub fn close_idle(&self) {
        if let Some(outbounds) = self.outbounds() {
            outbounds.close_idle();
        }
    }

    /// `handleResetNetwork`: connections over a network the device has left would
    /// hang until TCP gives up on them, the probes among them, so the epoch moves.
    pub fn reset_network(&self) {
        self.close_all_connections();
        self.forget_network();
        if let Some(outbounds) = self.outbounds() {
            outbounds.reset_network(self.network_name().as_deref());
        }
        self.resources.retry_first_loads();
        self.route.reset();
    }

    pub fn route_watch_handle(&self) -> crate::RouteWatch {
        self.route.watch_handle()
    }

    pub fn watch_route(&self, watched: bool) -> RouteView {
        self.route.watch(watched)
    }
}
