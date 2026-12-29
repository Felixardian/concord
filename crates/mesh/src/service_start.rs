use std::path::{Path, PathBuf};
use std::sync::Arc;

use concord_common::mesh::{MeshClaims, TAILSCALE};
use concord_common::{DialEnv, Outbound, SockOpts, Tasks};
use concord_config::mesh::TailscaleMesh;
use concord_net::Sockets;
use concord_platform::{HomeDir, Platform};
use concord_tailscale::NodeConfig;
use concord_tls::TrustStore;

use crate::launch::{Attempt, AttemptExit, Launch};
use crate::service::NodeStarter;
use crate::slot::{DirReceipts, ExitReason, GenerationEnv, SlotEvent, StagedGuard, TailnetSlot};
use crate::slot_view::{AdmitResult, NodeIdentity};
use crate::tailnet::{self, NodeEnv};
use crate::tunnel::Start;

/// Opaque capability token binding a staged candidate to its owning `Mesh` controller, epoch,
/// pre-computed identity, pre-canonicalized directory, startup payload, `TailnetSlot`, and RAII
/// stage lease. Cannot be constructed or reassembled with a mismatched config outside `Mesh::stage`.
#[derive(Clone)]
pub struct StagedToken {
    pub(crate) owner_id: u64,
    pub(crate) epoch: u64,
    pub(crate) identity: NodeIdentity,
    pub(crate) state_dir: PathBuf,
    pub(crate) slot: TailnetSlot,
    pub(crate) guard: Arc<StagedGuard>,
}

impl StagedToken {
    /// Original (un-canonicalized) state directory path for `HomeDir::create_dir_all`.
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    /// Binds runtime dial environment and socket options to this prepared staged candidate.
    pub fn into_spec(self, env: DialEnv, sock_opts: SockOpts, host: NodeHost) -> TailscaleSpec {
        TailscaleSpec {
            token: self,
            env,
            sock_opts,
            host,
        }
    }
}

/// What a node takes from the host beside its dial environment.
#[derive(Clone)]
pub struct NodeHost {
    pub home: Arc<HomeDir>,
    pub trust: Arc<TrustStore>,
    pub sockets: Arc<Sockets>,
}

pub(crate) struct StartConfig {
    pub(crate) node: NodeConfig,
    pub(crate) env: NodeEnv,
}

impl StartConfig {
    fn new(spec: &TailscaleSpec, gen_env: GenerationEnv) -> Self {
        let NodeHost {
            home,
            trust,
            sockets,
        } = spec.host.clone();
        Self {
            node: tailnet::node_config(spec.mesh_config(), spec.state_dir(), home),
            env: NodeEnv::new(spec.via_proxy(), gen_env, trust, sockets),
        }
    }
}

/// Staged handles for one profile, bound to one controller-owned `StagedToken`.
pub struct Staged {
    pub token: StagedToken,
    pub claims: Arc<dyn MeshClaims>,
    pub outbound: Arc<dyn Outbound>,
}

/// Complete prepared Tailscale startup specification produced exclusively from `StagedToken::into_spec`.
#[derive(Clone)]
pub struct TailscaleSpec {
    pub(crate) token: StagedToken,
    pub(crate) env: DialEnv,
    pub(crate) sock_opts: SockOpts,
    pub(crate) host: NodeHost,
}

impl TailscaleSpec {
    pub(crate) fn identity(&self) -> &NodeIdentity {
        &self.token.identity
    }

    pub(crate) fn slot(&self) -> &TailnetSlot {
        &self.token.slot
    }

    pub(crate) fn mesh_config(&self) -> &TailscaleMesh {
        &self.token.identity.config
    }

    pub(crate) fn state_dir(&self) -> &Path {
        &self.token.state_dir
    }

    pub(crate) fn canonical_dir(&self) -> &Path {
        &self.token.identity.dir
    }

    pub(crate) fn via_proxy(&self) -> Option<Arc<str>> {
        let via = &self.mesh_config().dialer_proxy;
        (!via.is_empty()).then(|| Arc::from(via.as_str()))
    }

    pub(crate) fn same_slot(&self, other: &TailscaleSpec) -> bool {
        self.token.slot.same_slot(&other.token.slot)
    }

    pub(crate) fn lease_flag(&self) -> &std::sync::atomic::AtomicBool {
        self.token.guard.active_flag()
    }

    pub(crate) fn disarm_stage(&self) {
        self.token.guard.disarm();
    }
}

/// What an admitted plan did. The plan holds the commit right, so its goal is never stale.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Committed {
    Applied,
    /// The goal is in force but its slot refused the transition; `Mesh::error` reports why
    /// until a later start clears it.
    AppliedWithFault(&'static str),
}

pub(crate) struct StartTask {
    pub(crate) attempt: Attempt,
    pub(crate) spec: TailscaleSpec,
    pub(crate) gen_env: GenerationEnv,
    pub(crate) exit: AttemptExit,
    pub(crate) canonical_dir: PathBuf,
    pub(crate) platform: Arc<dyn Platform>,
    pub(crate) node_tasks: Tasks,
    pub(crate) starter: NodeStarter,
    pub(crate) receipts: DirReceipts,
}

pub(crate) async fn run_start(task: StartTask) {
    let admitted = task
        .receipts
        .admit(&task.canonical_dir, &task.attempt.stop)
        .await;
    match admitted {
        AdmitResult::Ready => {}
        AdmitResult::Cancelled => return,
        AdmitResult::StopTimedOut => {
            tracing::error!(
                "[Tailscale] start aborted: previous node stop timed out for {}",
                task.canonical_dir.display()
            );
            task.exit.finish(ExitReason::StopTimedOut);
            return;
        }
    }
    let config = StartConfig::new(&task.spec, task.gen_env.clone());
    let start = Start {
        name: Arc::from(TAILSCALE),
        gen_env: task.gen_env,
        slot: task.spec.slot().clone(),
        attempt: task.attempt.clone(),
        exit: task.exit,
        platform: task.platform,
    };
    if let Some(launch) = (task.starter)(start, config, task.node_tasks) {
        let _ = task.spec.slot().apply(SlotEvent::RegisterLaunch {
            id: task.attempt.id,
            generation: task.attempt.generation,
            launch,
        });
    }
}

pub(crate) fn tailnet_starter() -> NodeStarter {
    Arc::new(|start, config, tasks| Launch::spawn(start, config, &tasks))
}
