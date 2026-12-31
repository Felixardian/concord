//! Test-only node injection for integration tests in `concord-engine`.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use concord_common::Tasks;
use concord_common::sync::lock;
use concord_platform::Platform;
use concord_tailscale::NodeConfig;

use crate::launch::{Attempt, Launch};
use crate::service::{Mesh, NodeStarter};
use crate::service_start::StartConfig;
use crate::slot::{DirReceipts, GenerationEnv, SlotEvent, StartLease, StartRequest, TailnetSlot};
use crate::tailnet::{Sink, Tailnet};
use crate::testing::TestPlatform;
use crate::tunnel::{Bridge, Start};

pub use crate::probe::{Hold, Point, Probes, Stall, Told};
pub use crate::test_node::{HandoverLog, ReleaseOnDrop, Reply, TestNode, TestState};

/// Opaque startup arguments passed by `Mesh` into a test starter.
pub struct StartArgs(Start, StartConfig);

impl StartArgs {
    pub fn config(&self) -> &NodeConfig {
        &self.1.node
    }

    /// Reads `tcp_concurrent` and `ipv6` as the node's next dial would take them.
    pub fn dial_flags(&self) -> impl Fn() -> (bool, bool) + Send + Sync + 'static {
        let env = self.0.gen_env.env.clone();
        move || {
            let env = env.load();
            (env.tcp_concurrent, env.ipv6)
        }
    }
}

/// Handle to a started node returned from a test starter.
pub struct StartedNode(Arc<Launch>);

/// Controllable `Bridge` handle for stub nodes in `concord-engine` tests.
#[derive(Clone)]
pub struct StubBridge(Arc<Bridge>, Arc<AtomicUsize>);

impl StubBridge {
    pub fn link_changes(&self) -> usize {
        self.1.load(Ordering::SeqCst)
    }

    pub fn runs_on(&self, addrs: &[&str]) {
        self.0.runs_on(addrs);
    }

    pub fn shows(&self, json: &str) {
        self.0.shows(json);
    }

    pub fn ends(&self, why: &str) {
        self.0.ended(why.into());
    }
}

pub type StubDnsHandler = Arc<dyn Fn(&[u8], Reply<Vec<u8>>) + Send + Sync>;

pub type TestNodeStarter = Arc<dyn Fn(StartArgs, Tasks) -> StartedNode + Send + Sync>;

/// Spawns a controllable stub node through the production `Bridge` and `Launch` supervisor.
pub fn spawn_stub(
    start: StartArgs,
    tasks: &Tasks,
    sent_packets: Option<Arc<AtomicUsize>>,
    dns: Option<StubDnsHandler>,
    guard: Box<dyn Send + 'static>,
) -> (StartedNode, StubBridge) {
    let state = Arc::new(TestState::default());
    let changes = state.link_changes.clone();
    let launch = Launch::spawn_with(start.0, tasks, |_| {
        if let Some(sent) = sent_packets {
            *lock(&state.on_send) = Some(Box::new(move |_| {
                sent.fetch_add(1, Ordering::SeqCst);
            }));
        }
        if let Some(handler) = dns {
            *lock(&state.on_dns) = Some(Box::new(move |query, reply| handler(query, reply)));
        }
        TestNode::holding(state, tasks, guard).ready()
    })
    .expect("spawn_stub called on already-revoked attempt");
    let bridge = StubBridge(launch.bridge.clone(), changes);
    (StartedNode(launch), bridge)
}

/// Builds a `Mesh` backed by a test starter.
pub fn mesh_with_starter(
    platform: Arc<dyn Platform>,
    tasks: Tasks,
    starter: TestNodeStarter,
) -> Arc<Mesh> {
    let wrapped: NodeStarter =
        Arc::new(move |start, config, tasks| Some(starter(StartArgs(start, config), tasks).0));
    Mesh::with_starter(platform, tasks, wrapped, None)
}

/// Slot-backed test harness exposing `MeshClaims` via the production `TailnetSlot` / `PublishedView`
/// path (eliminating any parallel `Tailnet` DNS view outside `TailnetSlot`).
pub struct TestSlotClaims {
    platform: Arc<TestPlatform>,
    slot: TailnetSlot,
    generation: u64,
}

impl TestSlotClaims {
    pub fn new() -> Self {
        let tasks = Tasks::current(Default::default(), Default::default());
        let platform = Arc::<TestPlatform>::default();
        let slot = TailnetSlot::for_mesh(
            platform.clone(),
            Tailnet::ephemeral(),
            std::path::PathBuf::new(),
            DirReceipts::default(),
            tasks.clone(),
            tokio::sync::watch::Sender::new(0),
        );
        let (attempt, _node_tasks) = Attempt::new(&tasks);
        let env = crate::testing::test_env();
        let generation = match slot.apply(SlotEvent::Start(StartRequest {
            attempt,
            gen_env: GenerationEnv::new(env, concord_common::SockOpts::default()),
            lease: StartLease::Current,
        })) {
            crate::slot::ApplyResult::Started { generation, .. } => generation,
            other => panic!("unexpected Start result in TestSlotClaims: {other:?}"),
        };
        Self {
            platform,
            slot,
            generation,
        }
    }

    pub fn apply_netmap(&self, json: &str, links: &[(std::net::IpAddr, u8)]) {
        self.platform.join(links);
        let res = self.slot.apply(SlotEvent::Digest {
            generation: self.generation,
            digest: crate::testing::digest(json),
            links,
        });
        assert!(
            matches!(res, crate::slot::ApplyResult::Applied),
            "TestSlotClaims::apply_netmap failed: {res:?}"
        );
    }

    pub fn claims(&self) -> Arc<dyn concord_common::mesh::MeshClaims> {
        Arc::new(self.slot.clone())
    }
}

impl Default for TestSlotClaims {
    fn default() -> Self {
        Self::new()
    }
}
