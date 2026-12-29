use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use concord_common::mesh::{CONTROL_TIMEOUT, MeshPing};
use concord_common::{BoxStream, Tasks};
use concord_proxy::stack::{DirectRx, RxReturn};
use concord_tailscale::{IdentityEpoch, Traffic};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use super::probe::Point;
use super::service_start::StartConfig;
use super::slot::{ExitReason, SlotEvent, TunnelUpdate};
use super::tailnet::{NodeEnv, TailnetNode, Wanted};
#[cfg(any(test, feature = "test-support"))]
use super::test_node::TestNode;
use super::tunnel::{Bridge, Start, Tunnel, VersionedTarget};
pub(crate) use crate::attempt::{Attempt, AttemptExit, NodeSlot};

const SWAP_GRACE: Duration = Duration::from_secs(5);

pub(super) type Answer<T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send>>;

pub(super) enum ManagedNode {
    Tailnet(TailnetNode, Arc<NodeEnv>),
    #[cfg(any(test, feature = "test-support"))]
    Test(TestNode),
}

/// No call waits, so each is made under the node's gate.
impl ManagedNode {
    fn attach_for(&self, epoch: IdentityEpoch) {
        match self {
            Self::Tailnet(node, _) => node.attach_for(epoch),
            #[cfg(any(test, feature = "test-support"))]
            Self::Test(_) => {}
        }
    }

    /// Puts the node's own connections to the tailnet on `tunnel`.
    pub(super) fn carry_on(&self, tunnel: &Arc<Tunnel>) {
        match self {
            Self::Tailnet(_, env) => env.carry_on(tunnel),
            #[cfg(any(test, feature = "test-support"))]
            Self::Test(_) => {}
        }
    }

    pub(super) fn serve_peerapi(&self, conn: BoxStream, remote: SocketAddr) {
        match self {
            Self::Tailnet(node, _) => node.serve_peerapi(conn, remote),
            #[cfg(any(test, feature = "test-support"))]
            Self::Test(_) => drop(conn),
        }
    }

    fn link_changed(&self) {
        match self {
            Self::Tailnet(node, _) => node.link_changed(),
            #[cfg(any(test, feature = "test-support"))]
            Self::Test(node) => node.link_changed(),
        }
    }

    pub(super) fn query_dns(&self, query: &[u8]) -> Answer<Vec<u8>> {
        match self {
            Self::Tailnet(node, _) => Box::pin(node.query_dns(query)),
            #[cfg(any(test, feature = "test-support"))]
            Self::Test(node) => node.query_dns(query),
        }
    }

    fn login(&self) -> Answer<()> {
        match self {
            Self::Tailnet(node, _) => Box::pin(node.login()),
            #[cfg(any(test, feature = "test-support"))]
            Self::Test(node) => node.login(),
        }
    }

    fn logout(&self) -> Answer<()> {
        match self {
            Self::Tailnet(node, _) => Box::pin(node.logout()),
            #[cfg(any(test, feature = "test-support"))]
            Self::Test(node) => node.logout(),
        }
    }

    fn ping(&self, peer: IpAddr) -> Answer<MeshPing> {
        match self {
            Self::Tailnet(node, _) => Box::pin(node.ping(peer)),
            #[cfg(any(test, feature = "test-support"))]
            Self::Test(node) => node.ping(peer),
        }
    }

    fn traffic(&self) -> Answer<Vec<Traffic>> {
        match self {
            Self::Tailnet(node, _) => Box::pin(node.traffic()),
            #[cfg(any(test, feature = "test-support"))]
            Self::Test(node) => node.traffic(),
        }
    }
}

pub(super) struct Launch {
    pub(super) bridge: Arc<Bridge>,
}

impl Launch {
    pub(super) fn spawn(start: Start, config: StartConfig, tasks: &Tasks) -> Option<Arc<Self>> {
        let (name, stop) = (start.name.clone(), start.attempt.stop.clone());
        Self::spawn_with(start, tasks, |bridge| {
            let env = Arc::new(config.env);
            let sink = bridge.clone();
            let (node, rx) = TailnetNode::start(name, config.node, env.clone(), tasks, &stop, sink);
            (ManagedNode::Tailnet(node, env), rx)
        })
    }

    pub(super) fn spawn_with(
        start: Start,
        tasks: &Tasks,
        create: impl FnOnce(&Arc<Bridge>) -> (ManagedNode, Box<dyn DirectRx>),
    ) -> Option<Arc<Self>> {
        let (bridge, desired, exit) = Bridge::new(start);
        let rx = bridge.attempt().node.launch(|| create(&bridge))?;
        Some(Self::spawn_supervise(bridge, rx, desired, tasks, exit))
    }

    fn spawn_supervise(
        bridge: Arc<Bridge>,
        rx: Box<dyn DirectRx>,
        desired: watch::Receiver<VersionedTarget>,
        tasks: &Tasks,
        exit: AttemptExit,
    ) -> Arc<Self> {
        let launch = Arc::new(Launch {
            bridge: bridge.clone(),
        });
        let owner = tasks.clone();
        tasks.spawn_to_end(supervise(
            bridge,
            rx,
            desired,
            owner,
            exit.into_supervisor(),
        ));
        launch
    }

    pub(super) fn last_complaint(&self) -> Option<String> {
        self.bridge.last_complaint()
    }

    fn node(&self) -> &NodeSlot {
        &self.bridge.attempt().node
    }

    pub(super) fn link_changed(&self) {
        let _ = self.node().with(ManagedNode::link_changed);
    }

    pub(super) async fn login(&self) -> io::Result<()> {
        let deadline = tokio::time::Instant::now() + CONTROL_TIMEOUT;
        self.ask(deadline, ManagedNode::login).await
    }

    pub(super) async fn ping(
        &self,
        peer: IpAddr,
        deadline: tokio::time::Instant,
    ) -> io::Result<MeshPing> {
        self.ask(deadline, |node| node.ping(peer)).await
    }

    pub(super) async fn traffic(&self) -> io::Result<Vec<Traffic>> {
        let deadline = tokio::time::Instant::now() + CONTROL_TIMEOUT;
        self.ask(deadline, ManagedNode::traffic).await
    }

    async fn ask<T>(
        &self,
        deadline: tokio::time::Instant,
        ask: impl FnOnce(&ManagedNode) -> Answer<T>,
    ) -> io::Result<T> {
        let answer = self.node().with(ask)?;
        tokio::time::timeout_at(deadline, answer).await?
    }

    /// Takes the stack of the login that is over out of service. Ends with the node's answer or
    /// with the attempt, and with no wait of ours: a node that has taken a logout goes on with
    /// it, so the node is what bounds it.
    pub(super) async fn logout(&self) -> io::Result<()> {
        let run = self.bridge.target();
        let answer = self.node().with(ManagedNode::logout)?;
        tokio::select! {
            res = answer => {
                if res.is_ok() {
                    self.bridge.leave(&run);
                }
                res
            }
            () = self.bridge.attempt().stop.cancelled() => {
                Err(io::Error::from(io::ErrorKind::BrokenPipe))
            }
        }
    }
}

/// Requests the stop when an `ActiveStack` is dropped without `teardown` (e.g. mid-Phase-1
/// cancellation); other holders of the `Tunnel` may outlive it.
struct StopOnDrop(Arc<Tunnel>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.request_stop();
    }
}

pub(super) struct ActiveStack {
    tunnel: Arc<Tunnel>,
    rx_return: RxReturn,
    _stop_on_drop: StopOnDrop,
}

impl ActiveStack {
    pub(super) fn wire(
        bridge: Arc<Bridge>,
        rx: Box<dyn DirectRx>,
        addrs: Vec<IpAddr>,
        tasks: &Tasks,
    ) -> Self {
        let (tunnel, rx_return) = Tunnel::wire(bridge, rx, addrs, tasks);
        let stop_on_drop = StopOnDrop(tunnel.clone());
        Self {
            tunnel,
            rx_return,
            _stop_on_drop: stop_on_drop,
        }
    }

    async fn exited(&self) -> ExitReason {
        self.tunnel.wait_driver_exited().await;
        ExitReason::StackDriverEnded
    }

    pub(super) async fn teardown(self) -> Option<Box<dyn DirectRx>> {
        let deadline = tokio::time::Instant::now() + SWAP_GRACE;
        self.tunnel.request_stop();
        if !self.tunnel.wait_driver_stopped_until(deadline).await {
            tracing::warn!(
                "[Tailscale]({}) stack driver did not finish stop within {}s",
                self.tunnel.bridge().name(),
                SWAP_GRACE.as_secs()
            );
            return None;
        }
        // By now it has been handed back, or lost to a panic.
        self.rx_return.await.ok()
    }
}

/// What the supervisor holds: the node's receive side, or the stack that has it.
enum Held {
    Source(Box<dyn DirectRx>),
    Stack(ActiveStack),
}

async fn reclaim(
    old: ActiveStack,
    bridge: &Bridge,
    stop: &CancellationToken,
    lost_msg: &'static str,
) -> Result<Held, ExitReason> {
    let Some(rx) = old.teardown().await else {
        tracing::warn!("[Tailscale]({}) {lost_msg}; failing node", bridge.name());
        return Err(ExitReason::HandoverLost(lost_msg));
    };
    if stop.is_cancelled() {
        return Err(ExitReason::SupervisorDropped);
    }
    Ok(Held::Source(rx))
}

enum SuperviseWake {
    Stop,
    StackExited(ExitReason),
    Desired,
}

async fn await_supervise_wake(
    stop: &CancellationToken,
    held: &mut Held,
    desired: &mut watch::Receiver<VersionedTarget>,
) -> SuperviseWake {
    let wait_stack = async {
        match held {
            Held::Stack(stack) => stack.exited().await,
            Held::Source(_) => std::future::pending().await,
        }
    };
    tokio::select! {
        biased;
        () = stop.cancelled() => SuperviseWake::Stop,
        reason = wait_stack => SuperviseWake::StackExited(reason),
        Ok(()) = desired.changed() => SuperviseWake::Desired,
    }
}

async fn supervise(
    bridge: Arc<Bridge>,
    rx: Box<dyn DirectRx>,
    mut desired: watch::Receiver<VersionedTarget>,
    tasks: Tasks,
    exit_guard: AttemptExit,
) {
    let Attempt { node, stop, .. } = bridge.attempt();
    if stop.is_cancelled() {
        exit_guard.finish(ExitReason::SupervisorDropped);
        return;
    }
    let (slot, generation) = bridge.slot();
    let mut held = Held::Source(rx);
    let mut wired = IdentityEpoch::default();
    let (reason, held) = loop {
        bridge.probes.pause(Point::Supervise).await;
        let (target_ver, target) = desired.borrow_and_update().clone();
        match target {
            Wanted::Idle => {}
            Wanted::NeedsLogin(_) => {
                if let Held::Stack(old) = held {
                    let lost = "receive handover failed during login teardown";
                    match reclaim(old, &bridge, stop, lost).await {
                        Ok(source) => held = source,
                        Err(why) => break (why, None),
                    }
                    continue;
                }
            }
            Wanted::Run { addrs, epoch } => {
                let tunnel = if let Held::Stack(current) = &held
                    && current.tunnel.addrs() == addrs.as_slice()
                    && wired == epoch
                    && current.tunnel.usable()
                {
                    current.tunnel.clone()
                } else {
                    let rx = match held {
                        Held::Source(rx) => rx,
                        Held::Stack(old) => {
                            let lost = "receive handover failed during stack swap";
                            match reclaim(old, &bridge, stop, lost).await {
                                Ok(source) => held = source,
                                Err(why) => break (why, None),
                            }
                            continue;
                        }
                    };
                    if stop.is_cancelled() {
                        break (ExitReason::SupervisorDropped, None);
                    }
                    let _ = node.with(|node| node.attach_for(epoch));
                    wired = epoch;
                    let next = ActiveStack::wire(bridge.clone(), rx, addrs, &tasks);
                    let tunnel = next.tunnel.clone();
                    held = Held::Stack(next);
                    tunnel
                };
                let _ = slot.apply(SlotEvent::Tunnel {
                    generation,
                    target_ver,
                    update: TunnelUpdate::Ready(tunnel),
                });
            }
        }
        match await_supervise_wake(stop, &mut held, &mut desired).await {
            SuperviseWake::Stop => break (ExitReason::SupervisorDropped, Some(held)),
            SuperviseWake::StackExited(why) => {
                tracing::warn!(
                    "[Tailscale]({}) active stack exited: {why:?}; failing generation",
                    bridge.name()
                );
                break (why, Some(held));
            }
            SuperviseWake::Desired => {}
        }
    };
    let active = match held {
        Some(Held::Stack(stack)) => Some(stack),
        _ => None,
    };
    if let Some(old) = &active {
        old.tunnel.request_stop();
    }
    exit_guard.finish(reason);
    if let Some(old) = active {
        drop(old.teardown().await);
    }
}

#[cfg(test)]
pub(super) mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::task::{Context, Wake, Waker};

    use concord_common::SockOpts;
    use concord_common::sync::lock;

    use super::*;
    use crate::slot::{ApplyResult, DirReceipts, GenerationEnv, StartRequest, TailnetSlot};
    use crate::tailnet::{Sink as _, Tailnet};
    use crate::test_node::{ReleaseOnDrop, TestState};
    use crate::testing::{login_ready, test_env};

    struct MockHarness {
        slot: TailnetSlot,
        attempt: Attempt,
        launch: Arc<Launch>,
        state: Arc<TestState>,
        bridge: Arc<Bridge>,
    }

    fn mock_harness(tasks: &Tasks, state: Arc<TestState>) -> MockHarness {
        let (start, slot, attempt, node_tasks) = crate::tunnel::tests::test_start_fixture(
            "ts",
            PathBuf::from("/tmp/launch-mock"),
            tasks,
        );
        let generation = attempt.generation;
        let launch =
            Launch::spawn_with(start, &node_tasks, |_| TestNode::new(state.clone()).ready())
                .unwrap();
        let bridge = launch.bridge.clone();
        assert!(matches!(
            slot.apply(SlotEvent::RegisterLaunch {
                id: 1,
                generation,
                launch: launch.clone(),
            }),
            ApplyResult::Applied
        ));
        MockHarness {
            slot,
            attempt,
            launch,
            state,
            bridge,
        }
    }

    fn mock_launch(tasks: &Tasks) -> MockHarness {
        mock_harness(tasks, Arc::new(TestState::default()))
    }

    async fn wait_until(mut check: impl FnMut() -> bool) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !check() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "condition did not become true"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    const WAIT: Duration = Duration::from_millis(20);
    const SWAP_WAIT: Duration = Duration::from_secs(2);

    async fn wait_tunnel(slot: &TailnetSlot, wait: Duration) -> io::Result<Arc<Tunnel>> {
        match slot.tunnel_for_gen(slot.view().generation, wait).await {
            Ok(t) => Ok(t),
            Err(crate::slot::TunnelGenErr::Io(err)) => Err(err),
            Err(crate::slot::TunnelGenErr::GenChanged) => {
                Err(io::Error::from(io::ErrorKind::Interrupted))
            }
        }
    }

    fn failed(tunnel: io::Result<Arc<Tunnel>>) -> io::Error {
        match tunnel {
            Ok(_) => panic!("the node came up"),
            Err(err) => err,
        }
    }

    #[tokio::test]
    async fn a_dial_that_gives_up_reports_the_nodes_last_complaint_until_it_runs() {
        let tracked = crate::testing::Tracked::new();
        let h = mock_launch(&tracked.tasks);
        h.bridge.complaint(Some("invalid key".into()));
        let err = failed(wait_tunnel(&h.slot, WAIT).await);
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(
            err.to_string(),
            "tailscale node is not running yet: invalid key"
        );
        // Clearing complaint via Addrs while no stack is wired yet still reports bare timeout
        // if called before stack opens; verify complaint cleared on bridge.
        h.bridge.runs_on(&["100.64.0.2"]);
        assert_eq!(h.launch.last_complaint(), None);
        let _ = wait_tunnel(&h.slot, SWAP_WAIT).await.unwrap();
    }

    #[tokio::test]
    async fn a_dial_reports_why_the_node_failed() {
        let tracked = crate::testing::Tracked::new();
        let h = mock_launch(&tracked.tasks);
        h.bridge.ended("state dir is a file".into());
        let err = failed(wait_tunnel(&h.slot, WAIT).await);
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        assert_eq!(err.to_string(), "state dir is a file");
        wait_until(|| !h.slot.is_running()).await;
        wait_until(|| h.state.dropped.load(Ordering::SeqCst)).await;
    }

    #[tokio::test]
    async fn a_link_change_before_running_reaches_the_node() {
        let tracked = crate::testing::Tracked::new();
        let h = mock_launch(&tracked.tasks);
        h.launch.link_changed();
        assert_eq!(h.state.link_changes.load(Ordering::SeqCst), 1);

        h.bridge.wanted(login_ready("https://login.test/a"));
        h.launch.link_changed();
        assert_eq!(h.state.link_changes.load(Ordering::SeqCst), 2);

        h.bridge.runs_on(&["100.64.0.2"]);
        let _tunnel = wait_tunnel(&h.slot, SWAP_WAIT).await.unwrap();
        h.launch.link_changed();
        assert_eq!(h.state.link_changes.load(Ordering::SeqCst), 3);

        h.attempt.stop.cancel();
        wait_until(|| h.state.dropped.load(Ordering::SeqCst)).await;
    }

    #[tokio::test]
    async fn other_addresses_replace_the_stack_and_keep_the_node() {
        let tracked = crate::testing::Tracked::new();
        let h = mock_launch(&tracked.tasks);
        h.bridge.runs_on(&["100.64.0.2"]);
        let first = wait_tunnel(&h.slot, SWAP_WAIT).await.unwrap();
        assert_eq!(first.addrs(), &[IpAddr::from([100, 64, 0, 2])]);
        assert!(h.slot.is_running());
        assert!(!h.state.dropped.load(Ordering::SeqCst));

        h.bridge.runs_on(&["100.64.0.3"]);
        wait_until(|| !first.usable()).await;
        let second = wait_tunnel(&h.slot, SWAP_WAIT).await.unwrap();
        assert!(!Arc::ptr_eq(&first, &second));
        assert!(second.usable());
        assert_eq!(second.addrs(), &[IpAddr::from([100, 64, 0, 3])]);
        assert!(h.slot.is_running());
        assert!(!h.state.dropped.load(Ordering::SeqCst));

        h.bridge.runs_on(&["100.64.0.3"]);
        let same = wait_tunnel(&h.slot, SWAP_WAIT).await.unwrap();
        assert!(Arc::ptr_eq(&second, &same));

        h.launch.link_changed();
        assert_eq!(h.state.link_changes.load(Ordering::SeqCst), 1);
        h.attempt.stop.cancel();
        wait_until(|| h.state.dropped.load(Ordering::SeqCst)).await;
    }

    #[tokio::test]
    async fn needs_login_tears_down_the_stack_keeps_the_node_and_recovers() {
        let tracked = crate::testing::Tracked::new();
        let h = mock_launch(&tracked.tasks);
        h.bridge.runs_on(&["100.64.0.2"]);
        let first = wait_tunnel(&h.slot, SWAP_WAIT).await.unwrap();

        h.bridge.wanted(login_ready("https://login.test/reauth"));
        assert!(h.slot.is_running());
        let err = failed(wait_tunnel(&h.slot, WAIT).await);
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("https://login.test/reauth"));
        wait_until(|| !first.usable()).await;
        assert!(!h.state.dropped.load(Ordering::SeqCst));
        h.launch.link_changed();
        assert_eq!(h.state.link_changes.load(Ordering::SeqCst), 1);

        h.bridge.runs_on(&["100.64.0.2"]);
        let same_ip = wait_tunnel(&h.slot, SWAP_WAIT).await.unwrap();
        assert!(!Arc::ptr_eq(&first, &same_ip));
        assert!(same_ip.usable());
        assert_eq!(same_ip.addrs(), &[IpAddr::from([100, 64, 0, 2])]);
        assert!(!h.state.dropped.load(Ordering::SeqCst));

        h.bridge.wanted(login_ready("https://login.test/reauth2"));
        wait_until(|| !same_ip.usable()).await;
        h.bridge.runs_on(&["100.64.0.4"]);
        let recovered = wait_tunnel(&h.slot, SWAP_WAIT).await.unwrap();
        assert!(!Arc::ptr_eq(&same_ip, &recovered));
        assert!(recovered.usable());
        assert_eq!(recovered.addrs(), &[IpAddr::from([100, 64, 0, 4])]);
        assert!(!h.state.dropped.load(Ordering::SeqCst));

        h.attempt.stop.cancel();
        wait_until(|| h.state.dropped.load(Ordering::SeqCst)).await;
    }

    #[tokio::test]
    async fn failed_phase_tears_down_the_stack_and_closes_the_node() {
        let tracked = crate::testing::Tracked::new();
        let h = mock_launch(&tracked.tasks);
        h.bridge.runs_on(&["100.64.0.2"]);
        let first = wait_tunnel(&h.slot, SWAP_WAIT).await.unwrap();

        h.bridge.ended("control rejected node".into());
        let err = failed(wait_tunnel(&h.slot, WAIT).await);
        assert_eq!(err.to_string(), "control rejected node");
        wait_until(|| !h.slot.is_running()).await;
        wait_until(|| !first.usable()).await;
        wait_until(|| h.state.dropped.load(Ordering::SeqCst)).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stack_swap_waits_for_in_flight_visit_before_opening_new_stack() {
        let tracked = crate::testing::Tracked::new();
        let h = mock_launch(&tracked.tasks);
        h.bridge.runs_on(&["100.64.0.2"]);
        let first = wait_tunnel(&h.slot, SWAP_WAIT).await.unwrap();
        assert_eq!(h.state.handover.opens.load(Ordering::SeqCst), 1);

        h.state.handover.arm_pause();
        let _release = ReleaseOnDrop(h.state.handover.clone());
        h.state.handover.wake.notify_one();
        wait_until(|| h.state.handover.in_visit.load(Ordering::SeqCst)).await;

        h.bridge.runs_on(&["100.64.0.3"]);
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(
            h.state.handover.opens.load(Ordering::SeqCst),
            1,
            "new stack must not open the ring while old visit is paused"
        );
        assert_eq!(
            h.state.handover.closes.load(Ordering::SeqCst),
            0,
            "old ring must not close before in-flight visit returns"
        );
        assert!(
            wait_tunnel(&h.slot, WAIT).await.is_err(),
            "replacement tunnel must not become ready before old driver exits"
        );

        h.state.handover.release();
        let second = wait_tunnel(&h.slot, SWAP_WAIT).await.unwrap();
        assert!(!Arc::ptr_eq(&first, &second));
        assert_eq!(second.addrs(), &[IpAddr::from([100, 64, 0, 3])]);
        assert_eq!(h.state.handover.closes.load(Ordering::SeqCst), 1);
        assert_eq!(h.state.handover.opens.load(Ordering::SeqCst), 2);
        assert_eq!(
            *lock(&h.state.handover.events),
            ["open", "visit_enter", "visit_exit", "close", "open"]
        );

        h.attempt.stop.cancel();
        wait_until(|| h.state.dropped.load(Ordering::SeqCst)).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn needs_login_teardown_waits_for_in_flight_visit_before_recovery() {
        let tracked = crate::testing::Tracked::new();
        let h = mock_launch(&tracked.tasks);
        h.bridge.runs_on(&["100.64.0.2"]);
        let first = wait_tunnel(&h.slot, SWAP_WAIT).await.unwrap();

        h.state.handover.arm_pause();
        let _release = ReleaseOnDrop(h.state.handover.clone());
        h.state.handover.wake.notify_one();
        wait_until(|| h.state.handover.in_visit.load(Ordering::SeqCst)).await;

        h.bridge.wanted(login_ready("https://login.test/reauth"));
        wait_until(|| !first.usable()).await;
        let login_err = failed(wait_tunnel(&h.slot, WAIT).await);
        assert_eq!(login_err.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            h.state.handover.closes.load(Ordering::SeqCst),
            0,
            "ring must not close while in-flight visit is paused during NeedsLogin teardown"
        );

        h.bridge.runs_on(&["100.64.0.4"]);
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(
            h.state.handover.opens.load(Ordering::SeqCst),
            1,
            "recovered stack must wait for paused visit to finish"
        );

        h.state.handover.release();
        let recovered = wait_tunnel(&h.slot, SWAP_WAIT).await.unwrap();
        assert_eq!(recovered.addrs(), &[IpAddr::from([100, 64, 0, 4])]);
        assert_eq!(
            *lock(&h.state.handover.events),
            ["open", "visit_enter", "visit_exit", "close", "open"]
        );

        h.attempt.stop.cancel();
        wait_until(|| h.state.dropped.load(Ordering::SeqCst)).await;
    }

    async fn lose_handover(h: &MockHarness, change: impl FnOnce(&Bridge)) -> Arc<Tunnel> {
        h.bridge.runs_on(&["100.64.0.2"]);
        let first = wait_tunnel(&h.slot, SWAP_WAIT).await.unwrap();
        let mut supervise = h.bridge.probes.stall(Point::Supervise);
        change(&h.bridge);
        supervise.entered().await;
        h.state.handover.panic_once.store(true, Ordering::SeqCst);
        h.state.handover.wake.notify_one();
        first.wait_driver_exited().await;
        supervise.release();
        first
    }

    #[tokio::test]
    async fn needs_login_handover_loss_terminates_launch_immediately() {
        let tracked = crate::testing::Tracked::new();
        let h = mock_launch(&tracked.tasks);
        let first = lose_handover(&h, |bridge| {
            bridge.wanted(login_ready("https://login.test/reauth"));
        })
        .await;
        wait_until(|| !first.usable()).await;
        wait_until(|| !h.slot.is_running()).await;
        assert!(
            h.slot
                .failed_reason()
                .as_deref()
                .is_some_and(|why| why.contains("handover"))
        );
        wait_until(|| h.state.dropped.load(Ordering::SeqCst)).await;
    }

    #[tokio::test]
    async fn address_swap_handover_loss_terminates_launch() {
        let tracked = crate::testing::Tracked::new();
        let h = mock_launch(&tracked.tasks);
        let first = lose_handover(&h, |bridge| bridge.runs_on(&["100.64.0.3"])).await;
        assert_eq!(first.addrs(), &[IpAddr::from([100, 64, 0, 2])]);
        wait_until(|| !h.slot.is_running()).await;
        let err = wait_tunnel(&h.slot, Duration::from_millis(200))
            .await
            .err()
            .expect("handover loss must fail subsequent tunnel requests");
        assert!(
            err.to_string().contains("handover"),
            "unexpected handover loss error: {err}"
        );
        wait_until(|| h.state.dropped.load(Ordering::SeqCst)).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn driver_exit_while_the_node_has_no_room_fails_slot_and_drops_node() {
        let tracked = crate::testing::Tracked::new();
        let state = Arc::new(TestState::default());
        state.block_send.store(true, Ordering::SeqCst);
        let h = mock_harness(&tracked.tasks, state);
        h.bridge.runs_on(&["100.64.0.2"]);
        let tunnel = wait_tunnel(&h.slot, SWAP_WAIT).await.unwrap();

        let _conn = tunnel
            .stack
            .connect_tcp(
                "100.64.0.9:80".parse().unwrap(),
                concord_proxy::stack::Congestion::default(),
            )
            .unwrap();
        wait_until(|| h.state.held_back.load(Ordering::SeqCst)).await;

        tunnel.stop_driver();
        wait_until(|| !h.slot.is_running()).await;
        assert!(
            h.slot
                .failed_reason()
                .as_deref()
                .is_some_and(|why| why.contains("stack driver exited")),
            "unexpected reason: {:?}",
            h.slot.failed_reason()
        );
        wait_until(|| h.state.dropped.load(Ordering::SeqCst)).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn parent_tasks_cancel_triggers_supervisor_drop_guard_to_fail_slot() {
        let tracked = crate::testing::Tracked::new();
        let h = mock_launch(&tracked.tasks);
        h.bridge.runs_on(&["100.64.0.2"]);
        let tunnel = wait_tunnel(&h.slot, SWAP_WAIT).await.unwrap();
        let receipt = h.attempt.receipt.clone();
        assert!(h.slot.is_running());

        // Abruptly cancel the parent `Tasks` token while the idle `StackDriver` has no backlog:
        // single cancel tree must stop the driver, release `DirectRx`, empty `TaskTracker`,
        // fail the slot via `SupervisorExitGuard`, and drop the node + complete its receipt.
        tracked.token.cancel();
        crate::testing::wait_stopped(vec![receipt.clone()]).await;
        assert!(!h.slot.is_running());
        assert_eq!(
            h.slot.failed_reason().as_deref(),
            Some("tailscale supervisor stopped")
        );
        assert!(tunnel.driver_finished());
        assert!(h.state.handover.rx_dropped.load(Ordering::SeqCst));
        assert!(h.state.dropped.load(Ordering::SeqCst));
        assert!(receipt.is_empty());
        assert!(tracked.tracker.is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pre_poll_parent_cancel_on_launch_fails_slot_and_drops_node() {
        let tracked = crate::testing::Tracked::new();
        let state = Arc::new(TestState::default());
        let slot = TailnetSlot::for_test(
            Tailnet::ephemeral(),
            PathBuf::from("/tmp/launch-pre-poll"),
            DirReceipts::default(),
            tracked.tasks.clone(),
        );
        let gen_env = GenerationEnv::new(test_env(), SockOpts::default());
        let (mut attempt, node_tasks) = Attempt::new(1, &tracked.tasks);
        let ApplyResult::Started { generation, .. } = slot.apply(SlotEvent::Start(StartRequest {
            attempt: attempt.clone(),
            gen_env: gen_env.clone(),
            lease: crate::slot::StartLease::Current,
        })) else {
            panic!("expected Started");
        };
        attempt.generation = generation;
        let exit = AttemptExit::for_start(slot.clone(), attempt.clone());
        let start = Start {
            name: "ts".into(),
            gen_env,
            slot: slot.clone(),
            attempt: attempt.clone(),
            exit,
            platform: crate::testing::test_platform(),
        };
        // Cancel parent `Tasks` BEFORE `Launch::spawn_with` spawns `supervise` so the future is
        // dropped before its first poll; pre-constructed `AttemptExit` must still fail
        // the slot and drop the node off-thread.
        tracked.token.cancel();
        let _launch =
            Launch::spawn_with(start, &node_tasks, |_| TestNode::new(state.clone()).ready())
                .unwrap();
        let receipt = attempt.receipt.clone();
        crate::testing::wait_stopped(vec![receipt.clone()]).await;
        assert!(!slot.is_running());
        assert_eq!(
            slot.failed_reason().as_deref(),
            Some("tailscale supervisor stopped")
        );
        assert!(state.dropped.load(Ordering::SeqCst));
        assert!(receipt.is_empty());
        assert!(tracked.tracker.is_empty());
    }

    #[tokio::test]
    async fn a_login_arriving_while_the_stack_opens_is_not_overwritten_by_that_stack() {
        let tracked = crate::testing::Tracked::new();
        let h = mock_launch(&tracked.tasks);
        let bridge = h.bridge.clone();
        *lock(&h.state.handover.on_open) = Some(Box::new(move || {
            bridge.wanted(login_ready("https://login.test/open"));
        }));
        h.bridge.runs_on(&["100.64.0.2"]);
        wait_until(|| h.state.handover.closes.load(Ordering::SeqCst) == 1).await;
        let err = failed(wait_tunnel(&h.slot, WAIT).await);
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("https://login.test/open"));
    }

    struct ViewWhenTold {
        slot: TailnetSlot,
        rev: AtomicU64,
    }

    impl Wake for ViewWhenTold {
        fn wake(self: Arc<Self>) {
            self.rev.store(self.slot.view().rev, Ordering::SeqCst);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn target_version_handles_aba_coalescing_needs_login_interleaving_and_stale_clear() {
        let tracked = crate::testing::Tracked::new();
        let h = mock_launch(&tracked.tasks);
        let (slot, generation) = h.bridge.slot();

        let mut desired = crate::tunnel::tests::desired_receiver(&h.bridge);
        let told = Arc::new(ViewWhenTold {
            slot: slot.clone(),
            rev: AtomicU64::new(0),
        });
        let before = slot.view().rev;
        {
            let waker = Waker::from(told.clone());
            let mut changed = std::pin::pin!(desired.changed());
            assert!(
                changed
                    .as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            h.bridge.runs_on(&["100.64.0.2"]);
        }
        assert!(
            told.rev.load(Ordering::SeqCst) > before,
            "target watch led the slot publication"
        );
        assert_eq!(desired.borrow().0, 1);
        let first = wait_tunnel(slot, SWAP_WAIT).await.unwrap();
        assert_eq!(first.addrs(), &[IpAddr::from([100, 64, 0, 2])]);
        // Part C: same-version `Cleared(v1)` arriving after `Ready(v1)` is rejected.
        assert!(matches!(
            slot.apply(SlotEvent::Tunnel {
                generation,
                target_ver: 1,
                update: TunnelUpdate::Cleared,
            }),
            ApplyResult::Rejected
        ));
        let still_first = wait_tunnel(slot, SWAP_WAIT).await.unwrap();
        assert!(Arc::ptr_eq(&first, &still_first));

        // Part A: Deterministically pause `supervise` before it reads `desired`, emit B (v2) then
        // A (v3), then release `supervise` so `watch` MUST coalesce B -> A and reuse the EXACT
        // same `Arc<Tunnel>` while re-publishing `Ready(v3)`.
        let mut supervise = h.bridge.probes.stall(Point::Supervise);
        h.bridge.runs_on(&["100.64.0.3"]);
        supervise.entered().await;
        h.bridge.runs_on(&["100.64.0.2"]);
        supervise.release();
        let recovered = wait_tunnel(slot, SWAP_WAIT).await.unwrap();
        assert!(
            Arc::ptr_eq(&first, &recovered),
            "coalesced A -> B -> A must reuse the exact same Arc<Tunnel> at target_ver 3"
        );
        // Part B: after `NeedsLogin(v4)`, neither the stale `Ready(v3)` nor a future `Ready(v5)`
        // may land.
        h.bridge.wanted(login_ready("https://login.test/v4"));
        assert_eq!(
            slot.needs_login_url().as_deref(),
            Some("https://login.test/v4")
        );
        for target_ver in [3, 5] {
            assert!(matches!(
                slot.apply(SlotEvent::Tunnel {
                    generation,
                    target_ver,
                    update: TunnelUpdate::Ready(recovered.clone()),
                }),
                ApplyResult::Rejected
            ));
        }
        let err = wait_tunnel(slot, SWAP_WAIT)
            .await
            .err()
            .expect("slot must remain NeedsLogin");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("https://login.test/v4"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_halt_after_the_stack_has_failed_does_not_hide_the_failure() {
        let tracked = crate::testing::Tracked::new();
        let state = Arc::new(TestState::default());
        let h = mock_harness(&tracked.tasks, state);
        h.bridge.runs_on(&["100.64.0.1"]);
        let tunnel = wait_tunnel(&h.slot, SWAP_WAIT).await.unwrap();

        tunnel.stop_driver();
        tokio::time::timeout(SWAP_WAIT, h.attempt.stop.cancelled())
            .await
            .expect("the supervisor did not end the attempt");
        let _ = h.slot.declare_teardown(crate::slot::TeardownEvent::Admin {
            target: crate::slot::ClosingTarget::Stopped,
            reason: Some(ExitReason::Halted),
        });
        wait_until(|| !h.slot.is_running()).await;
        assert_eq!(
            h.slot.failed_reason().as_deref(),
            Some(ExitReason::StackDriverEnded.as_str())
        );
    }

    impl ActiveStack {
        pub(crate) fn tunnel(&self) -> &Arc<Tunnel> {
            &self.tunnel
        }
    }
}
