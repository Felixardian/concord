use std::io;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use concord_common::mesh::ask_completed;
use concord_common::sync::lock;
use concord_common::{LookupIps, Tasks};
use concord_platform::Platform;
use concord_proxy::stack::dns;
use concord_proxy::stack::{
    DirectRx, GSO_MAX_SEGMENTS, Outbound, RxReturn, Stack, StackConfig, StackDriver, StackRecv,
    TAILSCALE_MTU,
};
use concord_tailscale::Digest;
use hickory_proto::rr::RecordType;
use tokio::sync::{oneshot, watch};
use tokio_util::sync::CancellationToken;

use super::attempt::GateReject;
use super::launch::{Attempt, AttemptExit, ManagedNode, NodeSlot};
use super::probe::{Point, Probes};
use super::slot::{ExitReason, GenerationEnv, SlotEvent, TailnetSlot, TunnelUpdate};
use super::tailnet::{Sink, Wanted, listen_peerapi};

/// Packets handed to the node at a time.
const BATCH: usize = 128;
const _: () = assert!(GSO_MAX_SEGMENTS <= BATCH);

/// mihomo's DNS request timeout, for a query to the node's resolver and for the node's own
/// lookup of a control or relay host.
pub(super) const DNS_TIMEOUT: Duration = Duration::from_secs(5);

/// The node's last wish for its stack, which `supervise` carries out; a node that ends says so
/// through `AttemptExit` or `SlotEvent::Fail` alone.
pub(super) type VersionedTarget = (u64, Wanted);

/// Where the node's news goes: to the slot, and to `supervise` as the stack it is to have.
pub(super) struct Bridge {
    gen_env: GenerationEnv,
    slot: TailnetSlot,
    attempt: Attempt,
    platform: Arc<dyn Platform>,
    desired_lock: Mutex<()>,
    desired: watch::Sender<VersionedTarget>,
    name: Arc<str>,
    /// The node's last complaint, which a dial that gives up waiting reports: a refused auth key
    /// comes only as one.
    complaint: Mutex<Option<String>>,
    pub(super) probes: Probes,
}

impl Bridge {
    pub(super) fn new(
        start: Start,
    ) -> (Arc<Bridge>, watch::Receiver<VersionedTarget>, AttemptExit) {
        let (desired, watching) = watch::channel((0, Wanted::Idle));
        let bridge = Bridge {
            gen_env: start.gen_env,
            slot: start.slot,
            attempt: start.attempt,
            platform: start.platform,
            desired_lock: Mutex::new(()),
            desired,
            name: start.name,
            complaint: Mutex::new(None),
            probes: Probes::default(),
        };
        (Arc::new(bridge), watching, start.exit)
    }

    pub(super) fn target(&self) -> Wanted {
        self.desired.borrow().1.clone()
    }

    pub(super) fn leave(&self, run: &Wanted) {
        let running = |target: &Wanted| matches!(target, Wanted::Run { .. }) && target == run;
        self.publish_target_from(running, Wanted::Idle);
    }

    fn publish_target_from(&self, from: impl FnOnce(&Wanted) -> bool, next: Wanted) {
        let _guard = lock(&self.desired_lock);
        let (cur_ver, cur_target) = self.desired.borrow().clone();
        if cur_target == next || !from(&cur_target) {
            return;
        }
        let next_ver = cur_ver.wrapping_add(1);
        let update = match &next {
            Wanted::Idle | Wanted::Run { .. } => TunnelUpdate::Cleared,
            Wanted::NeedsLogin(login) => TunnelUpdate::NeedsLogin(login.clone()),
        };
        // Commit target version to `TailnetSlot` FIRST, then publish to `supervise` so
        // `supervise` can never submit `Ready(next_ver)` before `slot` advances to `next_ver`.
        let _ = self.slot.apply(SlotEvent::Tunnel {
            generation: self.attempt.generation,
            target_ver: next_ver,
            update,
        });
        self.desired.send_replace((next_ver, next));
    }

    pub(super) fn slot(&self) -> (&TailnetSlot, u64) {
        (&self.slot, self.attempt.generation)
    }

    pub(super) fn attempt(&self) -> &Attempt {
        &self.attempt
    }

    pub(super) fn name(&self) -> &str {
        &self.name
    }

    pub(super) fn last_complaint(&self) -> Option<String> {
        lock(&self.complaint).clone()
    }
}

impl Sink for Bridge {
    fn digest(&self, digest: Arc<Digest>) {
        let links = self.platform.local_prefixes();
        let _ = self.slot.apply(SlotEvent::Digest {
            generation: self.attempt.generation,
            digest,
            links: &links,
        });
    }

    fn complaint(&self, complaint: Option<String>) {
        *lock(&self.complaint) = complaint;
    }

    fn wanted(&self, wanted: Wanted) {
        self.publish_target_from(|_| true, wanted);
    }

    fn ended(&self, reason: String) {
        let _ = self.slot.apply(SlotEvent::Fail {
            attempt_id: self.attempt.id,
            generation: self.attempt.generation,
            reason: ExitReason::NodeFailed(reason),
        });
    }
}

static NEXT_STACK_ID: AtomicU64 = AtomicU64::new(1);

pub(crate) enum ExchangeErr {
    StaleRev,
    Io(io::Error),
}

/// A userspace IP stack bound to one set of Tailscale addresses; the node itself belongs to
/// `Launch` and `NodeSlot`.
pub(crate) struct Tunnel {
    pub(crate) stack: Arc<Stack>,
    node: Arc<NodeSlot>,
    bridge: Arc<Bridge>,
    stack_id: u64,
    addrs: Vec<IpAddr>,
    launch_stop: CancellationToken,
    send_stop: CancellationToken,
    driver: StackDriver,
}

pub(super) struct Start {
    pub(super) name: Arc<str>,
    pub(super) gen_env: GenerationEnv,
    pub(super) slot: TailnetSlot,
    pub(super) attempt: Attempt,
    pub(super) exit: AttemptExit,
    pub(super) platform: Arc<dyn Platform>,
}

impl Tunnel {
    pub(super) fn wire(
        bridge: Arc<Bridge>,
        node: Arc<NodeSlot>,
        rx: Box<dyn DirectRx>,
        addrs: Vec<IpAddr>,
        tasks: &Tasks,
        launch: &CancellationToken,
    ) -> (
        Arc<Self>,
        tokio::task::JoinHandle<()>,
        oneshot::Receiver<io::Result<()>>,
        RxReturn,
    ) {
        let wired = Stack::start_with_rx(
            &StackConfig {
                addrs: addrs.clone(),
                mtu: TAILSCALE_MTU,
                gso: true,
            },
            bridge.gen_env.tcp_buffers,
            tasks,
            Some(rx),
        );
        let stack_id = NEXT_STACK_ID.fetch_add(1, Ordering::Relaxed);
        let send_stop = CancellationToken::new();
        let tunnel = Arc::new(Tunnel {
            stack: wired.stack,
            node,
            bridge,
            stack_id,
            addrs,
            launch_stop: launch.clone(),
            send_stop,
            driver: wired.driver,
        });
        tunnel.carry_node(tasks);
        let (send, send_done) = tunnel.spawn_send(tasks, wired.recv);
        (tunnel, send, send_done, wired.rx_return)
    }

    fn carry_node(self: &Arc<Self>, tasks: &Tasks) {
        let _ = self.node.with(|node| node.carry_on(self));
        let node = self.node.clone();
        listen_peerapi(&self.stack, tasks, move |conn, remote| {
            let _ = node.with(|node| node.serve_peerapi(conn, remote));
        });
    }

    fn spawn_send(
        &self,
        tasks: &Tasks,
        mut outgoing: StackRecv,
    ) -> (
        tokio::task::JoinHandle<()>,
        oneshot::Receiver<io::Result<()>>,
    ) {
        let node = self.node.clone();
        let bridge = self.bridge.clone();
        let driver = self.driver.clone();
        let (done_tx, done_rx) = oneshot::channel();
        let handle = tasks.with_stop(self.send_stop.clone()).spawn(async move {
            let outcome = send(&mut outgoing, &node, &bridge, &driver).await;
            if let Err(err) = &outcome {
                tracing::warn!("[Tailscale]({}) send ended: {err}", bridge.name);
            }
            let _ = done_tx.send(outcome);
            bridge.probes.hit(Point::SendEnded);
            driver.wait_exited().await;
            drop(outgoing);
        });
        self.bridge
            .probes
            .tell(Point::SendSpawned, || handle.abort_handle());
        (handle, done_rx)
    }

    pub(super) fn addrs(&self) -> &[IpAddr] {
        &self.addrs
    }

    pub(super) fn bridge(&self) -> &Bridge {
        &self.bridge
    }

    pub(super) fn usable(&self) -> bool {
        !self.launch_stop.is_cancelled()
            && !self.send_stop.is_cancelled()
            && !self.driver.is_finished()
    }

    pub(super) async fn wait_driver_exited(&self) {
        self.driver.wait_exited().await;
    }

    pub(super) fn request_stop(&self) {
        self.send_stop.cancel();
        self.driver.stop();
    }

    /// Awaits `Stopped::drop` confirmation (DirectRx close/return and TCP shutdown) up to
    /// `deadline` after the stop has fired.
    pub(super) async fn wait_driver_stopped_until(&self, deadline: tokio::time::Instant) -> bool {
        self.driver.wait_finished(deadline).await
    }

    pub(super) fn stack_id(&self) -> u64 {
        self.stack_id
    }

    pub(super) fn while_open<R>(&self, f: impl FnOnce() -> R) -> Result<R, GateReject> {
        self.node.while_open(f)
    }

    pub(super) async fn exchange_admitted(
        &self,
        rev: u64,
        query: &[u8],
    ) -> Result<Vec<u8>, ExchangeErr> {
        let asked = self
            .node
            .with_admitted_rev(rev, |node| node.query_dns(query));
        match asked {
            Ok(answer) => tokio::time::timeout(DNS_TIMEOUT, answer)
                .await
                .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
                .map_err(ExchangeErr::Io),
            Err(GateReject::Revoked) => Err(ExchangeErr::Io(io::ErrorKind::BrokenPipe.into())),
            Err(GateReject::StaleRev) => Err(ExchangeErr::StaleRev),
        }
    }

    /// A and AAAA through the node's resolver after the slot selects the attempt for the permit.
    pub(super) async fn lookup_admitted(
        &self,
        rev: u64,
        host: &str,
        completions: &[String],
    ) -> Result<LookupIps, ExchangeErr> {
        let ask = |rtype| async move {
            let one = |name: String| async move {
                let (id, wire) = dns::query(&name, rtype).map_err(ExchangeErr::Io)?;
                let answer = self.exchange_admitted(rev, &wire).await?;
                dns::parse(&answer, id)
                    .ok_or_else(|| ExchangeErr::Io(io::ErrorKind::InvalidData.into()))
            };
            let found = |answer: &dns::Answer| !answer.nxdomain;
            ask_completed(host, completions.to_vec(), found, one)
                .await
                .map(|answer| answer.ips)
        };
        let (v4, v6) = tokio::join!(ask(RecordType::A), ask(RecordType::AAAA));
        if matches!(v4, Err(ExchangeErr::StaleRev)) || matches!(v6, Err(ExchangeErr::StaleRev)) {
            return Err(ExchangeErr::StaleRev);
        }
        let mut failed = None;
        let mut family = |asked: Result<Vec<IpAddr>, ExchangeErr>| {
            asked.unwrap_or_else(|err| {
                failed.get_or_insert(err);
                Vec::new()
            })
        };
        let found = LookupIps {
            v4: family(v4),
            v6: family(v6),
        };
        if found.is_empty() {
            return Err(failed.unwrap_or_else(|| {
                ExchangeErr::Io(concord_common::CoreError::IpNotFound(host.to_string()).into())
            }));
        }
        Ok(found)
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.request_stop();
    }
}

async fn send(
    outgoing: &mut StackRecv,
    node: &NodeSlot,
    bridge: &Bridge,
    driver: &StackDriver,
) -> io::Result<()> {
    let mut packets: Vec<Outbound> = Vec::with_capacity(BATCH);
    loop {
        outgoing.recycle_gso(&mut packets);
        outgoing.recv_many_gso(&mut packets, BATCH).await?;
        let mut done = 0;
        while done < packets.len() {
            let rest = packets.get(done..).unwrap_or_default();
            let sent = node.with(|node| {
                node.send_gso(
                    rest.iter()
                        .map(|item| (item.packet.as_ref(), item.gso_size)),
                )
            })?;
            let Some(sent) = sent else {
                break;
            };
            done += sent;
            if sent == 0 {
                let room = node.with(ManagedNode::room)?;
                bridge.probes.hit(Point::SendBlocked);
                tokio::select! {
                    biased;
                    () = driver.wait_exited() => {
                        return Err(io::Error::from(io::ErrorKind::BrokenPipe));
                    }
                    () = room => {}
                }
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::path::PathBuf;

    use concord_common::mesh::MeshLogin;
    use tokio::sync::Notify;

    use super::*;
    use crate::slot::{ApplyResult, DirReceipts, StartRequest};
    use crate::tailnet::Tailnet;
    use crate::test_node::{TestNode, TestState};
    use crate::testing::{login_ready, test_env};

    #[tokio::test]
    async fn a_login_url_is_published_and_held_for_the_next_dial() {
        let env = test_env();
        let tracked = crate::testing::Tracked::new();
        let slot = TailnetSlot::for_test(
            Tailnet::ephemeral(),
            PathBuf::new(),
            DirReceipts::default(),
            tracked.tasks.clone(),
        );
        let gen_env = GenerationEnv::new(env, concord_common::SockOpts::default());
        let (mut attempt, _) = Attempt::new(1, &tracked.tasks);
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
            attempt,
            exit,
            platform: crate::testing::test_platform(),
        };
        let (bridge, desired, _exit) = Bridge::new(start);
        let watch = slot.watch();
        bridge.wanted(login_ready("https://login.test/a"));
        assert_eq!(
            *desired.borrow(),
            (
                1,
                Wanted::NeedsLogin(MeshLogin::Ready("https://login.test/a".into()))
            )
        );
        assert!(watch.has_changed().unwrap());
        assert!(slot.view().needs_login);
        let err = match slot.tunnel_for_gen(1, Duration::from_millis(50)).await {
            Err(crate::slot::TunnelGenErr::Io(err)) => err,
            _ => panic!("NeedsLogin must fail tunnel wait with PermissionDenied"),
        };
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("https://login.test/a"));
    }

    #[tokio::test]
    async fn a_dial_waits_while_a_login_link_is_fetched_and_fails_with_the_reason_there_is_none() {
        let tracked = crate::testing::Tracked::new();
        let (start, slot, ..) = test_start_fixture("ts", PathBuf::new(), &tracked.tasks);
        let (bridge, desired, _exit) = Bridge::new(start);
        let wait = || slot.tunnel_for_gen(1, Duration::from_millis(50));
        let refused = |outcome: Result<_, crate::slot::TunnelGenErr>| match outcome {
            Err(crate::slot::TunnelGenErr::Io(err)) => err,
            _ => panic!("no tunnel is up"),
        };

        bridge.wanted(Wanted::NeedsLogin(MeshLogin::Fetching));
        assert!(slot.view().needs_login);
        assert_eq!(refused(wait().await).kind(), io::ErrorKind::TimedOut);

        bridge.wanted(Wanted::NeedsLogin(MeshLogin::Failed("invalid key".into())));
        let err = refused(wait().await);
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(err.to_string(), "tailscale node needs login: invalid key");

        bridge.wanted(Wanted::Idle);
        assert!(!slot.view().needs_login);
        assert_eq!(*desired.borrow(), (3, Wanted::Idle));
    }

    pub(crate) fn desired_receiver(bridge: &Bridge) -> watch::Receiver<VersionedTarget> {
        bridge.desired.subscribe()
    }

    pub(crate) fn test_start_fixture(
        name: &str,
        dir: PathBuf,
        tasks: &Tasks,
    ) -> (Start, TailnetSlot, Attempt, Tasks) {
        let slot = TailnetSlot::for_test(
            Tailnet::ephemeral(),
            dir,
            DirReceipts::default(),
            tasks.clone(),
        );
        let gen_env = GenerationEnv::new(test_env(), concord_common::SockOpts::default());
        let (mut attempt, node_tasks) = Attempt::new(1, tasks);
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
            name: name.into(),
            gen_env,
            slot: slot.clone(),
            attempt: attempt.clone(),
            exit,
            platform: crate::testing::test_platform(),
        };
        (start, slot, attempt, node_tasks)
    }

    fn test_bridge(name: &str, tasks: &Tasks) -> (Arc<Bridge>, Arc<NodeSlot>, AttemptExit) {
        let (start, ..) = test_start_fixture(name, PathBuf::new(), tasks);
        let (bridge, _desired, exit) = Bridge::new(start);
        let node = NodeSlot::new_for_test(TestNode::new(Arc::new(TestState::default())).ready().0);
        (bridge, node, exit)
    }

    #[test]
    fn stop_stack_waits_for_driver_drain_with_idle_bridge_and_times_out_cleanly() {
        use std::future::Future;
        use std::sync::atomic::AtomicBool;
        use std::sync::mpsc as std_mpsc;
        use std::task::{Context, Poll, Waker};

        struct PausingDrainRx {
            wake: Arc<Notify>,
            // Set once `wire` has returned: a drain runs under the stack's lock, which
            // `wire` takes to add its listener.
            pause_next: Arc<AtomicBool>,
            entered: std_mpsc::SyncSender<()>,
            release: Arc<Mutex<std_mpsc::Receiver<()>>>,
            closed: Arc<AtomicBool>,
        }

        impl DirectRx for PausingDrainRx {
            fn open(&mut self) {}
            fn close(&mut self) {
                self.closed.store(true, Ordering::SeqCst);
            }
            fn drain_batches(&mut self, _visit: &mut dyn FnMut(&[&[u8]])) {
                if !self.pause_next.swap(false, Ordering::SeqCst) {
                    return;
                }
                tokio::task::block_in_place(|| {
                    let _ = self.entered.try_send(());
                    let _ = lock(&self.release).recv_timeout(Duration::from_secs(5));
                });
            }
            fn wake(&self) -> Arc<Notify> {
                self.wake.clone()
            }
        }

        // The driver blocks its thread, so it runs beside the runtime whose clock is skipped.
        let drivers = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let tracked = {
            let _on = drivers.enter();
            crate::testing::Tracked::new()
        };
        let waiting = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        waiting.block_on(async {
            let (bridge, node, _exit) = test_bridge("ts-drain", &tracked.tasks);
            let (entered_tx, entered_rx) = std_mpsc::sync_channel(1);
            let (release_tx, release_rx) = std_mpsc::sync_channel(1);
            let closed = Arc::new(AtomicBool::new(false));
            let pause = Arc::new(AtomicBool::new(false));
            let wake = Arc::new(Notify::new());
            let launch_stop = CancellationToken::new();
            let active = crate::launch::ActiveStack::wire(
                bridge.clone(),
                node.clone(),
                Box::new(PausingDrainRx {
                    wake: wake.clone(),
                    pause_next: pause.clone(),
                    entered: entered_tx,
                    release: Arc::new(Mutex::new(release_rx)),
                    closed: closed.clone(),
                }),
                vec![IpAddr::from([100, 64, 0, 2])],
                &tracked.tasks,
                &launch_stop,
            );
            let tunnel = active.tunnel().clone();
            pause.store(true, Ordering::SeqCst);
            wake.notify_one();
            entered_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("driver did not enter drain_batches");

            // Poll production teardown future directly once to prove the stop already fired and the
            // driver wait is genuinely Pending while drain_batches is running.
            let mut stop_fut = std::pin::pin!(active.teardown());
            let mut cx = Context::from_waker(Waker::noop());
            assert!(
                matches!(stop_fut.as_mut().poll(&mut cx), Poll::Pending),
                "teardown() must remain pending while driver is draining"
            );
            assert!(!tunnel.usable());
            assert!(!closed.load(Ordering::SeqCst));

            release_tx.send(()).unwrap();
            assert!(stop_fut.await.is_some());
            assert!(closed.load(Ordering::SeqCst));
            assert!(tunnel.driver.is_finished());

            let (entered_tx2, entered_rx2) = std_mpsc::sync_channel(1);
            let (release_tx2, release_rx2) = std_mpsc::sync_channel(1);
            let closed2 = Arc::new(AtomicBool::new(false));
            let pause2 = Arc::new(AtomicBool::new(false));
            let launch_stop2 = CancellationToken::new();
            let active2 = crate::launch::ActiveStack::wire(
                bridge.clone(),
                node,
                Box::new(PausingDrainRx {
                    wake: wake.clone(),
                    pause_next: pause2.clone(),
                    entered: entered_tx2,
                    release: Arc::new(Mutex::new(release_rx2)),
                    closed: closed2.clone(),
                }),
                vec![IpAddr::from([100, 64, 0, 3])],
                &tracked.tasks,
                &launch_stop2,
            );
            let tunnel2 = active2.tunnel().clone();
            pause2.store(true, Ordering::SeqCst);
            wake.notify_one();
            entered_rx2
                .recv_timeout(Duration::from_secs(2))
                .expect("second driver did not enter drain_batches");
            tokio::time::pause();
            assert!(
                active2.teardown().await.is_none(),
                "teardown() must return None on driver timeout"
            );
            tokio::time::resume();
            assert!(!closed2.load(Ordering::SeqCst));

            release_tx2.send(()).unwrap();
            tokio::time::timeout(Duration::from_secs(2), tunnel2.driver.wait_exited())
                .await
                .expect("second driver did not exit after release");
            assert!(closed2.load(Ordering::SeqCst));
        });
    }

    impl Tunnel {
        pub(crate) fn driver_finished(&self) -> bool {
            self.driver.is_finished()
        }

        pub(crate) fn stop_driver(&self) {
            self.driver.stop();
        }
    }
}
