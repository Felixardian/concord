use super::*;
use crate::test_node::{Reply, TestNode, TestState};
use crate::testing::{AdmissionProbe, Tracked};
use crate::tunnel::Bridge;

type Bridges = Arc<Mutex<Vec<Arc<Bridge>>>>;

/// Nodes that leave a logout unanswered until the test answers it.
struct Rig {
    tracked: Tracked,
    mesh: Arc<Mesh>,
    bridges: Bridges,
    logouts: Arc<Mutex<Vec<Reply<()>>>>,
    probe: Arc<AdmissionProbe>,
}

impl Rig {
    fn new() -> Self {
        let tracked = Tracked::new();
        let bridges = Bridges::default();
        let logouts = Arc::new(Mutex::new(Vec::new()));
        let (seen, asked) = (bridges.clone(), logouts.clone());
        let starter: NodeStarter = Arc::new(move |start, _, tasks| {
            let (seen, asked) = (seen.clone(), asked.clone());
            let launch = Launch::spawn_with(start, &tasks, |_bridge| {
                let state = Arc::new(TestState::default());
                *lock(&state.on_ask) = Some(Box::new(move |ask| {
                    if let Ask::Logout(reply) = ask {
                        lock(&asked).push(reply);
                    }
                }));
                TestNode::new(state).ready()
            })?;
            lock(&seen).push(launch.bridge.clone());
            Some(launch)
        });
        Rig {
            mesh: Mesh::with_starter(test_platform(), tracked.tasks.clone(), starter, None),
            tracked,
            bridges,
            logouts,
            probe: Arc::default(),
        }
    }

    async fn spec(&self, hostname: &str) -> TailscaleSpec {
        self.spec_in(hostname, hostname).await
    }

    async fn spec_in(&self, hostname: &str, state_dir: &str) -> TailscaleSpec {
        let mut config = base_config(true);
        config.hostname = hostname.into();
        let dir = PathBuf::from("/tmp/ts-inbound").join(state_dir);
        stage_spec(&self.mesh, config, dir, Vec::new(), None).await
    }

    fn candidate(&self, spec: TailscaleSpec, udp: &[u16]) -> Candidate {
        Candidate {
            spec,
            target: CommitTarget::Running,
            inbound: self.probe.inbound(udp),
        }
    }

    async fn apply(&self, spec: TailscaleSpec, udp: &[u16]) {
        let plan = self.mesh.prepare(self.candidate(spec, udp)).await;
        let committed = plan.unwrap().apply();
        assert_eq!(committed, Committed::Applied);
    }

    async fn node(&self, index: usize) -> Arc<Bridge> {
        until(|| {
            lock(&self.bridges).len() > index && self.mesh.inner.active.load().is_phase_running()
        })
        .await;
        lock(&self.bridges)[index].clone()
    }

    async fn running(&self, udp: &[u16]) -> Arc<Bridge> {
        self.apply(self.spec("first").await, udp).await;
        let node = self.node(0).await;
        node.shows(r#"{"state":"Running","self":{"id":"s"}}"#);
        node.runs_on(&["100.64.0.1"]);
        until(|| self.probe.open() == udp.len()).await;
        node
    }

    fn start_logout(&self) -> tokio::task::JoinHandle<io::Result<()>> {
        let mesh = self.mesh.clone();
        tokio::spawn(async move { mesh.logout().await })
    }

    /// The reply the node owes for the logout it was asked for.
    async fn asked(&self) -> Reply<()> {
        until(|| !lock(&self.logouts).is_empty()).await;
        lock(&self.logouts).remove(0)
    }

    async fn finish(self) {
        self.mesh.stop().await;
        self.tracked.token.cancel();
        self.tracked.tracker.close();
        self.tracked.tracker.wait().await;
    }
}

async fn until(mut done: impl FnMut() -> bool) {
    let wait = async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), wait)
        .await
        .expect("the mesh gets there");
}

#[tokio::test]
async fn a_table_applied_to_the_running_node_replaces_the_one_it_had() {
    let rig = Rig::new();
    let _node = rig.running(&[53]).await;
    rig.apply(rig.spec("first").await, &[123, 5353]).await;
    assert_eq!((rig.probe.opened(), rig.probe.open()), (3, 2));
    assert_eq!(lock(&rig.bridges).len(), 1);
    rig.finish().await;
}

#[tokio::test]
async fn a_table_that_comes_with_another_node_never_reaches_the_old_one() {
    let rig = Rig::new();
    let _old = rig.running(&[53]).await;
    rig.apply(rig.spec("second").await, &[123]).await;
    assert_eq!((rig.probe.opened(), rig.probe.open()), (1, 0));
    let new = rig.node(1).await;
    new.runs_on(&["100.64.0.9"]);
    until(|| rig.probe.open() == 1).await;
    assert_eq!(rig.probe.opened(), 2);
    rig.finish().await;
}

#[tokio::test]
async fn a_table_that_comes_with_a_restart_in_the_same_slot_never_reaches_the_old_node() {
    let rig = Rig::new();
    let _old = rig.running(&[53]).await;
    rig.apply(rig.spec_in("second", "first").await, &[123, 5353])
        .await;
    assert_eq!((rig.probe.opened(), rig.probe.open()), (1, 0));
    let new = rig.node(1).await;
    new.runs_on(&["100.64.0.9"]);
    until(|| rig.probe.open() == 2).await;
    assert_eq!(rig.probe.opened(), 3);
    rig.finish().await;
}

#[tokio::test]
async fn a_restart_that_comes_with_no_ports_does_not_inherit_the_old_ones() {
    let rig = Rig::new();
    let _old = rig.running(&[53]).await;
    rig.apply(rig.spec_in("second", "first").await, &[]).await;
    let new = rig.node(1).await;
    new.runs_on(&["100.64.0.9"]);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!((rig.probe.opened(), rig.probe.open()), (1, 0));
    rig.apply(rig.spec_in("second", "first").await, &[123])
        .await;
    until(|| rig.probe.open() == 1).await;
    assert_eq!(rig.probe.opened(), 2);
    rig.finish().await;
}

#[tokio::test]
async fn a_node_told_to_stop_running_loses_its_entries_until_it_sends_addresses_again() {
    let rig = Rig::new();
    let node = rig.running(&[53]).await;
    node.wanted(Wanted::Idle);
    assert_eq!(rig.probe.open(), 0);
    node.runs_on(&["100.64.0.1"]);
    until(|| rig.probe.open() == 1).await;
    rig.finish().await;
}

#[tokio::test]
async fn a_logout_revokes_before_the_node_is_asked_and_holds_plans_until_it_answers() {
    let rig = Rig::new();
    let node = rig.running(&[53]).await;
    let logout = rig.start_logout();
    let reply = rig.asked().await;
    assert_eq!(rig.probe.open(), 0);

    let spec = rig.spec("first").await;
    let mesh = rig.mesh.clone();
    let waiting = mesh.prepare(rig.candidate(spec, &[53]));
    let mut waiting = std::pin::pin!(waiting);
    let early = tokio::time::timeout(Duration::from_millis(200), waiting.as_mut()).await;
    assert!(early.is_err(), "a plan was admitted during the logout");

    reply.send(Ok(())).unwrap();
    logout.await.unwrap().unwrap();
    let plan = waiting.await.unwrap();
    plan.apply();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        rig.probe.opened(),
        1,
        "the logged-out stack was opened again"
    );

    node.runs_on(&["100.64.0.1"]);
    until(|| rig.probe.open() == 1).await;
    rig.finish().await;
}

#[tokio::test]
async fn a_logout_whose_caller_gave_up_still_holds_plans_until_the_node_answers() {
    let rig = Rig::new();
    let _node = rig.running(&[53]).await;
    let logout = rig.start_logout();
    let reply = rig.asked().await;
    logout.abort();
    let _ = logout.await;

    let right = rig.mesh.inner.commit_right.clone();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(right.try_lock().is_err());
    reply.send(Ok(())).unwrap();
    until(|| right.try_lock().is_ok()).await;
    rig.finish().await;
}

#[tokio::test]
async fn a_logout_the_node_has_not_answered_holds_plans_past_the_callers_deadline() {
    let rig = Rig::new();
    let _node = rig.running(&[53]).await;
    let logout = rig.start_logout();
    let reply = rig.asked().await;

    tokio::time::pause();
    tokio::time::advance(concord_common::mesh::CONTROL_TIMEOUT + Duration::from_secs(1)).await;
    let gave_up = logout.await.unwrap().unwrap_err();
    assert_eq!(gave_up.kind(), io::ErrorKind::TimedOut);
    tokio::time::resume();

    let spec = rig.spec("first").await;
    let mesh = rig.mesh.clone();
    let waiting = mesh.prepare(rig.candidate(spec, &[53]));
    let mut waiting = std::pin::pin!(waiting);
    let early = tokio::time::timeout(Duration::from_millis(200), waiting.as_mut()).await;
    assert!(
        early.is_err(),
        "a plan was admitted before the node answered"
    );

    reply.send(Ok(())).unwrap();
    let plan = waiting.await.unwrap();
    plan.apply();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        rig.probe.opened(),
        1,
        "the logged-out stack was opened again"
    );
    rig.finish().await;
}

#[tokio::test]
async fn a_queued_logout_whose_caller_gave_up_never_reaches_the_next_node() {
    let rig = Rig::new();
    let _node = rig.running(&[]).await;
    let first = rig.start_logout();
    let reply = rig.asked().await;
    {
        let mut queued = std::pin::pin!(rig.mesh.logout());
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(std::future::Future::poll(queued.as_mut(), &mut cx).is_pending());
    }
    reply.send(Ok(())).unwrap();
    first.await.unwrap().unwrap();

    rig.apply(rig.spec("second").await, &[]).await;
    let next = rig.node(1).await;
    next.shows(r#"{"state":"Running","self":{"id":"s"}}"#);
    until(|| rig.mesh.inner.active.load().controllable().is_ok()).await;
    // Taken only once whatever still waited for it has run.
    drop(rig.mesh.inner.commit_right.lock().await);
    assert!(lock(&rig.logouts).is_empty());
    rig.finish().await;
}

#[tokio::test]
async fn a_logout_the_node_never_answers_ends_with_the_node() {
    let rig = Rig::new();
    let _node = rig.running(&[53]).await;
    let logout = rig.start_logout();
    let _unanswered = rig.asked().await;
    let right = rig.mesh.inner.commit_right.clone();
    assert!(right.try_lock().is_err());

    rig.mesh.stop().await;
    until(|| right.try_lock().is_ok()).await;
    logout.await.unwrap().unwrap_err();
    rig.finish().await;
}

#[tokio::test]
async fn a_failed_logout_leaves_the_table_empty_until_the_next_apply() {
    let rig = Rig::new();
    let node = rig.running(&[53]).await;
    let logout = rig.start_logout();
    let reply = rig.asked().await;
    let refused = io::Error::other("control plane unreachable");
    reply.send(Err(refused)).unwrap();
    logout.await.unwrap().unwrap_err();

    node.runs_on(&["100.64.0.1"]);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(rig.probe.open(), 0);
    rig.apply(rig.spec("first").await, &[53]).await;
    assert_eq!(rig.probe.open(), 1);
    rig.finish().await;
}
