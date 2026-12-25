use std::io;
use std::sync::Arc;
use std::time::Duration;

use concord_common::mesh::{MeshLogin, MeshStatus};
use concord_common::sync::lock;
use concord_platform::Platform;
use tokio::sync::watch;

use super::*;

#[derive(Debug)]
pub(crate) enum TunnelGenErr {
    GenChanged,
    Io(io::Error),
}

struct Publication {
    rev: u64,
    node: Arc<crate::attempt::NodeSlot>,
    view: Arc<PublishedView>,
}

#[must_use]
pub(crate) struct SlotDeferred {
    slot: TailnetSlot,
    publish: Option<Publication>,
    stop_launch: Option<CancellationToken>,
    dropped_launch: Option<Arc<Launch>>,
    persist: Option<SuffixWrite>,
    notify: bool,
}

impl SlotPhase {
    /// Why a phase that cannot serve says so; `None` while it is staged or active.
    fn refusal(&self) -> Option<io::Error> {
        let (kind, why) = match self {
            Self::Staged { .. } | Self::Active { .. } => return None,
            Self::Closing {
                plan: ClosePlan::Failed(_) | ClosePlan::Sealed(_),
                reason: Some(reason),
                ..
            } => (io::ErrorKind::Unsupported, reason.as_str()),
            Self::Closing { .. } => (io::ErrorKind::NotConnected, "tailscale mesh is stopping"),
            Self::Failed { reason, .. } | Self::Sealed { reason, .. } => {
                (io::ErrorKind::Unsupported, reason.as_str())
            }
            Self::Stopped { .. } => (io::ErrorKind::NotConnected, "tailscale mesh is not running"),
            Self::Retired { .. } => (
                io::ErrorKind::NotConnected,
                "tailscale mesh generation was replaced",
            ),
        };
        Some(io::Error::new(kind, why.to_string()))
    }
}

impl SlotDeferred {
    pub(crate) fn run(self) {
        if let Some(Publication { rev, node, view }) = self.publish {
            node.drain();
            self.slot.probes().hit(Point::Drained);
            let mut state = self.slot.lock_state();
            self.slot.publish(&mut state, rev, view);
        }
        if let Some(stop) = self.stop_launch {
            stop.cancel();
        }
        drop(self.dropped_launch);
        if let Some(write) = self.persist {
            self.slot.0.tasks.spawn_blocking(move || {
                let _ = write.commit();
            });
        }
        if self.notify {
            self.slot.0.notify.notify_waiters();
        }
    }
}

impl TailnetSlot {
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn for_test(
        tailnet: Tailnet,
        canonical_dir: PathBuf,
        receipts: DirReceipts,
        tasks: Tasks,
    ) -> Self {
        Self::for_mesh(
            tailnet,
            canonical_dir,
            receipts,
            tasks,
            watch::Sender::new(0),
        )
    }

    pub(crate) fn for_mesh(
        tailnet: Tailnet,
        canonical_dir: PathBuf,
        receipts: DirReceipts,
        tasks: Tasks,
        events: watch::Sender<u64>,
    ) -> Self {
        Self::with_state(
            tailnet,
            SlotPhase::Staged {
                authority: Authority::Own,
            },
            canonical_dir,
            receipts,
            tasks,
            events,
        )
    }

    pub(crate) fn stopped(receipts: DirReceipts, tasks: Tasks, events: watch::Sender<u64>) -> Self {
        let mut tailnet = Tailnet::ephemeral();
        tailnet.settle();
        Self::with_state(
            tailnet,
            SlotPhase::Stopped {
                authority: Authority::Own,
            },
            PathBuf::new(),
            receipts,
            tasks,
            events,
        )
    }

    fn with_state(
        tailnet: Tailnet,
        phase: SlotPhase,
        canonical_dir: PathBuf,
        receipts: DirReceipts,
        tasks: Tasks,
        events: watch::Sender<u64>,
    ) -> Self {
        let store = tailnet.store();
        let state = SlotState {
            generation: 0,
            rev: 0,
            published_rev: 0,
            phase,
            tailnet,
            staged_leases: 0,
            canonical_dir,
            receipts,
            inbound: Default::default(),
        };
        let view = ArcSwap::from_pointee(state.view());
        Self(Arc::new(SlotInner {
            state: Mutex::new(state),
            view,
            store,
            notify: Notify::new(),
            events,
            traffic: ArcSwap::from_pointee((0, Vec::new())),
            traffic_sampling: Arc::new(Semaphore::new(1)),
            tasks,
            probes: Probes::default(),
        }))
    }

    pub(crate) fn probes(&self) -> &Probes {
        &self.0.probes
    }

    pub(super) fn lock_state(&self) -> std::sync::MutexGuard<'_, SlotState> {
        lock(&self.0.state)
    }

    /// A node active before `step` may still have calls under the old view: the `SlotDeferred`
    /// publishes the new one after them. Any other view is out before the lock is released, which
    /// a commit under `Mesh.current` counts on.
    fn transition(
        &self,
        step: impl FnOnce(&mut SlotState) -> StepOutcome,
    ) -> (ApplyResult, SlotDeferred) {
        let mut state = self.lock_state();
        let was_active = state.phase.is_active();
        let outcome = step(&mut state);
        let mut publish = None;
        if outcome.effect.republish() {
            let (rev, node) = state.bump_rev();
            let view = Arc::new(state.view());
            match node.filter(|_| was_active) {
                Some(node) => publish = Some(Publication { rev, node, view }),
                None => self.publish(&mut state, rev, view),
            }
        }
        drop(state);
        drop(outcome.revoked);
        let deferred = SlotDeferred {
            slot: self.clone(),
            publish,
            stop_launch: outcome.stop_launch,
            dropped_launch: outcome.dropped_launch,
            persist: outcome.persist,
            notify: outcome.effect.notify(),
        };
        (outcome.result, deferred)
    }

    fn publish(&self, state: &mut SlotState, rev: u64, view: Arc<PublishedView>) {
        if state.published_rev < rev {
            state.published_rev = rev;
            self.0.view.store(view);
            bump_watch(&self.0.events);
        }
    }

    pub(crate) fn apply_deferred(&self, event: SlotEvent<'_>) -> (ApplyResult, SlotDeferred) {
        self.transition(|state| state.apply(event))
    }

    pub(crate) fn apply(&self, event: SlotEvent<'_>) -> ApplyResult {
        let (result, deferred) = self.apply_deferred(event);
        deferred.run();
        result
    }

    /// Step 1 of 3-step teardown (safe under `Mesh.current` lock; acquires only `SlotInner.state`).
    pub(crate) fn declare_teardown(&self, event: TeardownEvent) -> Teardown {
        let (teardown, transitioned, revoked) = self.lock_state().declare_teardown(event);
        drop(revoked);
        if transitioned {
            self.0.notify.notify_waiters();
        }
        teardown
    }

    /// Atomic single-slot-lock decision for `Mesh::start_current`.
    pub(crate) fn prepare_start_current(&self, env: &DialEnv, opts: &SockOpts) -> SameSlotDecision {
        self.lock_state().prepare_start_current(env, opts)
    }

    /// Atomic single-slot-lock decision for same-slot candidate commits.
    pub(crate) fn prepare_same_slot_commit(
        &self,
        target: CommitTarget,
        identities: [&NodeIdentity; 2],
        lease: &AtomicBool,
        env: &DialEnv,
        opts: &SockOpts,
    ) -> SameSlotDecision {
        let (decision, transitioned, revoked) = self
            .lock_state()
            .prepare_same_slot_commit(target, identities, lease, env, opts);
        drop(revoked);
        if transitioned {
            self.0.notify.notify_waiters();
        }
        decision
    }

    /// Step 3 of 3-step teardown returning off-lock effects (safe under `Mesh.current`).
    pub(crate) fn finish_close_deferred(&self, revoked: Revoked) -> SlotDeferred {
        self.transition(|state| state.finish_close(revoked)).1
    }

    /// Step 3 of 3-step teardown (idempotent; acquires only `SlotInner.state` then runs off-lock
    /// stop cancel / launch drop).
    pub(crate) fn finish_close(&self, revoked: Revoked) {
        self.finish_close_deferred(revoked).run();
    }

    /// Full 3-step teardown executed by `AttemptExit` (always called off `Mesh.current` and
    /// `SlotInner.state` locks): declare if still `Active` -> off-lock revoke -> idempotent publish.
    pub(crate) fn complete_attempt_exit(&self, attempt: &Attempt, reason: ExitReason) {
        let _ = self.declare_teardown(TeardownEvent::AttemptFail {
            attempt_id: attempt.id,
            generation: attempt.generation,
            reason,
        });
        self.finish_close(attempt.teardown().revoke());
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn starting_receipt(&self) -> Option<LifecycleReceipt> {
        match &lock(&self.0.state).phase {
            SlotPhase::Active {
                attempt,
                launch: None,
                ..
            } => Some(attempt.receipt.clone()),
            _ => None,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn is_running(&self) -> bool {
        let phase = &lock(&self.0.state).phase;
        phase.is_active() || phase.is_closing()
    }

    pub(crate) fn is_sealed_terminal(&self) -> bool {
        self.lock_state().phase.is_sealed_terminal()
    }

    pub(crate) fn is_retired(&self) -> bool {
        self.lock_state().phase.is_retired()
    }

    pub(crate) fn failed_reason(&self) -> Option<String> {
        match &lock(&self.0.state).phase {
            SlotPhase::Failed { reason, .. } | SlotPhase::Sealed { reason, .. } => {
                Some(reason.clone())
            }
            _ => None,
        }
    }

    pub(crate) fn refuse_error(&self, fallback: &'static str) -> io::Error {
        self.lock_state()
            .phase
            .refusal()
            .unwrap_or_else(|| io::Error::new(io::ErrorKind::NotConnected, fallback))
    }

    fn active_launch(&self) -> io::Result<(u64, Arc<Launch>)> {
        let state = self.lock_state();
        if let SlotPhase::Active {
            launch: Some(launch),
            ..
        } = &state.phase
        {
            return Ok((state.generation, launch.clone()));
        }
        Err(match state.phase.refusal() {
            Some(reason) => io::Error::new(io::ErrorKind::NotConnected, reason),
            None => io::Error::new(io::ErrorKind::NotConnected, "tailscale mesh is not running"),
        })
    }

    pub(crate) fn is_live_gen(&self, generation: u64) -> bool {
        self.active_launch().is_ok_and(|(cur, _)| cur == generation)
    }

    pub(crate) fn controllable(&self) -> io::Result<(u64, Arc<Launch>)> {
        let (generation, launch) = self.active_launch()?;
        let view = self.view();
        if view.generation != generation || !view.is_controllable() {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "tailscale mesh is not running",
            ));
        }
        Ok((generation, launch))
    }

    pub(crate) fn awaiting_login(&self) -> io::Result<Arc<Launch>> {
        let (generation, launch) = self.active_launch()?;
        let view = self.view();
        if view.generation != generation || !view.needs_login {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "tailscale mesh does not need a login",
            ));
        }
        Ok(launch)
    }

    /// The status with the traffic counters sampled so far, and the generation to sample next
    /// while it has peers to count.
    pub(crate) fn status(&self) -> (MeshStatus, Option<u64>) {
        let view = self.view();
        let mut status = view.mesh_status();
        let mut sample = None;
        if status.state == concord_common::mesh::MeshState::Running && !status.peers.is_empty() {
            let cached = self.0.traffic.load();
            if cached.0 == view.generation {
                crate::control::apply_traffic(&mut status, &cached.1);
            }
            sample = Some(view.generation);
        }
        (status, sample)
    }

    pub(crate) fn request_traffic_sample(&self, generation: u64) {
        let Ok(permit) = self.0.traffic_sampling.clone().try_acquire_owned() else {
            return;
        };
        let weak = Arc::downgrade(&self.0);
        self.0.tasks.spawn(async move {
            let _permit = permit;
            if let Some(slot) = weak.upgrade().map(TailnetSlot)
                && let Ok((cur, launch)) = slot.controllable()
                && cur == generation
            {
                let req = crate::control::traffic(concord_common::mesh::CONTROL_TIMEOUT);
                let counts = launch
                    .control(&slot.0.tasks, req)
                    .await
                    .ok()
                    .and_then(|reply| crate::control::parse_traffic(&reply).ok())
                    .unwrap_or_default();
                if slot.is_live_gen(generation) {
                    slot.0.traffic.store(Arc::new((generation, counts)));
                }
            }
        });
    }

    pub(crate) fn view(&self) -> Arc<PublishedView> {
        self.0.view.load_full()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn snapshot(&self) -> Arc<crate::tailnet::Snapshot> {
        self.0.view.load().snapshot.clone()
    }

    pub(crate) fn suffix_store(&self) -> Arc<crate::remembered::SuffixStore> {
        self.0.store.clone()
    }

    /// Waits without spinning until `PublishedView.rev` advances past `seen_rev` or `deadline`.
    pub(crate) async fn wait_view_after(
        &self,
        seen_rev: u64,
        deadline: tokio::time::Instant,
    ) -> io::Result<()> {
        let mut rx = self.0.events.subscribe();
        while self.0.view.load().rev == seen_rev {
            match tokio::time::timeout_at(deadline, rx.changed()).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => return Err(io::Error::from(io::ErrorKind::BrokenPipe)),
                Err(_) => return Err(io::Error::from(io::ErrorKind::TimedOut)),
            }
        }
        Ok(())
    }

    pub(crate) fn stage_lease(&self) -> Arc<StagedGuard> {
        let _ = self.apply(SlotEvent::Acquire(AcquireKind::NewSlot));
        Arc::new(StagedGuard::new(self.clone()))
    }

    pub(crate) fn stage_lease_if_healthy(&self) -> Option<Arc<StagedGuard>> {
        match self.apply(SlotEvent::Acquire(AcquireKind::ReuseHealthy)) {
            ApplyResult::LeaseAcquired => Some(Arc::new(StagedGuard::new(self.clone()))),
            _ => None,
        }
    }

    pub(crate) fn retire_deferred(&self, revoked: Revoked) -> (Arc<FrozenClaims>, SlotDeferred) {
        let mut frozen = Arc::default();
        let (_, deferred) = self.transition(|state| {
            let (claims, outcome) = state.retire(revoked);
            frozen = claims;
            outcome
        });
        (frozen, deferred)
    }

    pub(crate) fn same_slot(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    pub(crate) fn link_changed(&self, platform: &dyn Platform) {
        let launch = match &lock(&self.0.state).phase {
            SlotPhase::Active {
                launch: Some(launch),
                ..
            } => Some(launch.clone()),
            _ => None,
        };
        if let Some(launch) = launch {
            launch.link_changed();
        }
        let links = platform.local_prefixes();
        let _ = self.apply(SlotEvent::RefreshLinks { links: &links });
    }

    /// This generation's ready stack when `permit`'s view names it; `None` while only a later
    /// view can bring one, so a caller judging a name waits for that view and not for a stack.
    pub(crate) fn ready_tunnel(&self, permit: ViewPermit) -> io::Result<Option<Arc<Tunnel>>> {
        match self.stack(permit.generation) {
            Ok(Stack::Ready(tunnel)) if permit.ready_stack_id == Some(tunnel.stack_id()) => {
                Ok(Some(tunnel))
            }
            Ok(_) | Err(TunnelGenErr::GenChanged) => Ok(None),
            Err(TunnelGenErr::Io(err)) => Err(err),
        }
    }

    /// What a dial that gave up waiting for the stack reports.
    pub(crate) fn not_running(&self) -> io::Error {
        let generation = self.view().generation;
        let complaint = match self.stack(generation) {
            Ok(Stack::Starting(complaint)) => complaint,
            _ => None,
        };
        not_running(complaint)
    }

    fn stack(&self, expected_gen: u64) -> Result<Stack, TunnelGenErr> {
        let state = lock(&self.0.state);
        if state.generation != expected_gen {
            return Err(TunnelGenErr::GenChanged);
        }
        if let Some(err) = state.phase.refusal() {
            return Err(TunnelGenErr::Io(err));
        }
        match &state.phase {
            SlotPhase::Active { launch, tunnel, .. } => match tunnel {
                TunnelState::Ready(t) if t.usable() => Ok(Stack::Ready(t.clone())),
                TunnelState::NeedsLogin(MeshLogin::Ready(url)) => {
                    Err(needs_login(format!("visit {url}")))
                }
                TunnelState::NeedsLogin(MeshLogin::Failed(why)) => Err(needs_login(why.clone())),
                _ => Ok(Stack::Starting(
                    launch.as_ref().and_then(|launch| launch.last_complaint()),
                )),
            },
            _ => Ok(Stack::Starting(None)),
        }
    }

    /// Waits for a ready tunnel strictly belonging to `expected_gen`.
    pub(crate) async fn tunnel_for_gen(
        &self,
        expected_gen: u64,
        wait: Duration,
    ) -> Result<Arc<Tunnel>, TunnelGenErr> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let notified = self.0.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let complaint = match self.stack(expected_gen)? {
                Stack::Ready(tunnel) => return Ok(tunnel),
                Stack::Starting(complaint) => complaint,
            };
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return Err(TunnelGenErr::Io(not_running(complaint)));
            }
        }
    }
}

enum Stack {
    Ready(Arc<Tunnel>),
    /// Not up yet, with the node's last complaint.
    Starting(Option<String>),
}

fn needs_login(what: String) -> TunnelGenErr {
    TunnelGenErr::Io(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("tailscale node needs login: {what}"),
    ))
}

fn not_running(complaint: Option<String>) -> io::Error {
    let msg = match complaint {
        Some(why) => format!("tailscale node is not running yet: {why}"),
        None => "tailscale node is not running yet".into(),
    };
    io::Error::new(io::ErrorKind::TimedOut, msg)
}
