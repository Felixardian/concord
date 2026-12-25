use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use concord_common::mesh::MeshState;
#[cfg(test)]
use concord_common::sync::lock;
use concord_common::{DialEnv, SockOpts, Tasks};
use concord_proxy::stack::Retired;
use tokio::sync::{Notify, Semaphore, watch};
use tokio_util::sync::CancellationToken;

use crate::attempt::{Revoked, Teardown};
use crate::launch::{Attempt, Launch};
use crate::probe::{Point, Probes};
use crate::remembered::SuffixWrite;
pub use crate::slot_view::StagedGuard;
pub(crate) use crate::slot_view::{
    AcquireKind, AddrVerdict, ApplyResult, Authority, ClosingTarget, CommitTarget, DirReceipts,
    ExitReason, FrozenClaims, GenerationEnv, GuardOrigin, HeldName, LifecycleReceipt,
    PublishedView, SameSlotDecision, SlotEvent, StartLease, StartRequest, TeardownEvent,
    TunnelUpdate, ViewPermit, ViewStatus,
};
use crate::slot_view::{
    ClosePlan, NodeIdentity, SlotEffect, SlotPhase, StepOutcome, TunnelState, advance_target_ver,
    bump_watch,
};
use crate::tailnet::Tailnet;
use crate::tunnel::Tunnel;

pub(crate) const START_REFUSED: &str = "start refused";

/// Per-profile tailnet generation: sole lifecycle authority binding node phase, tunnel readiness,
/// shutdown receipts, DNS claims, DNS exchange, and the built-in `TAILSCALE` outbound.
#[derive(Clone)]
pub struct TailnetSlot(Arc<SlotInner>);

struct SlotState {
    generation: u64,
    rev: u64,
    published_rev: u64,
    phase: SlotPhase,
    tailnet: Tailnet,
    staged_leases: usize,
    canonical_dir: PathBuf,
    receipts: DirReceipts,
    inbound: inbound::Admission,
}

impl ClosePlan {
    fn upgrade_to_retired(&mut self, freeze: impl FnOnce() -> Arc<FrozenClaims>) {
        if !matches!(self, Self::Retired(_)) {
            *self = Self::Retired(freeze());
        }
    }
}

impl SlotState {
    fn view(&self) -> PublishedView {
        let snapshot = self.tailnet.snapshot();
        let authority = self.phase.authority();
        let login = self.phase.tunnel_login();
        let needs_login =
            login.is_some() || snapshot.digest.effective_state() == MeshState::NeedsLogin;
        let status = match (self.phase.view_status(), login) {
            (ViewStatus::Digest, Some(login)) => ViewStatus::Login(login.clone()),
            (status, _) => status,
        };
        let (waiting_guarded, ready_stack_id) = match &self.phase {
            SlotPhase::Active { tunnel, .. } => {
                let ready = match tunnel {
                    TunnelState::Ready(t) if t.usable() => Some(t.stack_id()),
                    _ => None,
                };
                (
                    matches!(authority, Authority::Guarded { .. }) && !needs_login,
                    ready,
                )
            }
            _ => (false, None),
        };
        PublishedView {
            generation: self.generation,
            rev: self.rev,
            ready_stack_id,
            authority,
            waiting_guarded,
            needs_login,
            status,
            snapshot,
            remembered_suffixes: self.tailnet.store().snapshot_arc(),
        }
    }

    /// Bumps the slot's view revision (`rev`) and writes it `SeqCst` into the active attempt's
    /// `NodeSlot` gate under `SlotInner.state`, returning the active `NodeSlot` for off-lock
    /// Stage 2 `drain()` invalidation.
    fn bump_rev(&mut self) -> (u64, Option<Arc<crate::attempt::NodeSlot>>) {
        self.rev = self.rev.wrapping_add(1);
        let node = match &self.phase {
            SlotPhase::Active { attempt, .. } => {
                attempt.node.set_rev(self.rev);
                Some(attempt.node.clone())
            }
            _ => None,
        };
        (self.rev, node)
    }

    fn freeze(&self) -> Arc<FrozenClaims> {
        Self::freeze_claims(&self.tailnet, &self.phase.authority())
    }

    fn freeze_claims(tailnet: &Tailnet, authority: &Authority) -> Arc<FrozenClaims> {
        let mut layers = Vec::new();
        let cur = tailnet.snapshot();
        if !cur.claims.is_empty() {
            layers.push(cur);
        }
        let mut names = tailnet.current_suffixes();
        if let Some(prev) = authority.frozen() {
            layers.extend(prev.layers.iter().cloned());
            names.extend(prev.names.iter().cloned());
        }
        names.sort();
        names.dedup();
        Arc::new(FrozenClaims { layers, names })
    }

    fn maybe_confirm(&mut self) -> bool {
        if let SlotPhase::Active {
            tunnel: TunnelState::Ready(t),
            authority: authority @ Authority::Guarded { .. },
            ..
        } = &mut self.phase
            && t.usable()
            && self.tailnet.snapshot().digest.running()
        {
            *authority = Authority::Own;
            true
        } else {
            false
        }
    }

    fn is_active_gen(&self, generation: u64) -> bool {
        self.phase.is_active() && generation == self.generation
    }

    fn consume_lease(&mut self, lease: &AtomicBool) -> bool {
        if lease.swap(false, Ordering::AcqRel) {
            self.staged_leases -= 1;
            true
        } else {
            false
        }
    }

    /// A failed slot waits for a restart only while a staged lease can still bring one.
    fn maybe_settle_pending(&mut self) -> bool {
        let settles = self.staged_leases == 0
            && matches!(self.phase, SlotPhase::Failed { .. })
            && self.tailnet.snapshot().is_unsettled();
        if settles {
            self.tailnet.settle();
        }
        settles
    }

    fn take_phase(&mut self) -> SlotPhase {
        std::mem::replace(
            &mut self.phase,
            SlotPhase::Staged {
                authority: Authority::Own,
            },
        )
    }

    fn plan_close(&self, target: ClosingTarget) -> ClosePlan {
        let plan: fn(Authority) -> ClosePlan = match target {
            ClosingTarget::Stopped => ClosePlan::Stopped,
            ClosingTarget::Failed => ClosePlan::Failed,
            ClosingTarget::Retired => return ClosePlan::Retired(self.freeze()),
        };
        match self.phase.authority() {
            Authority::Guarded {
                origin: GuardOrigin::Handover,
                ..
            } => ClosePlan::Sealed(self.freeze()),
            Authority::Guarded {
                origin: GuardOrigin::Restart,
                ..
            } => plan(Authority::Guarded {
                frozen: self.freeze(),
                origin: GuardOrigin::Restart,
            }),
            Authority::Own => plan(Authority::Own),
            Authority::Frozen(frozen) => ClosePlan::Sealed(frozen),
        }
    }

    /// Step 1 of teardown (under slot lock): moves `Active` to `Closing` with its plan and reason
    /// without republishing the view. Competing callers may upgrade the plan to retirement
    /// and log a competing exit reason.
    fn declare_teardown(&mut self, event: TeardownEvent) -> (Teardown, bool, Retired) {
        let (target, reason, match_attempt) = match event {
            TeardownEvent::Admin { target, reason } => (target, reason, None),
            TeardownEvent::AttemptFail {
                attempt_id,
                generation,
                reason,
            } => (
                ClosingTarget::Failed,
                Some(reason),
                Some((attempt_id, generation)),
            ),
        };
        let matches_target = |attempt: &Attempt| {
            match_attempt
                .is_none_or(|(id, generation)| attempt.id == id && generation == self.generation)
        };
        let is_matching_active = matches!(
            &self.phase,
            SlotPhase::Active { attempt, .. } if matches_target(attempt)
        );
        if is_matching_active {
            let plan = self.plan_close(target);
            let revoked = self.detach_ready();
            let SlotPhase::Active {
                authority,
                attempt,
                launch,
                ..
            } = self.take_phase()
            else {
                unreachable!()
            };
            let teardown = attempt.teardown();
            self.phase = SlotPhase::Closing {
                authority,
                attempt,
                launch,
                plan,
                reason,
            };
            return (teardown, true, revoked);
        }
        let is_matching_closing = matches!(
            &self.phase,
            SlotPhase::Closing { attempt, .. } if matches_target(attempt)
        );
        if is_matching_closing {
            let authority = self.phase.authority();
            let SlotPhase::Closing { attempt, plan, .. } = &mut self.phase else {
                unreachable!()
            };
            if target == ClosingTarget::Retired {
                plan.upgrade_to_retired(|| Self::freeze_claims(&self.tailnet, &authority));
            }
            if let Some(why) = reason {
                tracing::debug!(
                    "[Tailscale] ignoring competing exit reason during Closing: {}",
                    why.into_message()
                );
            }
            return (attempt.teardown(), false, Retired::default());
        }
        (Teardown::default(), false, Retired::default())
    }

    /// A commit the slot refuses while closing toward `Stopped` leaves it `Failed`
    /// with that refusal once the close finishes; any other end of the close stands.
    fn refuse(&mut self, why: &'static str) -> StepOutcome {
        if let SlotPhase::Closing { plan, reason, .. } = &mut self.phase
            && let ClosePlan::Stopped(kept) = plan
        {
            *plan = ClosePlan::Failed(kept.clone());
            *reason = Some(ExitReason::Refused(why));
        }
        StepOutcome::plain(ApplyResult::Refused(why), SlotEffect::None)
    }

    /// Step 3 of teardown (under slot lock, idempotent): publishes the phase and its authority
    /// from the closing plan.
    fn finish_close(&mut self, revoked: Revoked) -> StepOutcome {
        let matches = matches!(
            &self.phase,
            SlotPhase::Closing { attempt, .. } if revoked.is(attempt)
        );
        if !matches {
            return StepOutcome::plain(ApplyResult::Applied, SlotEffect::None);
        }
        let SlotPhase::Closing {
            attempt,
            launch,
            plan,
            reason,
            ..
        } = self.take_phase()
        else {
            unreachable!()
        };
        self.receipts.record(&self.canonical_dir, attempt.receipt);
        self.phase = match plan {
            ClosePlan::Retired(frozen) => {
                return self
                    .enter_retired(frozen)
                    .1
                    .with_teardown(Some(attempt.stop), launch);
            }
            ClosePlan::Sealed(frozen) => {
                let msg = reason
                    .unwrap_or(ExitReason::SupervisorDropped)
                    .into_message();
                SlotPhase::Sealed {
                    frozen,
                    reason: msg,
                }
            }
            ClosePlan::Stopped(authority) => SlotPhase::Stopped { authority },
            ClosePlan::Failed(kept) => {
                self.tailnet.set_pending_restart();
                let msg = reason
                    .unwrap_or(ExitReason::SupervisorDropped)
                    .into_message();
                SlotPhase::Failed {
                    authority: kept,
                    reason: msg,
                }
            }
        };
        let _ = self.maybe_settle_pending();
        StepOutcome::plain(ApplyResult::Applied, SlotEffect::RepublishAndNotify)
            .with_teardown(Some(attempt.stop), launch)
    }

    fn prepare_start_current(&mut self, env: &DialEnv, opts: &SockOpts) -> SameSlotDecision {
        match &self.phase {
            SlotPhase::Retired { .. } | SlotPhase::Sealed { .. } => SameSlotDecision::Terminal,
            SlotPhase::Closing { attempt, .. } => {
                SameSlotDecision::AssistTeardown(attempt.teardown())
            }
            SlotPhase::Active { gen_env, .. } => {
                gen_env.swap(env, opts);
                SameSlotDecision::Kept
            }
            SlotPhase::Staged { .. } | SlotPhase::Stopped { .. } | SlotPhase::Failed { .. } => {
                SameSlotDecision::Ready
            }
        }
    }

    fn prepare_same_slot_commit(
        &mut self,
        target: CommitTarget,
        [current, candidate]: [&NodeIdentity; 2],
        lease: &AtomicBool,
        env: &DialEnv,
        opts: &SockOpts,
    ) -> (SameSlotDecision, bool, Retired) {
        let can_keep = current == candidate;
        match &self.phase {
            SlotPhase::Retired { .. } => (SameSlotDecision::Terminal, false, Retired::default()),
            SlotPhase::Closing { attempt, .. } => (
                SameSlotDecision::AssistTeardown(attempt.teardown()),
                false,
                Retired::default(),
            ),
            SlotPhase::Sealed { .. } => (SameSlotDecision::Ready, false, Retired::default()),
            SlotPhase::Active { gen_env, .. } if can_keep && target == CommitTarget::Running => {
                gen_env.swap(env, opts);
                self.consume_lease(lease);
                (SameSlotDecision::Kept, false, Retired::default())
            }
            SlotPhase::Active { .. } => {
                let (teardown, transitioned, revoked) =
                    self.declare_teardown(TeardownEvent::Admin {
                        target: ClosingTarget::Stopped,
                        reason: None,
                    });
                (
                    SameSlotDecision::AssistTeardown(teardown),
                    transitioned,
                    revoked,
                )
            }
            SlotPhase::Stopped { .. } if can_keep && target == CommitTarget::Stopped => {
                self.consume_lease(lease);
                (SameSlotDecision::Kept, false, Retired::default())
            }
            SlotPhase::Staged { .. } | SlotPhase::Stopped { .. } | SlotPhase::Failed { .. } => {
                (SameSlotDecision::Ready, false, Retired::default())
            }
        }
    }

    fn apply_fail(&mut self, attempt_id: u64, generation: u64, reason: ExitReason) -> StepOutcome {
        let (teardown, transitioned, revoked) = self.declare_teardown(TeardownEvent::AttemptFail {
            attempt_id,
            generation,
            reason,
        });
        if transitioned {
            let stop = teardown.into_stop();
            StepOutcome::plain(ApplyResult::Applied, SlotEffect::Notify)
                .with_teardown(stop, None)
                .with_revoked(revoked)
        } else {
            StepOutcome::rejected()
        }
    }

    fn apply_start(&mut self, req: StartRequest<'_>) -> StepOutcome {
        if let StartLease::Candidate(lease) = req.lease {
            self.consume_lease(lease);
        }
        if !self.phase.allows_entry() {
            return match req.lease {
                StartLease::Candidate(_) => self.refuse(START_REFUSED),
                StartLease::Current => StepOutcome::rejected(),
            };
        }
        let reset_tailnet = matches!(self.phase, SlotPhase::Failed { .. })
            || !self.tailnet.snapshot().is_unsettled();
        let authority = self.phase.authority();
        let authority = if reset_tailnet {
            let frozen = self.freeze();
            let origin = match authority {
                Authority::Guarded { origin, .. } => origin,
                Authority::Own | Authority::Frozen(_) => GuardOrigin::Restart,
            };
            Authority::Guarded { frozen, origin }
        } else {
            authority
        };
        self.generation = self.generation.wrapping_add(1);
        if reset_tailnet {
            self.tailnet = self.tailnet.reset_preserving_suffixes();
        }
        let mut attempt = req.attempt;
        attempt.generation = self.generation;
        self.phase = SlotPhase::Active {
            authority,
            attempt,
            launch: None,
            gen_env: req.gen_env,
            tunnel_ver: 0,
            tunnel: TunnelState::Starting,
        };
        StepOutcome::plain(
            ApplyResult::Started {
                generation: self.generation,
            },
            SlotEffect::RepublishAndNotify,
        )
    }

    fn apply_register_launch(
        &mut self,
        id: u64,
        generation: u64,
        launch: Arc<Launch>,
    ) -> StepOutcome {
        match self.take_phase() {
            SlotPhase::Active {
                authority,
                attempt,
                launch: None,
                gen_env,
                tunnel_ver,
                tunnel,
            } if attempt.id == id && generation == self.generation => {
                self.phase = SlotPhase::Active {
                    authority,
                    attempt,
                    launch: Some(launch),
                    gen_env,
                    tunnel_ver,
                    tunnel,
                };
                StepOutcome::plain(ApplyResult::Applied, SlotEffect::RepublishAndNotify)
            }
            other => {
                self.phase = other;
                StepOutcome::rejected().with_teardown(None, Some(launch))
            }
        }
    }

    fn apply_tunnel(
        &mut self,
        generation: u64,
        target_ver: u64,
        update: TunnelUpdate,
    ) -> StepOutcome {
        let cur_gen = self.generation;
        let mut before = None;
        let Some((cur_ver, slot)) = self.phase.tunnel_mut().filter(|_| generation == cur_gen)
        else {
            return StepOutcome::rejected();
        };
        let next = match update {
            TunnelUpdate::Ready(tunnel) => {
                if target_ver != *cur_ver {
                    return StepOutcome::rejected();
                }
                TunnelState::Ready(tunnel)
            }
            TunnelUpdate::NeedsLogin(login) => TunnelState::NeedsLogin(login),
            TunnelUpdate::Cleared => TunnelState::Starting,
        };
        if !matches!(next, TunnelState::Ready(_)) && !advance_target_ver(cur_ver, target_ver) {
            return StepOutcome::rejected();
        }
        if let TunnelState::Ready(old) = std::mem::replace(slot, next) {
            before = Some(old);
        }
        let revoked = self.tunnel_moved(before);
        self.maybe_confirm();
        StepOutcome::plain(ApplyResult::Applied, SlotEffect::RepublishAndNotify)
            .with_revoked(revoked)
    }

    fn apply_netmap(&mut self, generation: u64, json: &str, links: &[(IpAddr, u8)]) -> StepOutcome {
        if !self.is_active_gen(generation) {
            return StepOutcome::rejected();
        }
        let persist = match self.tailnet.plan_update(json, links) {
            Ok(persist) => persist,
            Err(err) => return StepOutcome::plain(ApplyResult::BadDigest(err), SlotEffect::None),
        };
        let snapshot = self.tailnet.snapshot();
        let confirmed = self.maybe_confirm();
        let effect = if confirmed || snapshot.digest.effective_state() == MeshState::NeedsLogin {
            SlotEffect::RepublishAndNotify
        } else {
            SlotEffect::Republish
        };
        StepOutcome::plain(ApplyResult::Applied, effect).with_persist(persist)
    }

    fn apply_configure_stopped(&mut self, lease: &AtomicBool) -> StepOutcome {
        self.consume_lease(lease);
        if !self.phase.allows_entry() {
            return self.refuse("stop refused");
        }
        if matches!(self.phase, SlotPhase::Failed { .. }) {
            self.tailnet.settle();
        }
        let authority = self.phase.authority();
        self.phase = SlotPhase::Stopped { authority };
        StepOutcome::plain(ApplyResult::Applied, SlotEffect::RepublishAndNotify)
    }

    fn apply_adopt(&mut self, frozen: Arc<FrozenClaims>) -> StepOutcome {
        let SlotPhase::Staged { authority } = &mut self.phase else {
            return StepOutcome::rejected();
        };
        *authority = Authority::Guarded {
            frozen,
            origin: GuardOrigin::Handover,
        };
        StepOutcome::plain(ApplyResult::Applied, SlotEffect::Republish)
    }

    fn apply_reopen(&mut self, lease: &AtomicBool) -> StepOutcome {
        if !self.phase.is_sealed_terminal() || !self.consume_lease(lease) {
            return self.refuse("reopen refused");
        }
        let SlotPhase::Sealed { frozen, .. } = self.take_phase() else {
            unreachable!()
        };
        self.tailnet = self.tailnet.reset_preserving_suffixes();
        self.phase = SlotPhase::Stopped {
            authority: Authority::Guarded {
                frozen,
                origin: GuardOrigin::Handover,
            },
        };
        StepOutcome::plain(ApplyResult::Applied, SlotEffect::RepublishAndNotify)
    }

    fn enter_retired(&mut self, frozen: Arc<FrozenClaims>) -> (Arc<FrozenClaims>, StepOutcome) {
        self.phase = SlotPhase::Retired {
            frozen: frozen.clone(),
        };
        (
            frozen,
            StepOutcome::plain(ApplyResult::Applied, SlotEffect::RepublishAndNotify),
        )
    }

    fn retire(&mut self, revoked: Revoked) -> (Arc<FrozenClaims>, StepOutcome) {
        let closed = self.finish_close(revoked);
        match &self.phase {
            SlotPhase::Retired { frozen } => (frozen.clone(), closed),
            SlotPhase::Staged { .. }
            | SlotPhase::Stopped { .. }
            | SlotPhase::Failed { .. }
            | SlotPhase::Sealed { .. } => self.enter_retired(self.freeze()),
            SlotPhase::Active { .. } | SlotPhase::Closing { .. } => {
                unreachable!("retirement must be declared before revocation")
            }
        }
    }

    /// Single transition function for ALL slot events: leases, lifecycle, versioned tunnel state,
    /// receipts, authority transitions, and netmap digests.
    fn apply(&mut self, event: SlotEvent<'_>) -> StepOutcome {
        match event {
            SlotEvent::Acquire(kind) => {
                let allowed = match kind {
                    AcquireKind::NewSlot => !self.phase.is_retired(),
                    AcquireKind::ReuseHealthy => !self.phase.is_unhealthy(),
                };
                if !allowed {
                    return StepOutcome::rejected();
                }
                self.staged_leases += 1;
                StepOutcome::plain(ApplyResult::LeaseAcquired, SlotEffect::None)
            }
            SlotEvent::Release { lease } => {
                if !self.consume_lease(lease) {
                    return StepOutcome::plain(ApplyResult::Applied, SlotEffect::None);
                }
                let effect = if self.maybe_settle_pending() {
                    SlotEffect::Republish
                } else {
                    SlotEffect::None
                };
                StepOutcome::plain(ApplyResult::Applied, effect)
            }
            SlotEvent::Start(req) => self.apply_start(req),
            SlotEvent::RegisterLaunch {
                id,
                generation,
                launch,
            } => self.apply_register_launch(id, generation, launch),
            SlotEvent::Tunnel {
                generation,
                target_ver,
                update,
            } => self.apply_tunnel(generation, target_ver, update),
            SlotEvent::Netmap {
                generation,
                json,
                links,
            } => self.apply_netmap(generation, json, links),
            SlotEvent::RefreshLinks { links } => {
                if !self.phase.is_active() {
                    return StepOutcome::rejected();
                }
                self.tailnet.refresh_links(links);
                StepOutcome::plain(ApplyResult::Applied, SlotEffect::Republish)
            }
            SlotEvent::Fail {
                attempt_id,
                generation,
                reason,
            } => self.apply_fail(attempt_id, generation, reason),
            SlotEvent::ConfigureStopped { lease } => self.apply_configure_stopped(lease),
            SlotEvent::Adopt(frozen) => self.apply_adopt(frozen),
            SlotEvent::Reopen { lease } => self.apply_reopen(lease),
        }
    }
}

struct SlotInner {
    state: Mutex<SlotState>,
    view: ArcSwap<PublishedView>,
    store: Arc<crate::remembered::SuffixStore>,
    notify: Notify,
    events: watch::Sender<u64>,
    traffic: ArcSwap<(u64, Vec<crate::control::Traffic>)>,
    traffic_sampling: Arc<Semaphore>,
    tasks: Tasks,
    probes: Probes,
}

#[path = "slot_access.rs"]
mod access;
#[path = "slot_inbound.rs"]
mod inbound;
pub(crate) use access::{SlotDeferred, TunnelGenErr};
pub use inbound::Inbound;

#[path = "slot_names.rs"]
mod names;
pub(crate) use names::NameErr;

#[cfg(test)]
#[path = "slot_tests.rs"]
mod tests;
