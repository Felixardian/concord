use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use concord_common::mesh::MeshState;
#[cfg(test)]
use concord_common::sync::lock;
use concord_common::{DialEnv, SockOpts, Tasks};
use concord_platform::Platform;
use concord_tailscale::Digest;
use tokio::sync::{Notify, Semaphore, watch};
use tokio_util::sync::CancellationToken;

use crate::launch::{Attempt, Launch};
use crate::probe::Probes;
use crate::remembered::SuffixWrite;
pub use crate::slot_view::StagedGuard;
pub(crate) use crate::slot_view::{
    AcquireKind, AddrVerdict, ApplyResult, Authority, Close, CommitTarget, DirReceipts, ExitReason,
    FrozenClaims, GenerationEnv, GuardOrigin, HeldName, LifecycleReceipt, PublishedView, SlotEvent,
    StartLease, StartRequest, TunnelUpdate, ViewPermit, ViewStatus,
};
use crate::slot_view::{
    SlotEffect, SlotPhase, StepOutcome, TunnelState, advance_target_ver, bump_watch,
};
use crate::tailnet::Tailnet;
use crate::tunnel::Tunnel;

/// Per-profile tailnet generation: sole lifecycle authority binding node phase, tunnel readiness,
/// shutdown receipts, DNS claims, DNS exchange, and the built-in `TAILSCALE` outbound.
#[derive(Clone)]
pub struct TailnetSlot(Arc<SlotInner>);

struct SlotState {
    generation: u64,
    rev: u64,
    phase: SlotPhase,
    tailnet: Tailnet,
    staged_leases: usize,
    canonical_dir: PathBuf,
    receipts: DirReceipts,
    inbound: inbound::Admission,
}

impl SlotState {
    fn view(&self) -> PublishedView {
        let snapshot = self.tailnet.snapshot();
        let authority = self.phase.authority();
        let login = self.phase.tunnel_login();
        let needs_login = login.is_some() || snapshot.state() == MeshState::NeedsLogin;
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
    /// `NodeSlot` gate, which from then on refuses a call judged under an earlier view.
    fn bump_rev(&mut self) {
        self.rev = self.rev.wrapping_add(1);
        if let SlotPhase::Active { attempt, .. } = &self.phase {
            attempt.node.set_rev(self.rev);
        }
    }

    fn freeze(&self) -> Arc<FrozenClaims> {
        let mut layers = Vec::new();
        let cur = self.tailnet.snapshot();
        if !cur.claims.is_empty() {
            layers.push(cur);
        }
        let mut names = self.tailnet.current_suffixes();
        if let Some(prev) = self.phase.authority().frozen() {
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
            && self.tailnet.snapshot().state() == MeshState::Running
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

    /// Whether the slot still holds the start that made `generation`, running or ended.
    fn is_attempt(&self, generation: u64) -> bool {
        generation == self.generation && self.phase.attempt().is_some()
    }

    /// The caller publishes before it releases the lock, so the node takes no further call by the
    /// time the new view is out. A node that ended by itself fails for its own reason.
    fn close(&mut self, to: Close) -> StepOutcome {
        let frozen = self.freeze();
        let revoked = self.detach_ready();
        let (authority, attempt, launch, ended) = match self.take_phase() {
            SlotPhase::Active {
                authority,
                attempt,
                launch,
                ..
            } => (authority, attempt, launch, None),
            SlotPhase::Ended {
                authority,
                attempt,
                launch,
                reason,
            } => (authority, attempt, launch, Some(reason)),
            other => {
                self.phase = other;
                return StepOutcome::plain(ApplyResult::Applied, SlotEffect::None);
            }
        };
        attempt.node.revoke();
        self.receipts.record(&self.canonical_dir, attempt.receipt);
        let authority = match authority {
            Authority::Guarded { origin, .. } => Authority::Guarded {
                frozen: frozen.clone(),
                origin,
            },
            other => other,
        };
        self.phase = match (to, ended) {
            (Close::Retired, _) => SlotPhase::Retired { frozen },
            (_, Some(reason)) => self.failed(authority, reason),
            (Close::Failed(reason), None) => self.failed(authority, reason.into_message()),
            (Close::Stopped, None) => SlotPhase::Stopped { authority },
        };
        let _ = self.maybe_settle_pending();
        StepOutcome::plain(ApplyResult::Applied, SlotEffect::RepublishAndNotify)
            .with_teardown(Some(attempt.stop), launch)
            .with_revoked(revoked)
    }

    /// A node that failed before it took over from another goes on refusing what that one held.
    fn failed(&mut self, authority: Authority, reason: String) -> SlotPhase {
        if let Authority::Guarded {
            frozen,
            origin: GuardOrigin::Handover,
        } = authority
        {
            return SlotPhase::Sealed { frozen, reason };
        }
        self.tailnet.set_pending_restart();
        SlotPhase::Failed { authority, reason }
    }

    fn keep_running(&mut self, lease: Option<&AtomicBool>, env: &DialEnv, opts: &SockOpts) -> bool {
        let SlotPhase::Active { gen_env, .. } = &self.phase else {
            return false;
        };
        gen_env.swap(env, opts);
        if let Some(lease) = lease {
            self.consume_lease(lease);
        }
        true
    }

    /// Takes the ended node out of use and leaves its claims published until `close`.
    fn apply_fail(&mut self, generation: u64, reason: ExitReason) -> StepOutcome {
        if !self.is_attempt(generation) {
            return StepOutcome::rejected();
        }
        let revoked = self.detach_ready();
        match self.take_phase() {
            SlotPhase::Active {
                authority,
                attempt,
                launch,
                ..
            } => {
                attempt.node.revoke();
                let stop = attempt.stop.clone();
                self.phase = SlotPhase::Ended {
                    authority,
                    attempt,
                    launch,
                    reason: reason.into_message(),
                };
                StepOutcome::plain(ApplyResult::Applied, SlotEffect::Notify)
                    .with_teardown(Some(stop), None)
                    .with_revoked(revoked)
            }
            other => {
                self.phase = other;
                StepOutcome::rejected()
            }
        }
    }

    fn apply_start(&mut self, req: StartRequest<'_>) -> StepOutcome {
        if let StartLease::Candidate(lease) = req.lease {
            self.consume_lease(lease);
        }
        if !self.phase.allows_entry() {
            return StepOutcome::rejected();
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

    fn apply_register_launch(&mut self, generation: u64, launch: Arc<Launch>) -> StepOutcome {
        match self.take_phase() {
            SlotPhase::Active {
                authority,
                attempt,
                launch: None,
                gen_env,
                tunnel_ver,
                tunnel,
            } if generation == self.generation => {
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

    fn apply_digest(
        &mut self,
        generation: u64,
        digest: Arc<Digest>,
        links: &[(IpAddr, u8)],
    ) -> StepOutcome {
        if !self.is_active_gen(generation) {
            return StepOutcome::rejected();
        }
        let persist = self.tailnet.plan_update(digest, links);
        let snapshot = self.tailnet.snapshot();
        let confirmed = self.maybe_confirm();
        let effect = if confirmed || snapshot.state() == MeshState::NeedsLogin {
            SlotEffect::RepublishAndNotify
        } else {
            SlotEffect::Republish
        };
        StepOutcome::plain(ApplyResult::Applied, effect).with_persist(persist)
    }

    fn apply_configure_stopped(&mut self, lease: &AtomicBool) -> StepOutcome {
        self.consume_lease(lease);
        if !self.phase.allows_entry() {
            return StepOutcome::rejected();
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
            return StepOutcome::rejected();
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

    fn retire(&mut self) -> StepOutcome {
        if self.phase.attempt().is_some() {
            return self.close(Close::Retired);
        }
        if self.phase.is_retired() {
            return StepOutcome::plain(ApplyResult::Applied, SlotEffect::None);
        }
        self.phase = SlotPhase::Retired {
            frozen: self.freeze(),
        };
        StepOutcome::plain(ApplyResult::Applied, SlotEffect::RepublishAndNotify)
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
            SlotEvent::RegisterLaunch { generation, launch } => {
                self.apply_register_launch(generation, launch)
            }
            SlotEvent::Tunnel {
                generation,
                target_ver,
                update,
            } => self.apply_tunnel(generation, target_ver, update),
            SlotEvent::Digest {
                generation,
                digest,
                links,
            } => self.apply_digest(generation, digest, links),
            SlotEvent::RefreshLinks { links } => {
                if !self.phase.is_active() {
                    return StepOutcome::rejected();
                }
                let effect = if self.tailnet.refresh_links(links) {
                    SlotEffect::Republish
                } else {
                    SlotEffect::None
                };
                StepOutcome::plain(ApplyResult::Applied, effect)
            }
            SlotEvent::Fail { generation, reason } => self.apply_fail(generation, reason),
            SlotEvent::ConfigureStopped { lease } => self.apply_configure_stopped(lease),
            SlotEvent::Adopt(frozen) => self.apply_adopt(frozen),
            SlotEvent::Reopen { lease } => self.apply_reopen(lease),
        }
    }
}

struct SlotInner {
    platform: Arc<dyn Platform>,
    state: Mutex<SlotState>,
    view: ArcSwap<PublishedView>,
    store: Arc<crate::remembered::SuffixStore>,
    notify: Notify,
    events: watch::Sender<u64>,
    traffic: ArcSwap<(u64, Vec<concord_tailscale::Traffic>)>,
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
