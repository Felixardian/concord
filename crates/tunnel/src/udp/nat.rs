use dashmap::mapref::entry::Entry;
use tokio::task::coop::consume_budget;

use super::assoc::AssocScope;
use super::session::{aborted, dispatch, send};
use super::*;
use crate::intercept::{ConnInterceptor, SERVER_NAME_WAIT};
use crate::sniff::opens_quic;
use crate::tcp::DIAL_TIMEOUT;

pub(super) enum FlowSlot {
    Created(Arc<Flow>),
    Existing(Arc<Flow>),
}

pub(super) struct BoundFlow {
    flow: Arc<Flow>,
    session: Arc<Session>,
    target: UdpTarget,
}

pub(super) struct FlowInit {
    pub(super) runtime: Arc<Runtime>,
    pub(super) flow: Arc<Flow>,
    pub(super) scope: Option<Arc<AssocScope>>,
    pub(super) id: FlowId,
    pub(super) state: FlowState,
    /// Its first datagram opens a QUIC connection.
    pub(super) quic: bool,
    pub(super) reply: Arc<dyn UdpReply>,
    pub(super) closing: CancellationToken,
}

#[derive(Clone, Copy, Debug)]
pub struct ConnectionMemory {
    pub open: usize,
    pub udp_flows: usize,
    pub nat_slots: usize,
    pub record_bytes: Option<u64>,
    pub udp_state_bytes: Option<u64>,
}

impl ConnectionMemory {
    fn new(open: usize, udp_flows: usize, nat_slots: usize) -> Self {
        let bytes = |count: usize, size: usize| (count as u64).checked_mul(size as u64);
        Self {
            open,
            udp_flows,
            nat_slots,
            record_bytes: bytes(open, size_of::<concord_common::ConnRecord>()),
            udp_state_bytes: bytes(udp_flows, size_of::<Flow>())
                .and_then(|flows| flows.checked_add(bytes(nat_slots, size_of::<SessionSlot>())?)),
        }
    }
}

pub(crate) struct UdpNat {
    /// How many flows the table holds, and how many targets one fixed-target listener holds.
    pub(crate) max_flows: usize,
    pub(super) flows: DashMap<FlowId, Arc<Flow>>,
    pub(super) recency: Mutex<BTreeMap<u32, VecDeque<Recent>>>,
    pub(super) slots: DashMap<SessionKey, SessionSlot>,
    departed: AtomicUsize,
    pub(super) started: Instant,
    pub(super) scanning: AtomicBool,
    /// The scanner's next sweep, never later than any entry's end; `u32::MAX` for none.
    pub(super) sweep_at: AtomicU32,
    pub(super) sweep_sooner: Notify,
    #[cfg(test)]
    pub(super) before_plain_publish: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl Default for UdpNat {
    fn default() -> Self {
        UdpNat::with_max_flows(MAX_FLOWS)
    }
}

/// Tells the reply the session ended once its teardown is over, even if a step unwound.
struct EndNotice<'a>(&'a Session);

impl Drop for EndNotice<'_> {
    fn drop(&mut self) {
        self.0.reply.session_ended();
    }
}

impl UdpNat {
    pub(crate) fn with_max_flows(max_flows: usize) -> Self {
        UdpNat {
            max_flows,
            flows: DashMap::default(),
            recency: Mutex::default(),
            slots: DashMap::default(),
            departed: AtomicUsize::default(),
            started: Instant::now(),
            scanning: AtomicBool::default(),
            sweep_at: AtomicU32::new(u32::MAX),
            sweep_sooner: Notify::default(),
            #[cfg(test)]
            before_plain_publish: Mutex::default(),
        }
    }

    pub(crate) fn memory_usage(&self, open: usize) -> ConnectionMemory {
        ConnectionMemory::new(open, self.flows.len(), self.slots.len())
    }

    pub(super) fn now(&self) -> u32 {
        idle::seconds(self.started.elapsed())
    }

    pub(super) fn sweep_by(&self, at: u32) {
        if self.sweep_at.fetch_min(at, Ordering::AcqRel) > at {
            self.sweep_sooner.notify_one();
        }
    }

    /// Ends the scanner's sleep once nothing is left to expire: shutdown waits for it.
    fn release_scanner(&self) {
        if self.flows.is_empty() && self.slots.is_empty() {
            self.sweep_by(0);
        }
    }

    pub(super) fn take_flow(
        &self,
        id: &FlowId,
        ptr: *const Flow,
    ) -> Option<(Arc<Flow>, Option<FlowBinding>)> {
        let mut binding = None;
        let (_, flow) = self.flows.remove_if(id, |_, cur| {
            std::ptr::eq(Arc::as_ptr(cur), ptr) && binding.replace(cur.take_for_retire()).is_none()
        })?;
        self.departed.fetch_add(1, Ordering::Relaxed);
        Some((flow, binding?))
    }

    pub(super) fn retire_flow_instance(&self, id: &FlowId, flow: &Arc<Flow>) {
        let binding = self
            .take_flow(id, Arc::as_ptr(flow))
            .map_or_else(|| flow.take_for_retire(), |(_, binding)| binding);
        flow.finish_retire(binding);
    }

    /// Marks `session` ended and removes any matching `Ready` slot under the same slot lock
    /// that `publish_once` holds, then tears down its bound flows and transport once.
    pub(super) fn end_session(&self, session: &Session) {
        let entry = self.slots.entry(session.key.clone());
        let first = session.claim_end(|| {
            if let Entry::Occupied(e) = entry
                && e.get().is_ready_ptr(session)
            {
                e.remove();
            }
        });
        if !first {
            return;
        }
        if session
            .scope
            .as_ref()
            .is_some_and(|scope| scope.upgrade().is_none_or(|scope| scope.0.is_cancelled()))
        {
            session.end(ConnEnd::new(EndReason::Local));
        }
        let _notice = EndNotice(session);
        let flows = lock(&session.flows).take().unwrap_or_default();
        for (id, weak) in flows {
            if let Some(flow) = weak.upgrade() {
                self.retire_flow_instance(&id, &flow);
            }
        }
        session.inner.close();
        self.release_scanner();
    }

    pub(super) fn get_or_create_flow(
        &self,
        id: FlowId,
        make_flow: impl FnOnce() -> Arc<Flow>,
    ) -> FlowSlot {
        let (slot, recent) = match self.flows.entry(id.clone()) {
            Entry::Occupied(entry) => (FlowSlot::Existing(entry.get().clone()), None),
            Entry::Vacant(entry) => {
                let flow = make_flow();
                let tick = flow.last_active.load(Ordering::Relaxed);
                let recent = Recent {
                    id,
                    flow: Arc::downgrade(&flow),
                };
                entry.insert(flow.clone());
                (FlowSlot::Created(flow), Some((tick, recent)))
            }
        };
        if let Some((tick, recent)) = recent {
            // Judged, taken and queued under one lock: two inserters never take for the same
            // excess, and the new flow, queued last, is not the one to go.
            let victim = {
                let mut recency = lock(&self.recency);
                let held = self.flows.len();
                if self.departed.load(Ordering::Relaxed) > held {
                    self.forget_departed(&mut recency);
                }
                let full = held > self.max_flows;
                let victim = full.then(|| self.take_oldest(&mut recency)).flatten();
                recency.entry(tick).or_default().push_back(recent);
                victim
            };
            if let Some((flow, binding)) = victim {
                forget_round_flow();
                flow.finish_retire(binding);
            }
        }
        slot
    }

    /// One eviction per insert into a full table, as sing-tun's freelru (sing
    /// `contrab/freelru/lru.go:556-561`); a packet only stores the clock, so a flow active since
    /// it was queued is moved here to its newer tick.
    fn take_oldest(
        &self,
        recency: &mut BTreeMap<u32, VecDeque<Recent>>,
    ) -> Option<(Arc<Flow>, Option<FlowBinding>)> {
        let victim = pop_eviction_victim(recency, |id, ptr| {
            let cur = self.flows.get(id)?;
            std::ptr::eq(Arc::as_ptr(&*cur), ptr).then(|| cur.last_active.load(Ordering::Relaxed))
        })?;
        self.take_flow(&victim.id, victim.flow.as_ptr())
    }

    #[cfg(test)]
    pub(super) fn evict_oldest(&self) {
        let victim = self.take_oldest(&mut lock(&self.recency));
        if let Some((flow, binding)) = victim {
            flow.finish_retire(binding);
        }
    }

    pub(super) fn forget_departed(&self, recency: &mut BTreeMap<u32, VecDeque<Recent>>) {
        self.departed.store(0, Ordering::Relaxed);
        recency.retain(|_, queued| {
            queued.retain(|recent| recent.flow.strong_count() > 0);
            !queued.is_empty()
        });
    }
}

/// A queued tick is never later than the flow's last activity, so the first entry still current
/// is the oldest of all.
fn pop_eviction_victim(
    recency: &mut BTreeMap<u32, VecDeque<Recent>>,
    active_of: impl Fn(&FlowId, *const Flow) -> Option<u32>,
) -> Option<Recent> {
    while let Some(mut first) = recency.first_entry() {
        let tick = *first.key();
        let recent = first.get_mut().pop_front();
        if first.get().is_empty() {
            first.remove();
        }
        let Some(recent) = recent else {
            continue;
        };
        let Some(active) = active_of(&recent.id, recent.flow.as_ptr()) else {
            continue;
        };
        if active == tick {
            return Some(recent);
        }
        recency.entry(active).or_default().push_back(recent);
    }
    None
}

pub(super) struct Recent {
    id: FlowId,
    flow: Weak<Flow>,
}

pub(crate) fn handle(
    inner: &Arc<Inner>,
    flow: UdpFlow<'_>,
    payload: UdpPayload<'_>,
    reply: &Arc<dyn UdpReply>,
) {
    handle_scoped(inner, None, flow, payload, reply);
}

/// `scope` is the association a new flow belongs to; its key is its own by `conn`.
pub(super) fn handle_scoped(
    inner: &Arc<Inner>,
    scope: Option<&Arc<AssocScope>>,
    flow: UdpFlow<'_>,
    payload: UdpPayload<'_>,
    reply: &Arc<dyn UdpReply>,
) {
    if !inner.handles(flow.inbound.kind) {
        return;
    }
    let (cached, lease) = take_round_flow(flow.src, flow.conn, &flow.dst);
    let (id, known) = match cached {
        Some(cached) => cached,
        None => {
            let id = FlowId::of(&flow);
            let found = inner.nat.flows.get(&id).map(|known| known.clone());
            match found {
                Some(known) => (id, known),
                None => {
                    if let Some(entered) = inner.enter(flow.inbound.kind) {
                        let scope = scope.cloned();
                        start_flow(
                            inner,
                            entered,
                            scope,
                            id,
                            flow.meta(),
                            payload,
                            reply.clone(),
                        );
                    }
                    return;
                }
            }
        }
    };
    let now = lease.now.unwrap_or_else(|| inner.nat.now());
    deliver_at(inner, now, &known, payload, reply);
    lease.keep(id, known);
}

pub(super) fn deliver(
    inner: &Arc<Inner>,
    flow: &Flow,
    payload: UdpPayload<'_>,
    reply: &Arc<dyn UdpReply>,
) {
    deliver_at(inner, inner.nat.now(), flow, payload, reply);
}

fn deliver_at(
    inner: &Arc<Inner>,
    now: u32,
    flow: &Flow,
    payload: UdpPayload<'_>,
    reply: &Arc<dyn UdpReply>,
) {
    if let Some((session, target)) = flow.ready_or_queue(now, payload.as_slice()) {
        session.update_reply(reply);
        send(inner, &session, now, payload, target);
    }
}

fn prepare_flow_state(runtime: &Runtime, meta: FlowMeta) -> Option<(FlowState, Option<QuicPlan>)> {
    let mut state = FlowState::new(meta);
    if !state.valid() {
        tracing::warn!(
            "[Metadata] not valid: {} --> {}",
            state.meta.src,
            state.meta.dst
        );
        return None;
    }
    if let Err(err) = pre_handle(&mut state.clone(), &runtime.dns) {
        tracing::debug!("[Metadata PreHandle] error: {err}");
        return None;
    }

    let plan = runtime
        .sniffer
        .enabled()
        .then(|| runtime.sniffer.plan_udp(&state.sniff_target()))
        .flatten();
    Some((state, plan))
}

fn build_flow(inner: &Inner, plan: Option<QuicPlan>, idle: Duration) -> Arc<Flow> {
    let sniff = plan.map_or(SniffState::Idle, |plan| SniffState::Waiting {
        sniffer: plan.into_sniffer(),
        deadline: Instant::now() + QUIC_WAIT,
    });
    Flow::new(inner.nat.now(), sniff, idle)
}

fn spawn_established(inner: &Arc<Inner>, init: FlowInit) {
    sweep_by(inner, init.flow.end());
    inner.tasks.spawn_to_end(establish(inner.clone(), init));
}

fn start_flow(
    inner: &Arc<Inner>,
    (runtime, closing): (Arc<Runtime>, CancellationToken),
    scope: Option<Arc<AssocScope>>,
    id: FlowId,
    meta: FlowMeta,
    payload: UdpPayload<'_>,
    reply: Arc<dyn UdpReply>,
) {
    let Some((state, plan)) = prepare_flow_state(&runtime, meta) else {
        return;
    };
    let idle = idle_for(id.dst.port(), payload.as_slice());
    let quic = opens_quic(payload.as_slice());
    let slot = inner
        .nat
        .get_or_create_flow(id.clone(), move || build_flow(inner, plan, idle));
    let (flow, created) = match slot {
        FlowSlot::Existing(flow) => (flow, false),
        FlowSlot::Created(flow) => (flow, true),
    };
    deliver(inner, &flow, payload, &reply);
    if created {
        spawn_established(
            inner,
            FlowInit {
                runtime,
                flow,
                scope,
                id,
                state,
                quic,
                reply,
                closing,
            },
        );
    }
}

pub(super) async fn establish(inner: Arc<Inner>, mut init: FlowInit) {
    let closing = init.closing.clone();
    let scope = init.scope.clone();
    let flow = init.flow.clone();
    let set_up = async {
        finish_sniffing(&init.flow, &mut init.state).await;
        sweep_by(&inner, init.flow.end());
        if !matches!(*read(&init.flow.phase), FlowPhase::Setting) {
            return Ok(());
        }
        let _ = pre_handle(&mut init.state, &init.runtime.dns);
        if let Some(slot) = inner.interceptor.load_full()
            && drops_quic(&*slot.0, &init).await
        {
            return Err(io::Error::other("QUIC dropped for MITM"));
        }
        connect(&inner, &mut init).await
    };
    let set_up = until_cancelled(&closing, set_up);
    let res = match &scope {
        Some(scope) => until_cancelled(&scope.0, set_up).await.flatten(),
        None => set_up.await,
    };
    if !matches!(res, Some(Ok(()))) {
        if let Some(Err(err)) = res {
            tracing::debug!(
                "[UDP] {} --> {} failed: {err}",
                init.state.source_detail(),
                init.state.remote_text()
            );
        }
        inner.nat.retire_flow_instance(&init.id, &flow);
        inner.nat.release_scanner();
    }
}

async fn drops_quic(interceptor: &dyn ConnInterceptor, init: &FlowInit) -> bool {
    let mut known = init.state.intercept();
    if interceptor.drop_quic(&known) {
        return true;
    }
    if !init.quic || !interceptor.reads_quic_name(&known) {
        return false;
    }
    let Some(sniffed) = server_name(&init.flow).await else {
        return false;
    };
    known.name.sniff(sniffed.host());
    interceptor.drop_quic(&known)
}

/// Read for the interceptor alone; the flow is not routed by it.
async fn server_name(flow: &Flow) -> Option<SniffOutcome> {
    {
        let mut pending = lock(&flow.pending);
        let Pending { queue, sniff } = &mut *pending;
        *sniff = SniffState::Waiting {
            sniffer: Box::new(QuicSniffer::for_name()),
            deadline: Instant::now() + SERVER_NAME_WAIT,
        };
        for queued in queue.iter() {
            if sniff.feed(queued.as_slice()).is_some() {
                break;
            }
        }
    }
    sniffed(flow).await
}

async fn sniffed(flow: &Flow) -> Option<SniffOutcome> {
    loop {
        let notified = flow.sniffed.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let deadline = match &lock(&flow.pending).sniff {
            SniffState::Waiting { deadline, .. } => *deadline,
            _ => break,
        };
        // A wake may be left from an earlier sniffer.
        if timeout_at(deadline, notified).await.is_err() {
            break;
        }
    }
    let prev = std::mem::replace(&mut lock(&flow.pending).sniff, SniffState::Idle);
    match prev {
        SniffState::Done(outcome) => Some(outcome),
        SniffState::Idle | SniffState::Waiting { .. } => None,
    }
}

pub(super) async fn finish_sniffing(flow: &Flow, state: &mut FlowState) {
    if let Some(outcome) = sniffed(flow).await {
        flow.idle
            .store(idle::seconds(idle::QUIC_IDLE), Ordering::Relaxed);
        outcome.apply(&mut state.sniff_target());
    }
}

pub(super) fn bind_flow_to_session(
    flow: Arc<Flow>,
    id: &FlowId,
    session: Arc<Session>,
    target: UdpTarget,
    reply: &Arc<dyn UdpReply>,
) -> Option<BoundFlow> {
    let _occupant;
    let mut phase = write(&flow.phase);
    if !matches!(*phase, FlowPhase::Setting) {
        return None;
    }
    let mut guard = lock(&session.flows);
    let flows = guard.as_mut()?;
    _occupant = flows.get(id).and_then(Weak::upgrade);
    if _occupant
        .as_ref()
        .is_some_and(|c| !matches!(*read(&c.phase), FlowPhase::Retired))
    {
        return None;
    }
    flows.insert(id.clone(), Arc::downgrade(&flow));
    drop(guard);
    session
        .idle
        .fetch_max(flow.idle.load(Ordering::Relaxed), Ordering::Relaxed);
    let restore = id.dst.ip().and_then(|origin| {
        let (ip, origin) = (unmap(target.addr.ip()), unmap(origin));
        session.map_target(ip, origin).then_some((ip, origin))
    });
    session.update_reply(reply);
    *phase = FlowPhase::Active(
        FlowBinding {
            session: session.clone(),
            id: id.clone(),
            restore,
        },
        ActiveState::Bound,
    );
    drop(phase);
    Some(BoundFlow {
        flow,
        session,
        target,
    })
}

pub(super) async fn connect(inner: &Arc<Inner>, init: &mut FlowInit) -> io::Result<()> {
    let live = init.runtime.live();
    let mut decision = route(&mut init.state, &init.runtime, &live, Touch::Yes)
        .await
        .inspect_err(|err| {
            tracing::warn!("[UDP] Parse metadata failed: {err}");
        })?;

    let deadline = Instant::now() + DIAL_TIMEOUT;
    let preparing = datagram_target(&init.runtime, &init.state, &mut decision, deadline);
    let (target, queries) =
        concord_common::query_trail::traced(timeout_at(deadline, preparing)).await;
    init.state.note_queries(queries);
    let (target, via) = target??;
    let spec = session::SessionSpec {
        state: &init.state,
        conn: init.id.conn,
        decision: &decision,
        live: &live,
        reply: &init.reply,
        scope: init.scope.as_ref(),
        target,
        via,
        closing: &init.closing,
        deadline,
    };
    let outbounds = &init.runtime.outbounds;
    let tap = (init.quic && decision.smart)
        .then(|| {
            let traffic = outbounds.smart_traffic(&init.state.meta, init.state.host.as_deref());
            outbounds.smart_flow(&decision.chain, traffic)
        })
        .flatten();
    connect_and_flush(inner, &init.runtime, &init.flow, &init.id, tap, &spec).await
}

pub(super) async fn connect_and_flush(
    inner: &Arc<Inner>,
    runtime: &Arc<Runtime>,
    flow: &Arc<Flow>,
    id: &FlowId,
    tap: Option<SmartFlow>,
    spec: &session::SessionSpec<'_>,
) -> io::Result<()> {
    let started = Instant::now();
    let (session, target) = session_for(inner, runtime, spec).await?;
    if let Some(tap) = tap {
        let tap = tap.with_handshake(true);
        tap.dial_took(started.elapsed());
        tap.on_upload();
        let _ = flow.tap.set(Box::new(tap));
    }
    let bound = bind_flow_to_session(flow.clone(), id, session.clone(), target, spec.reply);
    let Some(bound) = bound else {
        sweep_by(inner, idle::end(&session.last_active, &session.idle));
        return Err(aborted());
    };
    flush_bound(inner, &bound)
        .await
        .then_some(())
        .ok_or_else(aborted)
}

/// Everything queued so far goes first and in order, and new arrivals keep
/// queueing until the queue is seen empty under the lock that publishes `ready`.
/// A datagram the wire is not ready for waits in the session's overflow, as any other does.
pub(super) async fn flush_bound(inner: &Arc<Inner>, bound: &BoundFlow) -> bool {
    let flow = &bound.flow;
    loop {
        let batch = {
            let mut pending = lock(&flow.pending);
            if pending.queue.is_empty() {
                let mut phase = write(&flow.phase);
                let FlowPhase::Active(_, active @ ActiveState::Bound) = &mut *phase else {
                    return false;
                };
                *active = ActiveState::Ready(bound.target);
                return true;
            }
            if !matches!(*read(&flow.phase), FlowPhase::Active(_, ActiveState::Bound)) {
                return false;
            }
            std::mem::take(&mut pending.queue)
        };
        for queued in batch {
            if !dispatch(inner, &bound.session, queued, bound.target) {
                return false;
            }
        }
        bound
            .session
            .last_active
            .store(inner.nat.now(), Ordering::Relaxed);
        consume_budget().await;
    }
}

#[cfg(test)]
mod memory_tests {
    use super::*;

    #[test]
    fn connection_memory_sizes_each_record_and_slot_once() {
        let usage = ConnectionMemory::new(2, 3, 5);
        assert_eq!(
            usage.record_bytes,
            Some(2 * size_of::<concord_common::ConnRecord>() as u64)
        );
        assert_eq!(
            usage.udp_state_bytes,
            Some((3 * size_of::<Flow>() + 5 * size_of::<SessionSlot>()) as u64)
        );
    }
}
