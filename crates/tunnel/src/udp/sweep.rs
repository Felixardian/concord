use super::*;

/// Every new entry and every shortened limit comes here; activity only moves an end later.
pub(super) fn sweep_by(inner: &Arc<Inner>, at: u32) {
    inner.nat.sweep_by(at);
    if !inner.nat.scanning.swap(true, Ordering::AcqRel) {
        inner.tasks.spawn_to_end(scan(inner.clone()));
    }
}

pub(super) async fn scan(inner: Arc<Inner>) {
    let nat = &inner.nat;
    loop {
        let at = nat.sweep_at.load(Ordering::Acquire);
        if at == u32::MAX {
            nat.scanning.swap(false, Ordering::AcqRel);
            if nat.sweep_at.load(Ordering::Acquire) == u32::MAX
                || nat.scanning.swap(true, Ordering::AcqRel)
            {
                return;
            }
        } else if nat.now() < at {
            let due = nat.started + Duration::from_secs(at.into());
            let _ = timeout_at(due, nat.sweep_sooner.notified()).await;
        } else {
            // Before the tables are read: an entry this sweep misses lowers it again.
            nat.sweep_at.swap(u32::MAX, Ordering::AcqRel);
            let next = sweep(nat);
            nat.sweep_at.fetch_min(next, Ordering::AcqRel);
        }
    }
}

fn sweep(nat: &UdpNat) -> u32 {
    let now = nat.now();
    let mut next = u32::MAX;
    let mut expired = |last_active: &AtomicU32, idle: &AtomicU32| {
        let end = idle::end(last_active, idle);
        if end > now {
            next = next.min(end);
        }
        end <= now
    };

    let mut expired_flows = Vec::new();
    nat.flows.retain(|_, flow| {
        let gone = expired(&flow.last_active, &flow.idle);
        if gone {
            expired_flows.push((flow.clone(), flow.take_for_retire()));
        }
        !gone
    });
    let expired_sessions: Vec<_> = nat
        .slots
        .iter()
        .filter_map(|slot| {
            let session = slot.value().ready()?;
            expired(&session.last_active, &session.idle).then(|| session.clone())
        })
        .collect();
    finish_expired(expired_flows, expired_sessions);
    nat.forget_departed(&mut lock(&nat.recency));
    next
}

pub(super) fn finish_expired(
    flows: Vec<(Arc<Flow>, Option<FlowBinding>)>,
    sessions: Vec<Arc<Session>>,
) {
    for (flow, binding) in flows {
        flow.finish_retire(binding);
    }
    for session in sessions {
        session.end(ConnEnd::new(EndReason::Timeout));
        session.close();
    }
}
