use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use concord_common::dial::{bounded, inherit};
use concord_common::idle::{IdlePool, IdleSet};
use concord_common::resets::{Resets, Ticket, overtaken};
use concord_common::shared;
use concord_common::sync::lock;
use futures_util::FutureExt as _;
use futures_util::future::{BoxFuture, Shared, WeakShared};

use crate::h2io::{StreamGuard, reserve_stream};

/// Held by each of its streams. Dropping it closes it once what it queued is written.
pub trait Pooled: Send + Sync + 'static {
    fn reserve(&self) -> StreamGuard;
    fn streams(&self) -> usize;
    fn is_closed(&self) -> bool;
    fn close(&self);
}

/// `max_streams` counts only without `max_connections`, as in sing-mux.
#[derive(Clone, Copy, Debug)]
pub struct PoolLimits {
    pub max_connections: usize,
    pub min_streams: usize,
    pub max_streams: usize,
    pub dial_timeout: Duration,
}

type Dialed<S> = Result<Arc<S>, Arc<io::Error>>;
type Dial<S> = BoxFuture<'static, Dialed<S>>;

tokio::task_local! {
    /// Set while a session is being dialed. A dial made on the way, through another pooled node,
    /// must not await a dial already under way: two [`Shared`] futures that await each other wake
    /// each other while holding their own locks, which deadlocks the thread.
    static DIALING: ();
}

/// Only the callers waiting for the dial hold it, so it is dropped with the last of them.
struct Dialing<S: ?Sized> {
    id: u64,
    dial: WeakShared<Dial<S>>,
    reserved: Arc<AtomicUsize>,
}

pub struct SessionPool<S: ?Sized> {
    pub(crate) sessions: IdleSet<S>,
    dialing: Vec<Dialing<S>>,
    pub(crate) dials: u64,
    resets: Resets,
}

impl<S: ?Sized> Default for SessionPool<S> {
    fn default() -> Self {
        SessionPool {
            sessions: IdleSet::default(),
            dialing: Vec::new(),
            dials: 0,
            resets: Resets::default(),
        }
    }
}

impl<S: Pooled + ?Sized> IdlePool for SessionPool<S> {
    type Conn = S;

    fn idle(&mut self) -> &mut IdleSet<S> {
        &mut self.sessions
    }
}

enum Pick<'a, S: ?Sized> {
    Ready(Arc<S>),
    Dialing(Shared<Dial<S>>, &'a Arc<AtomicUsize>),
}

impl<S: Pooled + ?Sized> SessionPool<S> {
    /// sing-mux `client.go:190-226`. The session `dial` makes must count its streams on the counter
    /// it is given.
    pub async fn offer<F>(
        pool: &Arc<Mutex<Self>>,
        limits: PoolLimits,
        usable: impl Fn(&S) -> bool,
        dial: impl FnOnce(Arc<AtomicUsize>, Ticket) -> F + Send + 'static,
    ) -> io::Result<(Arc<S>, StreamGuard)>
    where
        F: Future<Output = io::Result<Arc<S>>> + Send + 'static,
    {
        let (dial, guard) = {
            let mut held = lock(pool);
            held.prune();
            match held.select(limits, usable) {
                Some(Pick::Ready(session)) => {
                    let guard = session.reserve();
                    return Ok((session, guard));
                }
                Some(Pick::Dialing(dial, reserved)) => (dial, reserve_stream(reserved)),
                None => held.start_dial(pool.clone(), limits.dial_timeout, dial),
            }
        };
        let session = dial.await.map_err(|err| shared(&err))?;
        Ok((session, guard))
    }

    pub fn reset(pool: &Mutex<Self>) {
        let evicted = {
            let mut held = lock(pool);
            held.resets.bump();
            held.dialing.clear();
            held.sessions.take()
        };
        for session in evicted {
            session.close();
        }
    }

    fn prune(&mut self) {
        for session in self.sessions.retain(|session| !session.is_closed()) {
            session.close();
        }
        self.dialing
            .retain(|dialing| dialing.dial.upgrade().is_some());
    }

    fn select(&self, limits: PoolLimits, usable: impl Fn(&S) -> bool) -> Option<Pick<'_, S>> {
        let sessions: Vec<_> = self.sessions.iter().collect();
        let open = sessions.len() + self.dialing.len();
        let ready = sessions
            .into_iter()
            .filter(|session| usable(session))
            .map(|session| (session.streams(), Pick::Ready(session)));
        let nested = DIALING.try_with(|_| ()).is_ok();
        let dialing = self.dialing.iter().filter_map(|dialing| {
            let dial = dialing.dial.upgrade().filter(|_| !nested)?;
            let waiting = dialing.reserved.load(Ordering::Relaxed);
            Some((waiting, Pick::Dialing(dial, &dialing.reserved)))
        });
        let (streams, pick) = ready.chain(dialing).min_by_key(|(streams, _)| *streams)?;
        let reuse = streams == 0
            || if limits.max_connections > 0 {
                open >= limits.max_connections || streams < limits.min_streams
            } else {
                streams < limits.max_streams
            };
        reuse.then_some(pick)
    }

    fn start_dial<F>(
        &mut self,
        pool: Arc<Mutex<Self>>,
        timeout: Duration,
        dial: impl FnOnce(Arc<AtomicUsize>, Ticket) -> F + Send + 'static,
    ) -> (Shared<Dial<S>>, StreamGuard)
    where
        F: Future<Output = io::Result<Arc<S>>> + Send + 'static,
    {
        self.dials += 1;
        let id = self.dials;
        let reserved = Arc::default();
        let guard = reserve_stream(&reserved);
        let streams = reserved.clone();
        let (ticket, resets) = (self.resets.ticket(), self.resets.ticket());
        let dial = inherit(async move {
            let session = bounded(Some(timeout), DIALING.scope((), dial(streams, resets)));
            let made = ticket.dial(session).await;
            lock(&pool).settle(id, &ticket, made)
        })
        .boxed()
        .shared();
        self.dialing
            .extend(dial.downgrade().map(|dial| Dialing { id, dial, reserved }));
        (dial, guard)
    }

    fn settle(&mut self, id: u64, ticket: &Ticket, made: io::Result<Arc<S>>) -> Dialed<S> {
        self.dialing.retain(|dialing| dialing.id != id);
        let session = made.map_err(Arc::new)?;
        // A reset on another thread can run while the dial is being finished.
        if !ticket.current() {
            session.close();
            return Err(Arc::new(overtaken()));
        }
        self.sessions.push(&session);
        Ok(session)
    }
}
