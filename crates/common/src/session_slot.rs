use std::any::Any;
use std::future::Future;
use std::io;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use futures_util::future::BoxFuture;
use tokio::sync::watch;

use crate::dial::{bounded, inherit};
use crate::resets::{Resets, Ticket, overtaken};
use crate::sync::lock;
use crate::{DialCx, IdleConnections, Initiator, Tasks, shared};

type Outcome<T> = Option<Result<Arc<T>, Arc<io::Error>>>;

/// A node's one shared connection. A barred dial never reads or fills it.
/// Its users hold the `Arc`, and dropping the last one has to close it.
pub struct SessionSlot<T> {
    held: Arc<Mutex<Held<T>>>,
    dialing: tokio::sync::Mutex<()>,
}

struct Held<T> {
    resets: Resets,
    conn: Weak<T>,
    keep: bool,
    kept: Option<Arc<T>>,
    detached: Option<watch::Receiver<Outcome<T>>>,
}

impl<T> Default for SessionSlot<T> {
    fn default() -> Self {
        SessionSlot {
            held: Arc::new(Mutex::new(Held {
                resets: Resets::default(),
                conn: Weak::new(),
                keep: true,
                kept: None,
                detached: None,
            })),
            dialing: tokio::sync::Mutex::default(),
        }
    }
}

impl<T> Held<T> {
    fn usable(&self, usable: impl Fn(&T) -> bool) -> Option<Arc<T>> {
        self.conn.upgrade().filter(|conn| usable(conn))
    }

    fn hold(&mut self, conn: &Arc<T>) -> Option<Arc<T>> {
        let replaced = self.take();
        self.conn = Arc::downgrade(conn);
        self.kept = self.keep.then(|| conn.clone());
        replaced
    }

    fn take(&mut self) -> Option<Arc<T>> {
        let conn = std::mem::take(&mut self.conn).upgrade();
        self.kept.take().or(conn)
    }
}

/// Holds `conn` unless a reset ran since `ticket`, which hands it to `discard`.
fn adopt<T>(
    held: &Mutex<Held<T>>,
    ticket: &Ticket,
    conn: Arc<T>,
    discard: impl FnOnce(Arc<T>),
) -> io::Result<Arc<T>> {
    let replaced = {
        let mut held = lock(held);
        ticket.current().then(|| held.hold(&conn))
    };
    if replaced.is_none() {
        discard(conn);
        return Err(overtaken());
    }
    Ok(conn)
}

impl<T> SessionSlot<T> {
    pub fn get(&self, usable: impl Fn(&T) -> bool) -> Option<Arc<T>> {
        lock(&self.held).usable(usable)
    }

    /// The held connection if `usable` says it still is, or the one `establish` makes. One dial
    /// runs at a time, so the callers that wait for it take what it made, and a reset ends it.
    pub async fn offer<F>(
        &self,
        cx: &DialCx<'_>,
        usable: impl Fn(&T) -> bool,
        establish: F,
        discard: impl FnOnce(Arc<T>),
    ) -> io::Result<Arc<T>>
    where
        F: AsyncFnOnce(&DialCx<'_>) -> io::Result<Arc<T>>,
    {
        self.offer_unless(cx.barred().is_some(), usable, establish(cx), discard)
            .await
    }

    pub async fn offer_unless(
        &self,
        barred: bool,
        usable: impl Fn(&T) -> bool,
        establish: impl Future<Output = io::Result<Arc<T>>>,
        discard: impl FnOnce(Arc<T>),
    ) -> io::Result<Arc<T>> {
        if barred {
            return establish.await;
        }
        if let Some(conn) = self.get(&usable) {
            return Ok(conn);
        }
        let _turn = self.dialing.lock().await;
        let (ticket, unusable) = {
            let mut held = lock(&self.held);
            if let Some(conn) = held.usable(&usable) {
                return Ok(conn);
            }
            // Emptied before the dial: a pool resets a slot that holds a dead connection, which
            // would end the dial.
            (held.resets.ticket(), held.take())
        };
        drop(unusable);
        let conn = ticket.dial(establish).await?;
        adopt(&self.held, &ticket, conn, discard)
    }

    /// Like `offer`, but the dial runs on `tasks` under `limit`, so a caller that stops waiting
    /// leaves it running for the next, as sing-quic's offer does.
    pub async fn offer_detached(
        &self,
        cx: &DialCx<'_>,
        tasks: &Tasks,
        limit: Duration,
        usable: impl Fn(&T) -> bool,
        establish: impl for<'a> FnOnce(&'a DialCx<'a>) -> BoxFuture<'a, io::Result<Arc<T>>>
        + Send
        + 'static,
        discard: impl FnOnce(Arc<T>) + Send + 'static,
    ) -> io::Result<Arc<T>>
    where
        T: Send + Sync + 'static,
    {
        if cx.barred().is_some() {
            let limit = cx.remaining().map_or(limit, |left| limit.min(left));
            return bounded(Some(limit), establish(cx)).await;
        }
        let mut outcome = {
            let mut held = lock(&self.held);
            if let Some(conn) = held.usable(usable) {
                return Ok(conn);
            }
            match &held.detached {
                Some(running) if running.has_changed().is_ok() => running.clone(),
                _ => {
                    let (done, running) = watch::channel(None);
                    held.detached = Some(running.clone());
                    let (slot, env) = (self.held.clone(), cx.env.clone());
                    let ticket = held.resets.ticket();
                    drop(tasks.spawn(inherit(async move {
                        let cx = DialCx::new(&env, Initiator::Proxy, None);
                        let made = ticket.dial(bounded(Some(limit), establish(&cx))).await;
                        let made = made.and_then(|conn| adopt(&slot, &ticket, conn, discard));
                        {
                            let mut held = lock(&slot);
                            if ticket.current() {
                                held.detached = None;
                            }
                        }
                        done.send_replace(Some(made.map_err(Arc::new)));
                    })));
                    running
                }
            }
        };
        let settled = bounded(cx.remaining(), async {
            let settled = outcome.wait_for(Option::is_some).await;
            Ok(settled.ok().and_then(|settled| settled.clone()))
        });
        match settled.await? {
            Some(made) => made.map_err(|err| shared(&err)),
            None => Err(io::Error::other("the shared dial was dropped")),
        }
    }

    pub fn reset(&self) -> Option<Arc<T>> {
        let mut held = lock(&self.held);
        held.resets.bump();
        held.detached = None;
        held.take()
    }

    pub fn forget(&self, conn: &Arc<T>) {
        let mut held = lock(&self.held);
        let forgotten = std::ptr::eq(held.conn.as_ptr(), Arc::as_ptr(conn)).then(|| held.take());
        drop(held);
        drop(forgotten);
    }
}

impl<T: Send + Sync + 'static> IdleConnections for SessionSlot<T> {
    fn keep(&self, keep: bool) {
        let mut held = lock(&self.held);
        held.keep = keep;
        let kept = if keep { held.conn.upgrade() } else { None };
        let released = std::mem::replace(&mut held.kept, kept);
        drop(held);
        drop(released);
    }

    fn hold(&self) -> Option<Arc<dyn Any + Send + Sync>> {
        self.get(|_| true).map(|conn| conn as _)
    }
}

#[cfg(test)]
#[path = "session_slot_tests.rs"]
mod tests;
