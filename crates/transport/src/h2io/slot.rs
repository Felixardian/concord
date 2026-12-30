use std::any::Any;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use concord_common::linger::until_closed;
use concord_common::resets::Resets;
use concord_common::session_slot::SessionSlot;
use concord_common::{IdleConnections, Tasks};

use super::{H2Conn, INITIAL_MAX_SEND_STREAMS, h2_io_error, spawn_handshake};

/// One stream of a connection's count, given back when dropped.
pub struct StreamGuard(Arc<AtomicUsize>, usize);

impl Drop for StreamGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(self.1, Ordering::Relaxed);
    }
}

/// Counts one more stream until the guard is dropped.
pub fn reserve_stream(counter: &Arc<AtomicUsize>) -> StreamGuard {
    reserve_streams(counter, 1)
}

pub(crate) fn reserve_streams(counter: &Arc<AtomicUsize>, count: usize) -> StreamGuard {
    counter.fetch_add(count, Ordering::Relaxed);
    StreamGuard(counter.clone(), count)
}

/// Shared single-connection HTTP/2 client slot that deduplicates dials, tracks open
/// streams, and exposes the peer's advertised concurrent-stream limit without locking
/// across `.await`.
#[derive(Default)]
pub(crate) struct ClientSlot {
    pub(super) conn: SessionSlot<H2Conn>,
    streams: Arc<AtomicUsize>,
}

impl IdleConnections for ClientSlot {
    fn keep(&self, keep: bool) {
        self.conn.keep(keep);
    }

    fn hold(&self) -> Option<Arc<dyn Any + Send + Sync>> {
        self.conn.hold()
    }
}

impl ClientSlot {
    pub(crate) fn streams(&self) -> usize {
        self.streams.load(Ordering::Relaxed)
    }

    pub(crate) fn reserve(&self) -> StreamGuard {
        self.reserve_streams(1)
    }

    pub(crate) fn reserve_streams(&self, count: usize) -> StreamGuard {
        reserve_streams(&self.streams, count)
    }

    pub(crate) fn is_dead(&self) -> bool {
        self.conn.get(|conn| !conn.takes_streams()).is_some()
    }

    pub(crate) fn has_capacity(&self) -> bool {
        self.has_capacity_for(1)
    }

    pub(crate) fn has_capacity_for(&self, need: usize) -> bool {
        let streams = self.streams().saturating_add(need);
        match self.conn.get(|_| true) {
            Some(conn) => conn.has_room(streams),
            None => streams <= INITIAL_MAX_SEND_STREAMS,
        }
    }

    /// The connection ends with the last stream on it.
    pub(crate) fn retire(&self) {
        self.conn.reset();
    }

    pub(crate) fn reset(&self) {
        if let Some(conn) = self.conn.reset() {
            conn.close();
        }
    }

    pub(crate) async fn ready_sender_for(
        &self,
        dial: &crate::DialFn,
        builder: &h2::client::Builder,
        tasks: &Tasks,
        ping_interval: Option<Duration>,
        resets: Option<&Resets>,
        scope: &crate::DialScope,
    ) -> io::Result<(h2::client::SendRequest<Bytes>, Arc<H2Conn>)> {
        let establish = async || {
            let ticket = Some(resets.map_or_else(|| self.conn.ticket(), Resets::ticket));
            let io = until_closed(scope.scoped(dial()).await?, tasks, ticket);
            let conn = spawn_handshake(builder, io, tasks, ping_interval).await?;
            Ok(Arc::new(conn))
        };
        let mut retried = false;
        loop {
            let conn = self
                .conn
                .offer_unless(scope.is_barred(), H2Conn::takes_streams, establish(), drop)
                .await?;
            match conn.requests()?.ready().await {
                Ok(ready) => return Ok((ready, conn)),
                Err(err) if retried => return Err(h2_io_error(err)),
                Err(_) => self.conn.forget(&conn),
            }
            retried = true;
        }
    }
}
