use std::io;
use std::sync::Arc;

use super::{MuxSession, SingMuxClient, TCP_TIMEOUT};
use crate::DialScope;
use crate::h2io::StreamGuard;
use crate::session_pool::{PoolLimits, SessionPool};

impl SingMuxClient {
    pub(super) async fn offer(
        self: &Arc<Self>,
        scope: &DialScope,
    ) -> io::Result<(Arc<dyn MuxSession>, StreamGuard)> {
        let brutal = self.opts.brutal.is_some();
        let limits = PoolLimits {
            // Brutal keeps to one session (sing-mux `client.go:166-171`).
            max_connections: if brutal { 1 } else { self.opts.max_connections },
            min_streams: self.opts.min_streams,
            max_streams: self.opts.max_streams,
            dial_timeout: TCP_TIMEOUT,
        };
        // A session that may have gone silent gets no new stream, unless it is brutal's only one.
        let usable = move |session: &(dyn MuxSession + 'static)| {
            session.can_take_new_request() && (brutal || !session.reset_unanswered())
        };
        let (client, scope) = (self.clone(), scope.clone());
        let dial = move |streams, resets| async move {
            client.new_session(&scope, streams, Some(resets)).await
        };
        SessionPool::offer(&self.pool, limits, usable, dial).await
    }
}

#[cfg(test)]
mod tests;
