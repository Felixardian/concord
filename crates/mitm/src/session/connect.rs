use std::io;
use std::sync::atomic::Ordering;
use std::time::Duration;

use concord_common::intercept::{DialFailure, UpstreamRequest};
use concord_common::mesh::Refused;
use concord_common::sync::lock;
use concord_common::{ConnStep, CoreError, no_retry};
use tokio::time::{Instant, sleep, timeout_at};

use super::{Hop, Ready, Session};
use crate::engine::{ALPN_H2, ALPN_HTTP1, HANDSHAKE_TIMEOUT};

const REDIAL_PAUSES: [Duration; 3] = [
    Duration::ZERO,
    Duration::from_secs(1),
    Duration::from_secs(2),
];
const FIRST_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) enum Unopened {
    Rejected,
    Unreached(DialFailure),
    Cut(io::Error),
    Unaccepted(io::Error),
}

impl From<DialFailure> for Unopened {
    fn from(failure: DialFailure) -> Self {
        match CoreError::of(&failure.error) {
            Some(CoreError::Rejected(_)) => Unopened::Rejected,
            _ => Unopened::Unreached(failure),
        }
    }
}

fn is_final(err: &io::Error) -> bool {
    Refused::is(err) || no_retry(err) || concord_platform::is_local_exhaustion(err)
}

impl Session {
    /// Opens the connection the first request goes out on before the client's handshake is
    /// answered. A server out of reach is dialed again for a while, each time routed and
    /// resolved anew. One rejected only until its requests are read is not dialed, and its
    /// requests are routed one by one.
    pub async fn connect(&self) -> Result<(), Unopened> {
        let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
        let mut pauses = REDIAL_PAUSES.into_iter();
        let (mut cut, mut last) = (false, None);
        loop {
            let attempt = self.attempt(last.is_some(), cut, deadline);
            let unopened = match timeout_at(deadline, attempt).await {
                Ok(Ok(())) => return Ok(()),
                Ok(Err(unopened)) => unopened,
                Err(late) => match last {
                    Some(unreached @ Unopened::Unreached(_)) => unreached,
                    _ => Unopened::Unreached(io::Error::from(late).into()),
                },
            };
            self.release();
            let again = match &unopened {
                Unopened::Unreached(failure) => !is_final(&failure.error),
                Unopened::Cut(_) => !std::mem::replace(&mut cut, true),
                Unopened::Rejected | Unopened::Unaccepted(_) => false,
            };
            let left = deadline.saturating_duration_since(Instant::now());
            let pause = pauses.next().filter(|pause| again && *pause < left);
            let Some(pause) = pause else {
                return Err(unopened);
            };
            sleep(pause).await;
            last = Some(unopened);
        }
    }

    /// `cut` when a handshake was cut before, so that this one has all the time left.
    async fn attempt(&self, retry: bool, cut: bool, deadline: Instant) -> Result<(), Unopened> {
        let request = UpstreamRequest {
            flow: self.flow.clone(),
            hold: true,
            retry,
            http: None,
        };
        let route = self.core.shared.dialer.route(&request).await?;
        self.per_request
            .store(route.http_pending, Ordering::Relaxed);
        if route.reject_kind().is_some() && route.http_pending {
            return Ok(());
        }
        let hop = Hop::of(&route);
        let upstream = route.dial(request).await?;
        let conn = upstream
            .conn
            .or_else(|| upstream.held.as_ref().map(|held| held.conn().clone()));
        *lock(&self.held) = upstream.held;
        lock(&self.opened).clone_from(&conn);
        let (connector, name) = self
            .tls_client(&self.host, self.flow.port, &[ALPN_H2, ALPN_HTTP1])
            .map_err(Unopened::Unaccepted)?;
        let first = deadline.min(Instant::now() + FIRST_HANDSHAKE_TIMEOUT);
        let until = if cut { deadline } else { first };
        let tls = timeout_at(until, connector.connect(name, upstream.stream))
            .await
            .unwrap_or_else(|late| Err(late.into()))
            .map_err(|err| match err.get_ref() {
                Some(inner) if inner.is::<rustls::Error>() => Unopened::Unaccepted(err),
                _ => Unopened::Cut(err),
            })?;
        if let Some(held) = lock(&self.held).as_ref() {
            held.mark(ConnStep::TargetTls);
        }
        *lock(&self.ready) = Some(Ready { tls, conn, hop });
        Ok(())
    }
}
