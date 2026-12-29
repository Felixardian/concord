use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use concord_common::Tasks;
use h2::client::SendRequest;
use http::Request;
use tokio::time::Instant;

use super::{Activity, DEFAULT_MAX_SEND_STREAMS, H2Body, ResponseCheck, h2_io_error};

/// A panic while h2 held its state lock leaves the connection closed and goes no further.
pub struct H2Conn {
    requests: Option<SendRequest<Bytes>>,
    activity: Arc<Activity>,
}

impl Drop for H2Conn {
    fn drop(&mut self) {
        let requests = self.requests.take();
        let _ = catch_unwind(AssertUnwindSafe(move || drop(requests)));
    }
}

impl H2Conn {
    pub(super) fn new(requests: SendRequest<Bytes>, activity: Arc<Activity>) -> Self {
        H2Conn {
            requests: Some(requests),
            activity,
        }
    }

    pub fn activity(&self) -> &Arc<Activity> {
        &self.activity
    }

    pub fn close(&self) {
        self.activity.close();
    }

    pub fn is_closed(&self) -> bool {
        !self.activity.running() || self.max_streams().is_none()
    }

    pub fn max_streams(&self) -> Option<usize> {
        let requests = self.requests.as_ref()?;
        let limit = catch_unwind(AssertUnwindSafe(|| requests.current_max_send_streams())).ok()?;
        Some(if limit == usize::MAX {
            DEFAULT_MAX_SEND_STREAMS
        } else {
            limit
        })
    }

    /// A GOAWAY already read or spent stream ids rule a stream out, as in x/net/http2's
    /// `CanTakeNewRequest`; the peer's stream limit does not.
    pub fn takes_streams(&self) -> bool {
        if !self.activity.running() || self.activity.silent() {
            return false;
        }
        let Ok(mut requests) = self.requests() else {
            return false;
        };
        let mut cx = Context::from_waker(Waker::noop());
        !matches!(requests.poll_ready(&mut cx), Poll::Ready(Err(_)))
    }

    pub fn has_room(&self, streams: usize) -> bool {
        self.takes_streams() && self.max_streams().is_some_and(|limit| streams <= limit)
    }

    pub fn requests(&self) -> io::Result<SendRequest<Bytes>> {
        let requests = self.requests.as_ref();
        requests
            .and_then(|requests| catch_unwind(AssertUnwindSafe(|| requests.clone())).ok())
            .ok_or_else(|| io::ErrorKind::BrokenPipe.into())
    }

    /// Whether the peer takes extended CONNECT (RFC 8441), which only its SETTINGS tell. Needs a
    /// connection with a ping interval.
    pub async fn extended_connect(&self) -> io::Result<bool> {
        let requests = self.requests()?;
        if requests.is_extended_connect_protocol_enabled() {
            return Ok(true);
        }
        self.activity.settings().await?;
        Ok(requests.is_extended_connect_protocol_enabled())
    }

    /// A CONNECT left unanswered has the peer pinged.
    pub fn open(
        &self,
        mut requests: SendRequest<Bytes>,
        request: Request<()>,
        deadline: Instant,
        check: ResponseCheck,
        tasks: &Tasks,
    ) -> io::Result<H2Body> {
        let (response, send) = requests.send_request(request, false).map_err(h2_io_error)?;
        let activity = self.activity.clone();
        let unanswered = move || activity.ping_for_reset();
        let (body, owner) = H2Body::opening(send, response, deadline, check, unanswered);
        drop(tasks.spawn(owner));
        Ok(body)
    }
}
