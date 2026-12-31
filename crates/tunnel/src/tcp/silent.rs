use std::future::poll_fn;
use std::io;
use std::sync::Arc;

use bytes::Bytes;
use concord_common::BoxStream;
use concord_common::stream_buffer::ReadBufferOptions;
use concord_net::{Direction, RelayEnd};

use super::{Dialed, FailedDial, SetUp, ask_interceptor, dial_decided, route_traced};
use crate::flow::FlowState;
use crate::intercept::{InterceptFlow, Offer};
use crate::runtime::{Inner, LiveOptions, Runtime};

/// Empty at the end of `stream`; no buffer is held while it says nothing.
pub(super) async fn first_bytes(stream: &mut BoxStream) -> io::Result<Vec<u8>> {
    let options = ReadBufferOptions::for_copy(stream.read_requirements(), Default::default())?;
    let first = poll_fn(|cx| stream.poll_read_buffer(cx, options)).await?;
    Ok(first.as_slice().to_vec())
}

/// `None` for a rejected flow: what the client says may still have the interceptor let it through.
pub(super) async fn dial_ahead(
    inner: &Arc<Inner>,
    runtime: &Arc<Runtime>,
    flow: &mut FlowState,
    live: &LiveOptions,
) -> Option<Result<Dialed, FailedDial>> {
    let decision = match route_traced(runtime, flow, live).await {
        Ok(decision) => decision,
        Err(error) => return Some(Err(error.into())),
    };
    if decision.reject().is_some() {
        return None;
    }
    Some(dial_decided(inner, runtime, flow, decision).await)
}

impl SetUp {
    /// An interceptor that takes a late client dials by the name it sent, so this dial is dropped.
    pub(super) async fn hear_out(mut self, inner: &Inner, asked: InterceptFlow) -> Option<SetUp> {
        let spoke = tokio::select! {
            biased;
            first = first_bytes(&mut self.stream) => first
                .map(|first| (Direction::Upload, first))
                .map_err(RelayEnd::Error),
            first = first_bytes(&mut self.dialed.0) => first
                .map(|first| (Direction::Download, first))
                .map_err(RelayEnd::SecondFailed),
        };
        match spoke {
            Err(end) => self.ended = Some(end),
            Ok((_, first)) if first.is_empty() => {}
            Ok((Direction::Download, first)) => {
                self.greeting = Bytes::from(first);
                if let Some(slot) = inner.interceptor.load_full() {
                    self.undecrypted = slot.0.server_spoke_first(&asked);
                }
            }
            Ok((Direction::Upload, first)) => {
                match ask_interceptor(inner, || asked, self.stream, first).await {
                    Offer::Taken => return None,
                    Offer::Serve(session) => {
                        drop((self.flow, self.dialed));
                        session.await;
                        return None;
                    }
                    Offer::Declined { stream, head, why } => {
                        self.stream = stream;
                        self.head = head;
                        self.undecrypted = why;
                    }
                    Offer::Silent { stream } => self.stream = stream,
                }
            }
        }
        Some(self)
    }
}
