use std::sync::Arc;

use concord_api::{ControlService, Delivery};
use concord_message::{Call, Encoded, Reply, StreamReply, decode, encode};
use concord_proto::ApiError;
use futures_util::StreamExt;
use futures_util::stream::BoxStream;
use serde::Serialize;
use serde_json::value::RawValue;

fn encode_events<E: Serialize + Send + 'static>(
    events: BoxStream<'static, Delivery<E>>,
) -> BoxStream<'static, Encoded> {
    events
        .filter_map(|delivery| {
            std::future::ready(match delivery {
                Delivery::Event { data, dropped } => match serde_json::to_vec(&data) {
                    Ok(data) => Some(Encoded::Event { data, dropped }),
                    Err(err) => {
                        tracing::warn!("stream event dropped, it does not encode: {err}");
                        None
                    }
                },
                Delivery::Resync => Some(Encoded::Resync),
            })
        })
        .boxed()
}

macro_rules! invoke_one {
    (rpc, $service:ident, $fun:ident, $params:ty, $raw:ident, $room:ident) => {
        Box::pin(async move { Err(ApiError::internal("answered by the RPC layer")) })
    };
    (unary, $service:ident, $fun:ident, $params:ty, $raw:ident, $room:ident) => {
        Box::pin(async move {
            let params: $params = decode($raw.as_deref())?;
            let result = $service.$fun(params).await?;
            Ok(Reply::Unary(encode(&result)?))
        })
    };
    (sized, $service:ident, $fun:ident, $params:ty, $raw:ident, $room:ident) => {
        Box::pin(async move {
            let params: $params = decode($raw.as_deref())?;
            let result = $service.$fun(params, $room).await?;
            Ok(Reply::Unary(encode(&result)?))
        })
    };
    (stream, $service:ident, $fun:ident, $params:ty, $raw:ident, $room:ident) => {
        Box::pin(async move {
            let params: $params = decode($raw.as_deref())?;
            let options = params.watch.clone();
            let subscription = $service.$fun(params).await?;
            let snapshot = match &subscription.snapshot {
                Some(snapshot) => Some(encode(snapshot)?),
                None => None,
            };
            Ok(Reply::Stream(StreamReply {
                options,
                snapshot,
                events: encode_events(subscription.events),
                due: subscription.due,
            }))
        })
    };
}

macro_rules! invoke_table {
    ($({ kind: $kind:ident, fun: $fun:ident, name: $name:literal, exec: $exec:ident, params: $params:ty, result: $result:ty, event: $event:ty, policy: $policy:ident, cap: $cap:ident })*) => {
        /// The typed call behind a method name, ready to run: it decodes the
        /// parameters, calls the service and encodes the result.
        pub fn invoke<S: ControlService>(
            service: Arc<S>,
            name: &str,
            raw: Option<Box<RawValue>>,
            room: usize,
        ) -> Call {
            match name {
                $($name => invoke_one!($kind, service, $fun, $params, raw, room),)*
                _ => {
                    let error = ApiError::unsupported_method(name);
                    Box::pin(async { Err(error) })
                }
            }
        }
    };
}

concord_proto::with_methods!(invoke_table);
