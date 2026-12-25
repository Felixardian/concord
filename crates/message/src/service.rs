use std::sync::Arc;

use concord_proto::types::{Limits, WatchOptions};
use concord_proto::{ApiError, Exec};
use futures_util::future::BoxFuture;
use futures_util::stream::BoxStream;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::value::RawValue;
use tokio::sync::Notify;

pub trait Service: Send + Sync + 'static {
    type Hello: Clone + Send + 'static;

    const HELLO: &'static str;
    const FIRST_SUB: u64 = 1;

    fn hello(
        &self,
        params: Option<&RawValue>,
        limits: Limits,
    ) -> Result<(Self::Hello, Vec<u8>), ApiError>;

    fn route(&self, name: &str, hello: &Self::Hello) -> Result<Exec, ApiError>;

    /// A result that comes in batches keeps each within `room` bytes.
    fn call(&self, name: &str, params: Option<Box<RawValue>>, room: usize) -> Call;
}

pub type Call = BoxFuture<'static, Result<Reply, ApiError>>;

pub enum Reply {
    Unary(Vec<u8>),
    Stream(StreamReply),
}

pub struct StreamReply {
    pub options: WatchOptions,
    pub snapshot: Option<Vec<u8>>,
    pub events: BoxStream<'static, Encoded>,
    /// Notified when a batch is to go out before its `maxBatchMs` is over.
    pub due: Arc<Notify>,
}

/// Made when the stream is polled, so what nobody pulls is never encoded.
pub enum Encoded {
    Event { data: Vec<u8>, dropped: u64 },
    Resync,
}

fn path_of(message: &str) -> Option<String> {
    let start = message.find('`')? + 1;
    let end = start + message[start..].find('`')?;
    Some(message[start..end].to_string())
}

pub fn decode<P: DeserializeOwned>(raw: Option<&RawValue>) -> Result<P, ApiError> {
    let text = match raw.map(|raw| raw.get().trim()) {
        None | Some("null") => "{}",
        Some(text) if text.starts_with('{') => text,
        Some(_) => return Err(ApiError::invalid_params("params must be an object")),
    };
    serde_json::from_str(text).map_err(|err| {
        let message = err.to_string();
        match path_of(&message) {
            Some(path) => ApiError::invalid_field(path, message),
            None => ApiError::invalid_params(message),
        }
    })
}

pub fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>, ApiError> {
    serde_json::to_vec(value).map_err(|err| ApiError::internal(format!("encode result: {err}")))
}
