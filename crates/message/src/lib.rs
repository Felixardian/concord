//! JSON-RPC 2.0 sessions: envelopes, execution classes, cancellation, and subscriptions with
//! credit. It sees a transport only as a `MessageChannel` and the methods only as a `Service`.

mod channel;
mod envelope;
mod pump;
mod server;
mod service;
mod session;

pub use channel::{Incoming, MessageChannel, MessageReader, MessageWriter, SendError};
pub use envelope::{error_response, notification, resync_params};
pub use server::{Server, ServerConfig};
pub use service::{Call, Encoded, Reply, Service, StreamReply, decode, encode};
