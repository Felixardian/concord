//! The core's methods as a `concord_message` service: dispatch from the registry and
//! `core.hello`.

mod dispatch;
mod server;

pub use server::Server;
