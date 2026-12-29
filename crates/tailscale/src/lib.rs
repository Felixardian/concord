//! A Tailscale node on the caller's packet stack and sockets.

mod control;
mod data;
mod digest;
mod dns;
mod lock;
mod magic;
mod node;
mod peerapi;
mod state;
#[cfg(any(test, feature = "testing"))]
pub mod testing;
#[cfg(test)]
mod tests;
mod types;
mod wire;

pub use data::{Inbound, Outbound};
pub use digest::{Digest, DigestDns, DigestPeer, DigestRecord};
pub use node::{Node, Started};
pub use types::{
    BackendState, DeviceDns, Env, IdentityEpoch, LoginPhase, NodeConfig, NodeError, NodeView,
    PingPath, PingReply, Secret, Traffic,
};
