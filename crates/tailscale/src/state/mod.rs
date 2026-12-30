//! The node's login as Go's `tailscaled.state` holds it, which older Concord releases read too.

mod document;
mod profile;
mod store;

pub(crate) use store::{Change, Profile, Store};
