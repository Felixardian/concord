//! The node's login as Go's `tailscaled.state` holds it, which older Concord releases read too.

mod document;
#[cfg(test)]
mod handover_tests;
mod profile;
mod store;

pub(crate) use store::{Change, Profile, Store};
