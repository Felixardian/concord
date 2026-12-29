//! The networks a device joins. A network is not a proxy: its names and addresses are its own
//! before any mode or rule is asked, and it runs for as long as the core does.

mod attempt;
mod claims;
mod control;
mod launch;
mod outbound;
mod probe;
mod receipts;
mod remembered;
mod service;
mod service_start;
mod slot;
mod slot_view;
mod tailnet;
#[cfg(test)]
#[path = "tests/tailnet.rs"]
mod tailnet_tests;
#[cfg(any(test, feature = "test-support"))]
mod test_node;
#[cfg(feature = "test-support")]
pub mod test_support;
#[cfg(any(test, feature = "test-support"))]
mod testing;
mod tunnel;

pub use remembered::SUFFIXES_FILE;
pub use service::{
    Candidate, Committed, Mesh, MeshPlan, NodeHost, Staged, StagedToken, Stale, TailscaleSpec,
};
pub use slot::Inbound;
pub use slot_view::CommitTarget;
