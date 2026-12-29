//! The networks a device joins. A network is not a proxy: its names and addresses are its own
//! before any mode or rule is asked, and it runs for as long as the core does.

mod attempt;
mod claims;
mod control;
mod digest;
mod inbox;
#[cfg(test)]
#[path = "tests/alloc.rs"]
mod inline_alloc;
mod inline_gate;
mod launch;
mod outbound;
mod probe;
mod receipts;
mod remembered;
mod service;
mod service_start;
mod slot;
mod slot_view;
#[expect(
    dead_code,
    unused_imports,
    reason = "the mesh turns to this node once `concord-tsnet` goes"
)]
mod tailnet;
#[cfg(any(test, feature = "test-support"))]
mod test_node;
#[cfg(feature = "test-support")]
pub mod test_support;
#[cfg(any(test, feature = "test-support"))]
mod testing;
mod tunnel;
mod via;

pub use concord_tsnet::{
    release_memory as release_tailscale_memory, runtime_bytes as tailscale_runtime_bytes,
    set_default_interface as set_tailscale_default_interface,
};
pub use remembered::SUFFIXES_FILE;
pub use service::{
    Candidate, Committed, Mesh, MeshLimits, MeshPlan, NodeLimits, Staged, StagedToken, Stale,
    TailscaleSpec,
};
pub use slot::Inbound;
pub use slot_view::CommitTarget;
