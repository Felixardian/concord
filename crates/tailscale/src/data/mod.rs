//! The packet task: one owner for the `WireGuard` sessions, the paths to peers and the filter.

mod control;
mod filter;
mod masquerade;
mod packet;
mod queue;
mod routes;
mod segment;
mod task;

use std::sync::Arc;

use concord_common::Tasks;
use tokio::sync::{mpsc, watch};

pub(crate) use filter::DEFAULT_PROTOCOLS;
pub use queue::{Inbound, Outbound};
pub(crate) use queue::{PLACES, Queues, queues};

use crate::types::{Env, Install, Installed, LocalReport, NodeError, WireCommand};

pub(crate) struct Data {
    pub(crate) env: Arc<dyn Env>,
    pub(crate) commands: mpsc::Receiver<WireCommand>,
    pub(crate) install: watch::Receiver<Install>,
    pub(crate) installed: watch::Sender<Installed>,
    pub(crate) report: watch::Sender<LocalReport>,
    pub(crate) link: watch::Receiver<u64>,
    pub(crate) polling: watch::Receiver<bool>,
    pub(crate) queues: Queues,
}

pub(crate) async fn run(data: Data, tasks: Tasks) -> Result<(), NodeError> {
    task::run(data, tasks).await
}
