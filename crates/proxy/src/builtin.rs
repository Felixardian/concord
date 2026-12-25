use std::sync::Arc;

use concord_common::{Outbound, OutboundKind, Tasks};
use concord_net::LoopbackGuard;

use crate::direct::{self, Direct};
use crate::reject::Reject;

pub fn direct(
    name: &str,
    kind: OutboundKind,
    loopback: Option<Arc<LoopbackGuard>>,
    tasks: Tasks,
) -> Arc<dyn Outbound> {
    let info = direct::info(name, kind);
    Arc::new(Direct::new(info, None, loopback, tasks))
}

pub fn reject(name: &str, kind: OutboundKind) -> Arc<dyn Outbound> {
    Arc::new(Reject::new(name, kind))
}
