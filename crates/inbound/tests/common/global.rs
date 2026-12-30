use std::net::SocketAddr;
use std::sync::Arc;

use concord_common::{FlowHandler, Tasks};

use super::{ListenError, ListenSpec, ListenerId, ListenerKind, Listeners};

pub struct Bound {
    pub kind: ListenerKind,
    pub addr: SocketAddr,
}

/// The global ports alone, without named listeners or a client's TLS.
pub trait GlobalPorts {
    async fn reconcile(
        &self,
        spec: &ListenSpec,
        handler: Arc<dyn FlowHandler>,
        tasks: Tasks,
    ) -> Vec<ListenError>;

    async fn bound(&self) -> Vec<Bound>;
}

impl GlobalPorts for Listeners {
    async fn reconcile(
        &self,
        spec: &ListenSpec,
        handler: Arc<dyn FlowHandler>,
        tasks: Tasks,
    ) -> Vec<ListenError> {
        self.reconcile_with(spec, Vec::new(), handler, None, tasks)
            .await
    }

    async fn bound(&self) -> Vec<Bound> {
        let mut bound = Vec::new();
        for kind in ListenerKind::ALL {
            let addrs = self.local_addrs(&ListenerId::Global(kind)).await;
            bound.extend(addrs.first().map(|&addr| Bound { kind, addr }));
        }
        bound
    }
}
