//! What only this crate's own tests use.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use concord_common::mesh::{InboundPorts, MeshLogin};
use concord_common::sync::lock;
use concord_common::{
    BoxStream, FlowHandler, FlowKey, FlowMeta, ProcessInfo, RawSocket, Tasks, UdpAssoc, UdpFlow,
    UdpPayload, UdpReply,
};
use concord_platform::{HomeDir, InterfaceInfo, Platform, Protection};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::NodeHost;
use crate::slot::Inbound;
use crate::tailnet::Wanted;

pub(crate) async fn wait_stopped(draining: Vec<TaskTracker>) {
    for receipt in draining {
        receipt.wait().await;
    }
}

pub(crate) fn login_ready(url: &str) -> Wanted {
    Wanted::NeedsLogin(MeshLogin::Ready(url.into()))
}

pub(crate) struct Tracked {
    pub(crate) tasks: Tasks,
    pub(crate) token: CancellationToken,
    pub(crate) tracker: TaskTracker,
}

impl Tracked {
    pub(crate) fn new() -> Self {
        let token = CancellationToken::new();
        let tracker = TaskTracker::new();
        let tasks = Tasks::current(tracker.clone(), token.clone());
        Self {
            tasks,
            token,
            tracker,
        }
    }
}

struct TestPlatform;

#[async_trait]
impl Platform for TestPlatform {
    fn protect(&self, _socket: RawSocket) -> Protection {
        Protection::Protected
    }

    async fn find_owner(&self, _flow: &FlowKey) -> Option<ProcessInfo> {
        None
    }

    fn default_interface(&self) -> Option<InterfaceInfo> {
        None
    }

    fn system_dns(&self) -> Option<Vec<SocketAddr>> {
        Some(Vec::new())
    }
}

pub(crate) fn test_platform() -> Arc<dyn Platform> {
    Arc::new(TestPlatform)
}

pub(crate) fn test_host() -> NodeHost {
    host_at(&std::env::temp_dir())
}

/// Trusts no certificate.
pub(crate) fn host_at(home: &Path) -> NodeHost {
    NodeHost {
        home: Arc::new(HomeDir::new(home)),
        trust: concord_tls::TrustStore::new(&[], Vec::new()),
        sockets: Arc::new(concord_net::Sockets::new(test_platform())),
    }
}

/// Records which UDP associations a port table has open, the observable half of admission.
#[derive(Default)]
pub(crate) struct AdmissionProbe {
    opened: Mutex<Vec<Arc<ProbeAssoc>>>,
}

#[derive(Default)]
struct ProbeAssoc(AtomicBool);

impl UdpAssoc for ProbeAssoc {
    fn handle(&self, _flow: UdpFlow<'_>, _payload: UdpPayload<'_>, _reply: &Arc<dyn UdpReply>) {}

    fn close(&self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

impl FlowHandler for AdmissionProbe {
    fn handle_tcp(&self, _meta: FlowMeta, _stream: BoxStream) {}

    fn handle_udp(&self, _flow: UdpFlow<'_>, _payload: UdpPayload<'_>, _reply: &Arc<dyn UdpReply>) {
    }

    fn open_udp_assoc_fixed(&self) -> Option<Arc<dyn UdpAssoc>> {
        let assoc = Arc::new(ProbeAssoc::default());
        lock(&self.opened).push(assoc.clone());
        Some(assoc)
    }
}

impl AdmissionProbe {
    pub(crate) fn inbound(self: &Arc<Self>, udp: &[u16]) -> Inbound {
        Inbound {
            ports: InboundPorts {
                udp: udp.iter().copied().collect(),
                ..Default::default()
            },
            handler: self.clone(),
        }
    }

    pub(crate) fn opened(&self) -> usize {
        lock(&self.opened).len()
    }

    pub(crate) fn open(&self) -> usize {
        let opened = lock(&self.opened);
        let closed = |assoc: &&Arc<ProbeAssoc>| assoc.0.load(Ordering::SeqCst);
        opened.len() - opened.iter().filter(closed).count()
    }
}
