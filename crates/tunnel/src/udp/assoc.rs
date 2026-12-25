use concord_common::UdpAssoc;

use super::nat::handle_scoped;
use super::*;

/// Cancelled at once by a close, or when its last holder lets go: the association's handle, a
/// flow being set up, or a drain of datagrams its socket did not take. A session holds it weakly.
#[derive(Default)]
pub(super) struct AssocScope(pub(super) CancellationToken);

impl Drop for AssocScope {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

/// An association is a scope over the one NAT: its flows carry `scope`, and its sessions'
/// records are cancelled with it, so each ends and cleans up as any session does.
struct TunnelAssoc {
    inner: Arc<Inner>,
    scope: Arc<AssocScope>,
}

impl UdpAssoc for TunnelAssoc {
    fn handle(&self, flow: UdpFlow<'_>, payload: UdpPayload<'_>, reply: &Arc<dyn UdpReply>) {
        if !self.scope.0.is_cancelled() {
            handle_scoped(&self.inner, Some(&self.scope), flow, payload, reply);
        }
    }

    fn close(&self) {
        self.scope.0.cancel();
    }
}

pub(crate) fn open_assoc(inner: &Arc<Inner>) -> Arc<dyn UdpAssoc> {
    Arc::new(TunnelAssoc {
        inner: inner.clone(),
        scope: Arc::default(),
    })
}
