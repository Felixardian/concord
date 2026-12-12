//! The host's report of the current default network, for `SUBNET` rules.

use std::sync::Arc;

use concord_common::NetworkIdentity;

use crate::engine::Engine;

impl Engine {
    /// Record what the current default network is. The report replaces the
    /// last one whole; a field left unknown stays unknown. New connections
    /// route by it; established ones keep their route.
    pub fn set_network_identity(&self, identity: NetworkIdentity) {
        self.shared
            .network
            .store(Some(Arc::new(identity.normalized())));
    }

    /// The identity in force, the host's report or the platform's reading.
    pub fn network_identity(&self) -> Option<Arc<NetworkIdentity>> {
        self.shared
            .network
            .load_full()
            .or_else(|| self.shared.platform.network_identity().map(Arc::new))
    }
}
