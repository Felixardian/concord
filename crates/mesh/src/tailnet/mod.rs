//! The mesh's side of `concord_tailscale`: what the node reaches outside itself, how the mesh
//! drives it, and what its digest means for the slot.

mod env;
mod node;
mod snapshot;

use std::path::Path;
use std::sync::Arc;

use concord_common::mesh::MeshState;
use concord_config::mesh::TailscaleMesh;
use concord_platform::HomeDir;
use concord_tailscale::{BackendState, Digest, NodeConfig, Secret};

pub(crate) use env::NodeEnv;
pub(crate) use node::{Sink, TailnetNode, Wanted, listen_peerapi};
pub(crate) use snapshot::{Snapshot, Tailnet};

/// The environment variables Go's tsnet falls back to are the node's to read.
pub(crate) fn node_config(ts: &TailscaleMesh, state_dir: &Path, home: Arc<HomeDir>) -> NodeConfig {
    NodeConfig {
        hostname: device_name(&ts.hostname),
        auth_key: Secret::new(ts.auth_key.clone()),
        control_url: ts.control_url.clone(),
        home,
        state_dir: state_dir.to_path_buf(),
        ephemeral: ts.ephemeral,
        accept_routes: ts.accept_routes,
        exit_node: ts.exit_node.clone(),
        exit_node_allow_lan_access: ts.exit_node_allow_lan_access,
    }
}

fn device_name(configured: &str) -> String {
    if !configured.is_empty() {
        return configured.to_owned();
    }
    let own = concord_platform::hostname().unwrap_or_default();
    own.split('.').next().unwrap_or_default().to_owned()
}

pub(crate) fn state(digest: &Digest) -> MeshState {
    match digest.state {
        BackendState::Running if digest.own.is_some() => MeshState::Running,
        BackendState::Running | BackendState::Starting => MeshState::Starting,
        BackendState::NeedsLogin => MeshState::NeedsLogin,
        BackendState::NeedsApproval => MeshState::NeedsApproval,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_profile_option_of_the_node_reaches_its_config() {
        let ts = TailscaleMesh {
            hostname: "laptop".into(),
            auth_key: "tskey-auth-k".into(),
            control_url: "https://hs.test".into(),
            state_dir: "as-written".into(),
            ephemeral: true,
            accept_routes: true,
            exit_node: "auto:any".into(),
            exit_node_allow_lan_access: true,
            ..TailscaleMesh::default()
        };
        let home = Arc::new(HomeDir::new(std::env::temp_dir()));
        let dir = std::env::temp_dir().join("tailscale");
        let config = node_config(&ts, &dir, home);
        assert_eq!(config.hostname, "laptop");
        assert_eq!(config.auth_key.expose(), "tskey-auth-k");
        assert_eq!(config.control_url, "https://hs.test");
        assert_eq!(config.state_dir, dir);
        assert!(config.ephemeral && config.accept_routes && config.exit_node_allow_lan_access);
        assert_eq!(config.exit_node, "auto:any");
    }

    #[test]
    fn a_node_without_a_hostname_takes_the_devices() {
        let own = concord_platform::hostname().unwrap_or_default();
        let name = device_name("");
        assert!(own.starts_with(&name) && !name.contains('.'));
        assert_eq!(name.is_empty(), own.is_empty());
        assert_eq!(device_name("set.lan"), "set.lan");
    }
}
