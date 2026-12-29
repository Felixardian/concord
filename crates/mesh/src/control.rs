//! The tailnet's status as a host reads it.

use concord_common::mesh::{MeshLogin, MeshPeer, MeshState, MeshStatus};
use concord_tailscale::{Digest, DigestPeer, Traffic};
use time::OffsetDateTime;

use crate::slot_view::{PublishedView, ViewStatus};
use crate::tailnet;

/// Writes the sorted traffic counts onto the matching peers of `status`.
pub(crate) fn apply_traffic(status: &mut MeshStatus, counts: &[Traffic]) {
    for peer in &mut status.peers {
        if let Ok(at) = counts.binary_search_by(|count| count.id.as_str().cmp(&peer.id)) {
            peer.rx = counts[at].rx;
            peer.tx = counts[at].tx;
        }
    }
}

fn stamp(at: Option<OffsetDateTime>) -> i64 {
    at.map_or(0, |at| at.unix_timestamp() * 1000)
}

fn peer(peer: &DigestPeer) -> MeshPeer {
    MeshPeer {
        id: peer.id.clone(),
        name: peer.name.clone(),
        dns_name: peer.dns_name.clone(),
        addrs: peer.addrs.clone(),
        os: peer.os.clone(),
        online: peer.online,
        exit_option: peer.exit_option,
        last_seen: stamp(peer.last_seen),
        key_expiry: stamp(peer.key_expiry),
        routes: peer.routes.clone(),
        rx: 0,
        tx: 0,
    }
}

/// `login` is the login the tunnel waits for, which outranks the netmap's state.
fn status(digest: &Digest, login: Option<&MeshLogin>) -> MeshStatus {
    MeshStatus {
        state: login.map_or_else(|| tailnet::state(digest), |_| MeshState::NeedsLogin),
        login: login.cloned().unwrap_or_default(),
        error: String::new(),
        network: digest.tailnet.clone(),
        own: digest.own.as_ref().map(peer),
        exit_node: digest.exit_node.clone(),
        peers: digest.peers.iter().map(peer).collect(),
    }
}

impl PublishedView {
    pub(crate) fn mesh_status(&self) -> MeshStatus {
        match &self.status {
            ViewStatus::Simple(state, error) => MeshStatus {
                state: *state,
                error: error.clone(),
                ..Default::default()
            },
            ViewStatus::Digest => status(&self.snapshot.digest, None),
            ViewStatus::Login(login) => status(&self.snapshot.digest, Some(login)),
        }
    }

    pub(crate) fn is_controllable(&self) -> bool {
        matches!(self.status, ViewStatus::Digest) && self.snapshot.state() == MeshState::Running
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;

    use super::*;

    fn sample(json: serde_json::Value) -> Arc<Digest> {
        crate::testing::digest(&json.to_string())
    }

    #[test]
    fn a_node_without_an_address_of_its_own_is_not_shown_as_running() {
        let waiting = sample(json!({"state": "Running"}));
        assert_eq!(status(&waiting, None).state, MeshState::Starting);
        let up = sample(json!({"state": "Running", "self": {"id": "s", "addrs": ["100.64.0.1"]}}));
        assert_eq!(status(&up, None).state, MeshState::Running);
    }

    #[test]
    fn a_digest_reads_as_the_status_a_host_shows() {
        let digest = sample(json!({
            "state": "Running",
            "tailnet": "example.com",
            "self": {
                "id": "s",
                "name": "laptop",
                "addrs": ["100.64.0.1"],
                "key_expiry": "2026-12-02T12:00:00Z"
            },
            "peers": [
                {
                    "id": "a",
                    "name": "phone",
                    "addrs": ["100.64.0.2"],
                    "last_seen": "2026-12-02T12:34:56.789Z",
                    "key_expiry": "not-a-timestamp"
                },
                {
                    "id": "b",
                    "name": "router",
                    "online": true,
                    "exit_option": true,
                    "last_seen": "",
                    "routes": ["10.1.0.0/16"]
                },
            ],
            "exit_node": "b",
        }));
        let status = status(&digest, None);
        assert_eq!(status.state, MeshState::Running);
        assert_eq!(status.network, "example.com");
        let own = status.own.unwrap();
        assert_eq!(own.name, "laptop");
        assert_eq!(own.key_expiry, 1_796_212_800_000);
        assert_eq!(status.exit_node, "b");
        assert_eq!(status.peers[0].last_seen, 1_796_214_896_000);
        assert_eq!(status.peers[0].key_expiry, 0);
        assert_eq!(status.peers[1].last_seen, 0);
        assert!(status.peers[1].exit_option && status.peers[1].online);
        assert_eq!(status.peers[1].routes, ["10.1.0.0/16"]);
    }

    #[test]
    fn each_node_state_reads_as_what_the_user_has_to_do() {
        let state = |name: &str| {
            let own = json!({"id": "s", "addrs": ["100.64.0.1"]});
            status(&sample(json!({"state": name, "self": own})), None).state
        };
        assert_eq!(state("Running"), MeshState::Running);
        assert_eq!(state("NeedsLogin"), MeshState::NeedsLogin);
        assert_eq!(state("NeedsApproval"), MeshState::NeedsApproval);
        assert_eq!(state("Starting"), MeshState::Starting);
    }

    #[test]
    fn a_login_the_tunnel_waits_for_outranks_the_netmap() {
        let running = sample(json!({"state": "Running"}));
        let waiting = status(&running, Some(&MeshLogin::Fetching));
        assert_eq!(waiting.state, MeshState::NeedsLogin);
        assert_eq!(waiting.login, MeshLogin::Fetching);
        assert_eq!(status(&running, None).login, MeshLogin::Idle);
    }

    #[test]
    fn traffic_counts_land_on_the_peers_they_name() {
        let mut status = status(&sample(json!({"peers": [{"id": "a"}, {"id": "c"}]})), None);
        let count = |id: &str, rx, tx| Traffic {
            id: id.into(),
            rx,
            tx,
        };
        let counts = [count("a", 10, 20), count("b", 1, 2)];
        apply_traffic(&mut status, &counts);
        assert_eq!((status.peers[0].rx, status.peers[0].tx), (10, 20));
        assert_eq!((status.peers[1].rx, status.peers[1].tx), (0, 0));
    }
}
