//! The mesh's side of `concord_tailscale`: what the node reaches outside itself, how the mesh
//! drives it, and its types as the rest of the mesh reads them.

mod env;
mod node;
mod snapshot;

use std::path::Path;
use std::sync::Arc;

use concord_common::mesh::TAILSCALE;
use concord_config::mesh::TailscaleMesh;
use concord_platform::HomeDir;
use concord_tailscale::{BackendState, Digest as NodeDigest, DigestPeer, NodeConfig, Secret};
use time::format_description::well_known::Rfc3339;
use time::{OffsetDateTime, Time, UtcOffset};

use crate::digest::{Digest, Dns, Peer, Record};

pub(crate) use env::NodeEnv;
pub(crate) use node::{Sink, TailnetNode, Wanted, listen_peerapi};
pub(crate) use snapshot::{Snapshot, Tailnet};

/// The environment variables tsnet falls back to are the node's to read.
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

/// The first label of the device's own name where the profile gives none.
fn device_name(configured: &str) -> String {
    if !configured.is_empty() {
        return configured.to_owned();
    }
    let own = concord_platform::hostname().unwrap_or_default();
    own.split('.').next().unwrap_or_default().to_owned()
}

/// Go's name for `ipn.State`.
fn state_name(state: BackendState) -> &'static str {
    match state {
        BackendState::Starting => "Starting",
        BackendState::NeedsLogin => "NeedsLogin",
        BackendState::NeedsApproval => "NeedsMachineAuth",
        BackendState::Running => "Running",
    }
}

pub(crate) fn digest(from: &NodeDigest) -> Digest {
    Digest {
        state: state_name(from.state).into(),
        tailnet: from.tailnet.clone(),
        magic_dns_suffix: from.magic_dns_suffix.clone(),
        own: from.own.as_ref().map(peer),
        peers: from.peers.iter().map(peer).collect(),
        exit_node: from.exit_node.clone(),
        exit_wanted: from.exit_wanted,
        dns: Dns {
            search: from.dns.search.clone(),
            local: from.dns.local.clone(),
            forward: from.dns.forward.clone(),
            extra: from
                .dns
                .extra
                .iter()
                .map(|record| Record {
                    name: record.name.clone(),
                    kind: record.kind.clone(),
                    value: record.value.clone(),
                })
                .collect(),
        },
    }
}

fn peer(from: &DigestPeer) -> Peer {
    Peer {
        id: from.id.clone(),
        name: from.name.clone(),
        dns_name: from.dns_name.clone(),
        addrs: from.addrs.clone(),
        os: from.os.clone(),
        online: from.online,
        exit_option: from.exit_option,
        last_seen: stamp(from.last_seen),
        key_expiry: stamp(from.key_expiry),
        hosted_addrs: from.hosted_addrs.clone(),
        routes: from.routes.clone(),
    }
}

/// Go's `time.RFC3339` of a UTC time, which has no fraction; empty for Go's zero time.
fn stamp(at: Option<OffsetDateTime>) -> String {
    at.and_then(|at| at.checked_to_offset(UtcOffset::UTC))
        .filter(|at| (at.year(), at.ordinal(), at.time()) != (1, 1, Time::MIDNIGHT))
        .and_then(|at| at.replace_nanosecond(0).ok())
        .and_then(|at| at.format(&Rfc3339).ok())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use concord_tailscale::{DigestDns, DigestRecord};
    use serde_json::json;

    use super::*;

    #[test]
    fn a_digest_converts_to_what_the_go_json_read_as() {
        let at = |nanos: i128| OffsetDateTime::from_unix_timestamp_nanos(nanos).unwrap();
        let from = NodeDigest {
            state: BackendState::NeedsApproval,
            tailnet: "example.com".into(),
            magic_dns_suffix: "tail.example".into(),
            own: Some(DigestPeer {
                id: "s".into(),
                addrs: vec!["100.64.0.1".parse().unwrap()],
                key_expiry: Some(at(1_796_212_800_000_000_000)),
                ..DigestPeer::default()
            }),
            peers: vec![DigestPeer {
                id: "a".into(),
                name: "phone".into(),
                dns_name: "phone.tail.example".into(),
                os: "android".into(),
                online: true,
                exit_option: true,
                last_seen: Some(at(1_796_214_896_789_000_000)),
                hosted_addrs: vec!["100.64.0.9".parse().unwrap()],
                routes: vec!["10.1.0.0/16".into()],
                ..DigestPeer::default()
            }],
            exit_node: "a".into(),
            exit_wanted: true,
            dns: DigestDns {
                search: vec!["tail.example".into()],
                local: vec!["tail.example".into()],
                forward: vec!["corp.example".into()],
                extra: vec![DigestRecord {
                    name: "svc.tail.example".into(),
                    kind: "A".into(),
                    value: "100.64.0.9".into(),
                }],
            },
        };
        let go: Digest = serde_json::from_value(json!({
            "state": "NeedsMachineAuth",
            "tailnet": "example.com",
            "magic_dns_suffix": "tail.example",
            "self": {"id": "s", "addrs": ["100.64.0.1"], "key_expiry": "2026-12-02T12:00:00Z"},
            "peers": [{
                "id": "a", "name": "phone", "dns_name": "phone.tail.example", "os": "android",
                "online": true, "exit_option": true, "last_seen": "2026-12-02T12:34:56Z",
                "hosted_addrs": ["100.64.0.9"], "routes": ["10.1.0.0/16"],
            }],
            "exit_node": "a",
            "exit_wanted": true,
            "dns": {
                "search": ["tail.example"], "local": ["tail.example"],
                "forward": ["corp.example"],
                "extra": [{"name": "svc.tail.example", "type": "A", "value": "100.64.0.9"}],
            },
        }))
        .unwrap();
        assert_eq!(digest(&from), go);
    }

    #[test]
    fn states_go_by_their_go_names_and_a_zero_time_is_empty() {
        assert_eq!(state_name(BackendState::Starting), "Starting");
        assert_eq!(state_name(BackendState::NeedsLogin), "NeedsLogin");
        assert_eq!(state_name(BackendState::Running), "Running");
        let zero = time::Date::from_ordinal_date(1, 1).unwrap().midnight();
        assert_eq!(stamp(Some(zero.assume_utc())), "");
        assert_eq!(stamp(None), "");
    }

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
