use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use ts_keys::{DiscoPublicKey, NodePublicKey};

use super::derp::DerpMap;
use super::dns::DnsConfig;
use super::filter::FilterRule;
use super::hostinfo::Hostinfo;
use super::node::{Node, PeerChange};
use super::register::UserProfile;
use super::{keys, nullable};

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct MapRequest {
    pub(crate) version: u16,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub(crate) compress: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub(crate) keep_alive: bool,
    #[serde(serialize_with = "keys::text")]
    pub(crate) node_key: NodePublicKey,
    #[serde(serialize_with = "keys::text")]
    pub(crate) disco_key: DiscoPublicKey,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub(crate) stream: bool,
    pub(crate) hostinfo: Hostinfo,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) endpoints: Vec<SocketAddr>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) endpoint_types: Vec<u8>,
    #[serde(rename = "TKAHead", skip_serializing_if = "String::is_empty")]
    pub(crate) tka_head: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub(crate) omit_peers: bool,
}

/// A delta on the previous response of the session: a field left at its default changes nothing.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub(crate) struct MapResponse {
    pub(crate) keep_alive: bool,
    pub(crate) ping_request: Option<PingRequest>,
    pub(crate) node: Option<Node>,
    #[serde(rename = "DERPMap")]
    pub(crate) derp_map: Option<DerpMap>,
    #[serde(deserialize_with = "nullable::or_default")]
    pub(crate) peers: Vec<Node>,
    #[serde(deserialize_with = "nullable::or_default")]
    pub(crate) peers_changed: Vec<Node>,
    #[serde(deserialize_with = "nullable::or_default")]
    pub(crate) peers_removed: Vec<i64>,
    #[serde(deserialize_with = "nullable::or_default")]
    pub(crate) peers_changed_patch: Vec<PeerChange>,
    #[serde(deserialize_with = "nullable::or_default")]
    pub(crate) peer_seen_change: BTreeMap<i64, bool>,
    #[serde(deserialize_with = "nullable::or_default")]
    pub(crate) online_change: BTreeMap<i64, bool>,
    #[serde(rename = "DNSConfig")]
    pub(crate) dns_config: Option<DnsConfig>,
    pub(crate) domain: String,
    pub(crate) packet_filter: Option<Vec<FilterRule>>,
    /// Applied after `packet_filter`, in key order. A `null` value deletes that filter; under
    /// `*` it first deletes them all.
    #[serde(deserialize_with = "nullable::or_default")]
    pub(crate) packet_filters: BTreeMap<String, Option<Vec<FilterRule>>>,
    #[serde(deserialize_with = "nullable::or_default")]
    pub(crate) user_profiles: Vec<UserProfile>,
    pub(crate) health: Option<Vec<String>>,
    #[serde(deserialize_with = "nullable::or_default")]
    pub(crate) display_messages: BTreeMap<String, Option<DisplayMessage>>,
    #[serde(deserialize_with = "nullable::timestamp::deserialize")]
    pub(crate) control_time: Option<OffsetDateTime>,
    /// `None` in the first response: Tailnet Lock is off; later: unchanged.
    #[serde(rename = "TKAInfo")]
    pub(crate) tka_info: Option<TkaInfo>,
    pub(crate) debug: Option<ControlDebug>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub(crate) struct PingRequest {
    #[serde(rename = "URL")]
    pub(crate) url: String,
    #[serde(rename = "URLIsNoise")]
    pub(crate) url_is_noise: bool,
    pub(crate) log: bool,
    pub(crate) types: String,
    #[serde(rename = "IP", deserialize_with = "nullable::addr")]
    pub(crate) ip: Option<IpAddr>,
    #[serde(with = "nullable::go_bytes")]
    pub(crate) payload: Vec<u8>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub(crate) struct DisplayMessage {
    pub(crate) title: String,
    pub(crate) text: String,
    pub(crate) severity: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub(crate) struct TkaInfo {
    pub(crate) head: String,
    pub(crate) disabled: bool,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub(crate) struct ControlDebug {
    /// The server's to ask and the client's to cap; Go sleeps five minutes at most.
    pub(crate) sleep_seconds: f64,
    pub(crate) exit: Option<i64>,
}
