use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::node::Prefix;
use super::nullable;

pub(crate) const PEERAPI4: &str = "peerapi4";
pub(crate) const PEERAPI6: &str = "peerapi6";
pub(crate) const PEERAPI_DNS_PROXY: &str = "peerapi-dns-proxy";

/// Both what this node reports and what it reads about a peer.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub(crate) struct Hostinfo {
    #[serde(rename = "IPNVersion", skip_serializing_if = "String::is_empty")]
    pub(crate) ipn_version: String,
    /// Go refuses to register without one.
    #[serde(rename = "BackendLogID", skip_serializing_if = "String::is_empty")]
    pub(crate) backend_log_id: String,
    #[serde(rename = "OS", skip_serializing_if = "String::is_empty")]
    pub(crate) os: String,
    #[serde(rename = "OSVersion", skip_serializing_if = "String::is_empty")]
    pub(crate) os_version: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub(crate) hostname: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub(crate) app: String,
    #[serde(
        rename = "RoutableIPs",
        deserialize_with = "nullable::or_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub(crate) routable_ips: Vec<Prefix>,
    #[serde(
        deserialize_with = "nullable::or_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub(crate) services: Vec<Service>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) net_info: Option<NetInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) userspace: Option<bool>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub(crate) struct Service {
    pub(crate) proto: String,
    pub(crate) port: u16,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct NetInfo {
    #[serde(
        rename = "MappingVariesByDestIP",
        skip_serializing_if = "Option::is_none"
    )]
    pub(crate) mapping_varies_by_dest_ip: Option<bool>,
    #[serde(rename = "WorkingUDP", skip_serializing_if = "Option::is_none")]
    pub(crate) working_udp: Option<bool>,
    #[serde(rename = "HavePortMap", skip_serializing_if = "std::ops::Not::not")]
    pub(crate) have_port_map: bool,
    #[serde(rename = "UPnP", skip_serializing_if = "Option::is_none")]
    pub(crate) upnp: Option<bool>,
    #[serde(rename = "PMP", skip_serializing_if = "Option::is_none")]
    pub(crate) pmp: Option<bool>,
    #[serde(rename = "PCP", skip_serializing_if = "Option::is_none")]
    pub(crate) pcp: Option<bool>,
    #[serde(rename = "PreferredDERP", skip_serializing_if = "is_zero")]
    pub(crate) preferred_derp: i64,
    /// Seconds, keyed `<region>-v4` or `<region>-v6`.
    #[serde(
        rename = "DERPLatency",
        deserialize_with = "nullable::or_default",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub(crate) derp_latency: BTreeMap<String, f64>,
}

fn is_zero(id: &i64) -> bool {
    *id == 0
}
