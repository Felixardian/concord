use serde::Deserialize;

use super::node::{CapMap, Prefix};
use super::nullable;

#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(default)]
pub(crate) struct FilterRule {
    #[serde(rename = "SrcIPs", deserialize_with = "nullable::or_default")]
    pub(crate) src_ips: Vec<String>,
    /// Obsolete: Go rejects the whole filter when any rule has one.
    #[serde(rename = "SrcBits", deserialize_with = "nullable::or_default")]
    pub(crate) src_bits: Vec<i64>,
    #[serde(rename = "DstPorts", deserialize_with = "nullable::or_default")]
    pub(crate) dst_ports: Vec<NetPortRange>,
    /// Empty means TCP, UDP and ICMP. Numbers outside `u8` are to be ignored.
    #[serde(rename = "IPProto", deserialize_with = "nullable::or_default")]
    pub(crate) ip_proto: Vec<i64>,
    #[serde(rename = "CapGrant", deserialize_with = "nullable::or_default")]
    pub(crate) cap_grant: Vec<CapGrant>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub(crate) struct NetPortRange {
    #[serde(rename = "IP")]
    pub(crate) ip: String,
    #[serde(rename = "Ports")]
    pub(crate) ports: PortRange,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub(crate) struct PortRange {
    pub(crate) first: u16,
    pub(crate) last: u16,
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub(crate) struct CapGrant {
    #[serde(deserialize_with = "nullable::or_default")]
    pub(crate) dsts: Vec<Prefix>,
    #[serde(deserialize_with = "nullable::or_default")]
    pub(crate) caps: Vec<String>,
    #[serde(deserialize_with = "nullable::lists")]
    pub(crate) cap_map: CapMap,
}
