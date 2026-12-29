use serde::Deserialize;

use super::nullable;

#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(default)]
pub(crate) struct FilterRule {
    #[serde(rename = "SrcIPs", deserialize_with = "nullable::or_default")]
    pub(crate) src_ips: Vec<String>,
    /// Obsolete, as `NetPortRange::bits` is: Go rejects the whole filter over either.
    #[serde(rename = "SrcBits", deserialize_with = "nullable::or_default")]
    pub(crate) src_bits: Vec<i64>,
    #[serde(rename = "DstPorts", deserialize_with = "nullable::or_default")]
    pub(crate) dst_ports: Vec<NetPortRange>,
    #[serde(rename = "IPProto", deserialize_with = "nullable::or_default")]
    pub(crate) ip_proto: Vec<i64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub(crate) struct NetPortRange {
    #[serde(rename = "IP")]
    pub(crate) ip: String,
    #[serde(rename = "Bits")]
    pub(crate) bits: Option<i64>,
    #[serde(rename = "Ports")]
    pub(crate) ports: PortRange,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub(crate) struct PortRange {
    pub(crate) first: u16,
    pub(crate) last: u16,
}
