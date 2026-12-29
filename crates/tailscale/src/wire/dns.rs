use std::collections::BTreeMap;
use std::net::IpAddr;

use serde::Deserialize;

use super::nullable;

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub(crate) struct DnsConfig {
    /// By domain suffix. No resolver, sent as `null` or `[]`: the node answers it itself.
    #[serde(deserialize_with = "nullable::lists")]
    pub(crate) routes: BTreeMap<String, Vec<Resolver>>,
    #[serde(deserialize_with = "nullable::or_default")]
    pub(crate) domains: Vec<String>,
    pub(crate) proxied: bool,
    #[serde(deserialize_with = "nullable::or_default")]
    pub(crate) cert_domains: Vec<String>,
    #[serde(deserialize_with = "nullable::or_default")]
    pub(crate) extra_records: Vec<DnsRecord>,
    #[serde(deserialize_with = "nullable::or_default")]
    pub(crate) exit_node_filtered_set: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub(crate) struct Resolver {
    pub(crate) addr: String,
    #[serde(deserialize_with = "nullable::or_default")]
    pub(crate) bootstrap_resolution: Vec<IpAddr>,
    pub(crate) use_with_exit_node: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub(crate) struct DnsRecord {
    pub(crate) name: String,
    #[serde(rename = "Type")]
    pub(crate) kind: String,
    pub(crate) value: String,
}
