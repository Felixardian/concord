use std::collections::BTreeMap;

use serde::Deserialize;

use super::nullable;

#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(default)]
pub(crate) struct DerpMap {
    #[serde(rename = "HomeParams")]
    pub(crate) home_params: Option<HomeParams>,
    /// `None` keeps the previous regions and `omit_default_regions`. A `null` region, which
    /// Headscale has sent, is to be dropped.
    #[serde(rename = "Regions")]
    pub(crate) regions: Option<BTreeMap<i64, Option<DerpRegion>>>,
    #[serde(rename = "omitDefaultRegions")]
    pub(crate) omit_default_regions: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub(crate) struct HomeParams {
    pub(crate) region_score: Option<BTreeMap<i64, f64>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub(crate) struct DerpRegion {
    pub(crate) region_code: String,
    pub(crate) avoid: bool,
    pub(crate) no_measure_no_home: bool,
    #[serde(deserialize_with = "nullable::or_default")]
    pub(crate) nodes: Vec<DerpNode>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub(crate) struct DerpNode {
    pub(crate) name: String,
    pub(crate) host_name: String,
    pub(crate) cert_name: String,
    #[serde(rename = "IPv4")]
    pub(crate) ipv4: String,
    #[serde(rename = "IPv6")]
    pub(crate) ipv6: String,
    #[serde(rename = "STUNPort")]
    pub(crate) stun_port: i32,
    #[serde(rename = "STUNOnly")]
    pub(crate) stun_only: bool,
    #[serde(rename = "DERPPort")]
    pub(crate) derp_port: u16,
}
