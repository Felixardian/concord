use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

use concord_common::cidr::{self, IpCidr};
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use time::OffsetDateTime;
use ts_keys::{DiscoPublicKey, NodePublicKey};

use super::hostinfo::Hostinfo;
use super::{keys, nullable};

pub(crate) type CapMap = BTreeMap<String, Vec<Value>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct Prefix {
    pub(crate) addr: IpAddr,
    pub(crate) bits: u8,
}

impl Prefix {
    pub(crate) fn contains(self, ip: IpAddr) -> bool {
        cidr::same_net(self.addr, ip, self.bits)
    }

    #[must_use]
    pub(crate) fn masked(self) -> Self {
        let net = IpCidr {
            addr: self.addr,
            prefix: self.bits,
        };
        net.masked().into()
    }

    pub(crate) fn is_single_ip(self) -> bool {
        self.bits == cidr::width(self.addr)
    }
}

impl From<IpCidr> for Prefix {
    fn from(net: IpCidr) -> Self {
        Self {
            addr: net.addr,
            bits: net.prefix,
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("invalid address prefix {0:?}")]
pub(crate) struct InvalidPrefix(String);

impl FromStr for Prefix {
    type Err = InvalidPrefix;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let net = IpCidr::parse(text).ok_or_else(|| InvalidPrefix(text.to_owned()))?;
        Ok(net.into())
    }
}

impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.bits)
    }
}

impl Serialize for Prefix {
    fn serialize<S: Serializer>(&self, out: S) -> Result<S::Ok, S::Error> {
        out.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Prefix {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        String::deserialize(input)?
            .parse()
            .map_err(D::Error::custom)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub(crate) struct Node {
    #[serde(rename = "ID")]
    pub(crate) id: i64,
    #[serde(rename = "StableID")]
    pub(crate) stable_id: String,
    /// The FQDN, with its trailing dot.
    pub(crate) name: String,
    pub(crate) user: i64,
    #[serde(with = "keys::optional")]
    pub(crate) key: Option<NodePublicKey>,
    /// `None`: it does not expire.
    #[serde(deserialize_with = "nullable::timestamp::deserialize")]
    pub(crate) key_expiry: Option<OffsetDateTime>,
    #[serde(with = "nullable::go_bytes")]
    pub(crate) key_signature: Vec<u8>,
    #[serde(with = "keys::optional")]
    pub(crate) disco_key: Option<DiscoPublicKey>,
    #[serde(deserialize_with = "nullable::or_default")]
    pub(crate) addresses: Vec<Prefix>,
    /// `None` means the same as `addresses`, an empty list means none.
    #[serde(rename = "AllowedIPs")]
    pub(crate) allowed_ips: Option<Vec<Prefix>>,
    #[serde(deserialize_with = "endpoints")]
    pub(crate) endpoints: Vec<SocketAddr>,
    #[serde(rename = "DERP")]
    pub(crate) legacy_derp: String,
    #[serde(rename = "HomeDERP")]
    pub(crate) home_derp: i64,
    #[serde(deserialize_with = "nullable::or_default")]
    pub(crate) hostinfo: Hostinfo,
    pub(crate) cap: i64,
    #[serde(deserialize_with = "nullable::or_default")]
    pub(crate) tags: Vec<String>,
    #[serde(deserialize_with = "nullable::or_default")]
    pub(crate) primary_routes: Vec<Prefix>,
    #[serde(deserialize_with = "nullable::timestamp::deserialize")]
    pub(crate) last_seen: Option<OffsetDateTime>,
    pub(crate) online: Option<bool>,
    pub(crate) machine_authorized: bool,
    /// What servers sent before `cap_map`; Go folds the self node's into it.
    #[serde(deserialize_with = "nullable::or_default")]
    pub(crate) capabilities: Vec<String>,
    #[serde(deserialize_with = "nullable::lists")]
    pub(crate) cap_map: CapMap,
    #[serde(rename = "UnsignedPeerAPIOnly")]
    pub(crate) unsigned_peer_api_only: bool,
    pub(crate) expired: bool,
    #[serde(deserialize_with = "nullable::addr")]
    pub(crate) self_node_v4_masq_addr_for_this_peer: Option<IpAddr>,
    #[serde(deserialize_with = "nullable::addr")]
    pub(crate) self_node_v6_masq_addr_for_this_peer: Option<IpAddr>,
    #[serde(rename = "IsWireGuardOnly")]
    pub(crate) is_wireguard_only: bool,
    pub(crate) is_jailed: bool,
}

impl Node {
    /// Go's `upgradeNode`, for every node received: the legacy `DERP` address becomes
    /// `home_derp`, `allowed_ips` is filled in, and an unsigned peer keeps its own addresses only.
    pub(crate) fn upgrade(&mut self) {
        let legacy = std::mem::take(&mut self.legacy_derp);
        if self.home_derp == 0
            && let Some(region) = legacy.strip_prefix("127.3.3.40:")
        {
            self.home_derp = region.parse::<u16>().map_or(0, i64::from);
        }
        if self.unsigned_peer_api_only || self.allowed_ips.is_none() {
            self.allowed_ips = Some(self.addresses.clone());
        }
    }
}

/// A partial update of one peer: `None` and zero leave a field as it was.
#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub(crate) struct PeerChange {
    #[serde(rename = "NodeID")]
    pub(crate) node_id: i64,
    #[serde(rename = "DERPRegion")]
    pub(crate) derp_region: i64,
    pub(crate) cap: i64,
    #[serde(deserialize_with = "nullable::lists_patch")]
    pub(crate) cap_map: Option<CapMap>,
    #[serde(deserialize_with = "endpoints_patch")]
    pub(crate) endpoints: Option<Vec<SocketAddr>>,
    #[serde(with = "keys::optional")]
    pub(crate) key: Option<NodePublicKey>,
    #[serde(deserialize_with = "nullable::go_bytes::patch")]
    pub(crate) key_signature: Option<Vec<u8>>,
    #[serde(deserialize_with = "keys::patch")]
    pub(crate) disco_key: Option<Option<DiscoPublicKey>>,
    pub(crate) online: Option<bool>,
    #[serde(deserialize_with = "nullable::timestamp::patch")]
    pub(crate) last_seen: Option<Option<OffsetDateTime>>,
    /// `Some(None)`: it no longer expires.
    #[serde(deserialize_with = "nullable::timestamp::patch")]
    pub(crate) key_expiry: Option<Option<OffsetDateTime>>,
}

fn endpoints<'de, D: Deserializer<'de>>(input: D) -> Result<Vec<SocketAddr>, D::Error> {
    endpoints_patch(input).map(Option::unwrap_or_default)
}

fn endpoints_patch<'de, D>(input: D) -> Result<Option<Vec<SocketAddr>>, D::Error>
where
    D: Deserializer<'de>,
{
    let Some(list) = Option::<Vec<String>>::deserialize(input)? else {
        return Ok(None);
    };
    // Go accepts a named IPv6 zone, which `SocketAddr` cannot hold and no peer can use.
    list.iter()
        .filter(|text| !text.contains('%'))
        .map(|text| text.parse::<SocketAddr>().map_err(D::Error::custom))
        .collect::<Result<_, _>>()
        .map(Some)
}
