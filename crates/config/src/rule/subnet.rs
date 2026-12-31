//! `SUBNET` and `CELLULAR-RADIO` payloads: what the current default
//! network is, as the host reported it.

use std::net::IpAddr;

use concord_common::{NetworkIdentity, NetworkType};

use crate::domain::wildcard_match;
use crate::error::{ConfigError, Result};

/// Surge's `SUBNET` condition: what the current default network is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubnetCond {
    Type(NetworkType),
    /// A `*`/`?` pattern over the SSID, case-sensitive.
    Ssid(String),
    /// A `*`/`?` pattern over the BSSID, stored lowercase.
    Bssid(String),
    Router(IpAddr),
    MccMnc(String),
    /// No prefix: an SSID, a BSSID or a router address, whichever it equals.
    /// With `*`/`?` in it, a pattern over the SSID.
    Bare(String),
}

pub(super) fn subnet_payload(payload: &str) -> Result<SubnetCond> {
    let payload = payload.trim();
    let (kind, value) = match payload.split_once(':') {
        Some((kind, value))
            if matches!(
                kind.trim().to_ascii_uppercase().as_str(),
                "TYPE" | "SSID" | "BSSID" | "ROUTER" | "MCCMNC"
            ) =>
        {
            (kind.trim().to_ascii_uppercase(), value.trim())
        }
        _ => return Ok(SubnetCond::Bare(payload.to_string())),
    };
    if value.is_empty() {
        return Err(ConfigError::new(format!(
            "SUBNET needs a value after {kind}:"
        )));
    }
    Ok(match kind.as_str() {
        "TYPE" => SubnetCond::Type(NetworkType::parse(value).ok_or_else(|| {
            ConfigError::new(format!(
                "unsupported SUBNET type {value}, only WIFI/WIRED/CELLULAR"
            ))
        })?),
        "SSID" => SubnetCond::Ssid(value.to_string()),
        "BSSID" => SubnetCond::Bssid(value.to_ascii_lowercase()),
        "ROUTER" => SubnetCond::Router(
            value
                .parse::<IpAddr>()
                .map(concord_common::addr::unmap)
                .map_err(|_| {
                    ConfigError::new(format!("SUBNET ROUTER is not an IP address: {value}"))
                })?,
        ),
        _ => {
            if !value.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(ConfigError::new(format!(
                    "SUBNET MCCMNC is digits only: {value}"
                )));
            }
            SubnetCond::MccMnc(value.to_string())
        }
    })
}

/// The radio names Surge and ProjectClash accept, in their canonical spelling.
const CELLULAR_RADIOS: &[&str] = &[
    "GPRS",
    "Edge",
    "WCDMA",
    "HSDPA",
    "HSUPA",
    "CDMA1x",
    "CDMAEVDORev0",
    "CDMAEVDORevA",
    "CDMAEVDORevB",
    "eHRPD",
    "HRPD",
    "LTE",
    "NRNSA",
    "NR",
];

pub(super) fn cellular_radio(payload: &str) -> Result<String> {
    let value = payload.trim();
    let value = value
        .strip_prefix("CTRadioAccessTechnology")
        .unwrap_or(value);
    CELLULAR_RADIOS
        .iter()
        .find(|radio| radio.eq_ignore_ascii_case(value))
        .map(|radio| radio.to_string())
        .ok_or_else(|| {
            ConfigError::new(format!(
                "unsupported cellular radio {value}, only {}",
                CELLULAR_RADIOS.join("/")
            ))
        })
}

impl SubnetCond {
    /// Whether the reported network satisfies the condition: `None` when the
    /// field it reads was not reported, so `NOT` cannot turn an unknown
    /// network into a match. A reported field that differs is `Some(false)`.
    pub fn matches(&self, id: &NetworkIdentity) -> Option<bool> {
        match self {
            SubnetCond::Type(kind) => id.kind.map(|current| current == *kind),
            SubnetCond::Ssid(pattern) => id
                .ssid
                .as_deref()
                .map(|ssid| wildcard_match(pattern.as_bytes(), ssid.as_bytes(), false)),
            SubnetCond::Bssid(pattern) => id
                .bssid
                .as_deref()
                .map(|bssid| wildcard_match(pattern.as_bytes(), bssid.as_bytes(), true)),
            SubnetCond::Router(router) => (!id.routers.is_empty()).then(|| {
                id.routers
                    .iter()
                    .any(|known| concord_common::addr::unmap(*known) == *router)
            }),
            SubnetCond::MccMnc(code) => {
                if id.kind == Some(NetworkType::Wifi) {
                    Some(false)
                } else {
                    id.mcc_mnc
                        .as_deref()
                        .map(|current| current == code.as_str())
                }
            }
            SubnetCond::Bare(value) => {
                if value.contains(['*', '?']) {
                    return id
                        .ssid
                        .as_deref()
                        .map(|ssid| wildcard_match(value.as_bytes(), ssid.as_bytes(), false));
                }
                let router = value
                    .parse::<IpAddr>()
                    .ok()
                    .map(concord_common::addr::unmap);
                let matched = id.ssid.as_deref() == Some(value.as_str())
                    || id
                        .bssid
                        .as_deref()
                        .is_some_and(|bssid| bssid.eq_ignore_ascii_case(value))
                    || router.is_some_and(|router| {
                        id.routers
                            .iter()
                            .any(|known| concord_common::addr::unmap(*known) == router)
                    });
                if matched {
                    Some(true)
                } else if id.ssid.is_some() && id.bssid.is_some() && !id.routers.is_empty() {
                    Some(false)
                } else {
                    None
                }
            }
        }
    }

    /// The payload as a connection record and a logic rule show it.
    pub fn payload(&self) -> String {
        match self {
            SubnetCond::Type(kind) => format!("TYPE:{}", kind.as_str()),
            SubnetCond::Ssid(pattern) => format!("SSID:{pattern}"),
            SubnetCond::Bssid(pattern) => format!("BSSID:{pattern}"),
            SubnetCond::Router(router) => format!("ROUTER:{router}"),
            SubnetCond::MccMnc(code) => format!("MCCMNC:{code}"),
            SubnetCond::Bare(value) => value.clone(),
        }
    }
}
