//! `SUBNET` and `CELLULAR-RADIO` payloads: what the current default
//! network is, as the host reported it.

use std::net::IpAddr;

use concord_common::NetworkType;

use super::SubnetCond;
use crate::error::{ConfigError, Result};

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
