use std::net::{Ipv4Addr, Ipv6Addr};

use serde_json::Value;

use crate::Map;
use crate::error::{ConfigError, Result};
use crate::keys::{self, Tier};
use crate::lenient::{Fields, MihomoType, scalar_text, to_bool};
use crate::net::{IpCidr, parse_cidr};
use crate::raw::{RawConfig, asks_for_something};
use crate::report::{Cause, IGNORED, Kind, LoadReport, Notice, Platform};
use crate::shape::Judge;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TunConfig {
    pub enable: bool,
    pub device: String,
    pub auto_route: bool,
    pub auto_detect_interface: bool,
    pub dns_hijack: Vec<String>,
    pub route_address: Vec<IpCidr>,
    pub route_exclude_address: Vec<IpCidr>,
    pub strict_route: bool,
    pub mtu: u32,
    pub congestion_controller: String,
    pub udp_timeout: i64,
    pub disable_icmp_forwarding: bool,
    /// `None` when the profile does not say.
    pub gso: Option<bool>,
    pub include_interface: Vec<String>,
    pub exclude_interface: Vec<String>,
    pub include_mac_address: Vec<[u8; 6]>,
    pub exclude_mac_address: Vec<[u8; 6]>,
    pub include_uid: Vec<u32>,
    pub exclude_uid: Vec<u32>,
    pub exclude_src_port: Vec<u16>,
    pub exclude_dst_port: Vec<u16>,
    pub auto_redirect: bool,
    /// Zero marks and a zero rule index ask for the defaults.
    pub auto_redirect_input_mark: u32,
    pub auto_redirect_output_mark: u32,
    pub auto_redirect_iproute2_fallback_rule_index: u32,
    /// Names of `ipcidr` rule providers.
    pub route_address_set: Vec<String>,
    pub route_exclude_address_set: Vec<String>,
}

const MAC_KEYS: [&str; 2] = ["include-mac-address", "exclude-mac-address"];

#[derive(Default)]
struct MacList {
    addresses: Vec<[u8; 6]>,
    has_long: bool,
}

// Go's net.ParseMAC accepts pairs, dotted groups of four and unbroken hex.
fn mac_bytes(text: &str) -> Option<Vec<u8>> {
    if !(12..=59).contains(&text.len()) {
        return None;
    }
    let bytes = text.as_bytes();
    let (width, separator) = match bytes.get(2) {
        Some(&separator @ (b':' | b'-')) => (2, separator),
        _ if bytes.get(4) == Some(&b'.') => (4, b'.'),
        _ => {
            return hex::decode(text)
                .ok()
                .filter(|v| matches!(v.len(), 6 | 8 | 20));
        }
    };
    let mut digits = Vec::new();
    for part in bytes.split(|b| *b == separator) {
        if part.len() != width {
            return None;
        }
        digits.extend_from_slice(part);
    }
    hex::decode(digits)
        .ok()
        .filter(|v| matches!(v.len(), 6 | 8 | 20))
}

fn mac_list(map: &Map, key: &str) -> Result<MacList> {
    let mut list = MacList::default();
    let Some(value) = map.get(key).filter(|v| !v.is_null()) else {
        return Ok(list);
    };
    let values = value
        .as_array()
        .ok_or_else(|| ConfigError::new(format!("tun.{key} must be a list of MAC addresses")))?;
    for (index, value) in values.iter().enumerate() {
        let bytes = value.as_str().and_then(mac_bytes).ok_or_else(|| {
            ConfigError::new(format!("invalid MAC address at tun.{key}[{index}]"))
        })?;
        if let Ok(address) = bytes.try_into() {
            list.addresses.push(address);
        } else {
            list.has_long = true;
        }
    }
    list.addresses.sort_unstable();
    list.addresses.dedup();
    Ok(list)
}

const SET_KEYS: [&str; 2] = ["route-address-set", "route-exclude-address-set"];
const FALLBACK_RULE_INDEX: &str = "auto-redirect-iproute2-fallback-rule-index";

/// What mihomo's decoder takes for a key this core does not use.
#[derive(Clone, Copy)]
enum Takes {
    Bool,
    Text,
    Texts,
    /// A list of `netip.Addr`.
    Addresses,
    As(MihomoType),
}

const UNUSED: [(&str, Takes); 22] = [
    ("stack", Takes::As(MihomoType::Name(is_stack))),
    ("dns-mode", Takes::Text),
    ("gso-max-size", Takes::As(MihomoType::UINT32)),
    ("inet6-address", Takes::As(MihomoType::Prefixes)),
    ("iproute2-table-index", Takes::As(MihomoType::INT)),
    ("iproute2-rule-index", Takes::As(MihomoType::INT)),
    ("loopback-address", Takes::Addresses),
    // Used, but only where `auto-redirect` runs.
    ("include-mac-address", Takes::Texts),
    ("exclude-mac-address", Takes::Texts),
    ("include-uid-range", Takes::Texts),
    ("exclude-uid-range", Takes::Texts),
    ("exclude-src-port-range", Takes::Texts),
    ("exclude-dst-port-range", Takes::Texts),
    ("include-android-user", Takes::As(MihomoType::INTS)),
    ("include-package", Takes::Texts),
    ("exclude-package", Takes::Texts),
    ("endpoint-independent-nat", Takes::Bool),
    ("icmp-timeout", Takes::As(MihomoType::INT)),
    ("file-descriptor", Takes::As(MihomoType::INT)),
    ("recvmsgx", Takes::Bool),
    ("sendmsgx", Takes::Bool),
    ("processors-per-channel", Takes::As(MihomoType::INT)),
];

fn is_stack(name: &str) -> bool {
    matches!(name, "gvisor" | "system" | "mixed" | "mips")
}

fn is_address(value: &Value) -> bool {
    match value {
        Value::Null | Value::Object(_) => true,
        Value::String(text) => {
            let (ip, zone) = text.split_once('%').unwrap_or((text, "zone"));
            text.is_empty()
                || ip.parse::<Ipv6Addr>().is_ok() && !zone.is_empty()
                || text.parse::<Ipv4Addr>().is_ok()
        }
        _ => false,
    }
}

impl Takes {
    fn refuses(self, f: &Fields<'_>, key: &str, value: &Value) -> bool {
        let list = |valid: fn(&Value) -> bool| match value {
            Value::Array(items) => !items.iter().all(valid),
            _ => true,
        };
        match self {
            Takes::Bool => to_bool(value).is_none(),
            Takes::Text => scalar_text(value).is_none(),
            Takes::Texts => list(|item| item.is_null() || scalar_text(item).is_some()),
            Takes::Addresses => list(is_address),
            Takes::As(expected) => f.mihomo_refuses(key, expected),
        }
    }
}

/// Refuses what mihomo's decoder refuses in the keys this core does not use.
fn check_unused(map: &Map, f: &Fields<'_>) -> Result<()> {
    let refused = UNUSED.iter().find(|(key, takes)| {
        let value = map.get(*key).filter(|value| !value.is_null());
        value.is_some_and(|value| takes.refuses(f, key, value))
    });
    match refused {
        Some((key, _)) => Err(ConfigError::new(format!("tun.{key}: invalid value"))),
        None => Ok(()),
    }
}

fn set_names(map: &Map, key: &str) -> Result<Vec<String>> {
    let Some(value) = map.get(key).filter(|value| !value.is_null()) else {
        return Ok(Vec::new());
    };
    let text = |value: &Value| match value {
        Value::Null => Some(String::new()),
        value => scalar_text(value),
    };
    value
        .as_array()
        .and_then(|values| values.iter().map(text).collect())
        .ok_or_else(|| {
            ConfigError::new(format!(
                "cannot parse 'tun.{key}' as a list of rule provider names"
            ))
        })
}

fn cidrs(f: &mut Fields<'_>, key: &str) -> Result<Vec<IpCidr>> {
    f.strings(key)?
        .iter()
        .enumerate()
        .map(|(index, text)| {
            parse_cidr(text).map_err(|err| err.prefixed(&format!("tun.{key}[{index}]: ")))
        })
        .collect()
}

/// mihomo still appends the old per-family keys to the merged lists (`listener/sing_tun/server.go`).
fn routes(judge: &mut Judge<'_>, f: &mut Fields<'_>, keys: [&str; 3]) -> Result<Vec<IpCidr>> {
    let mut out = Vec::new();
    for key in keys {
        out.extend(judge.read(f, key, MihomoType::Prefixes, cidrs)?);
    }
    Ok(out)
}

fn ints<T: TryFrom<i128>>(
    judge: &mut Judge<'_>,
    f: &mut Fields<'_>,
    key: &str,
    max: i128,
) -> Result<Vec<T>> {
    let read = |f: &mut Fields<'_>, key: &str| f.ints(key, 0, max);
    Ok(narrow(judge.read(
        f,
        key,
        MihomoType::Ints(0, max),
        read,
    )?))
}

fn narrow<T: TryFrom<i128>>(values: Vec<i128>) -> Vec<T> {
    values
        .into_iter()
        .filter_map(|n| T::try_from(n).ok())
        .collect()
}

pub(crate) fn load(
    raw: &RawConfig,
    fields: TunFields,
    platform: Platform,
    report: &mut LoadReport,
) -> Result<TunConfig> {
    let tun = fields.build(raw.tun(), platform, report)?;
    for (key, value) in raw.tun() {
        if !asks_for_something(value) {
            continue;
        }
        if keys::TUN.of(key) == Some(Tier::T2)
            || (MAC_KEYS.contains(&key.as_str()) && !tun.filters_mac(platform))
        {
            report.add(ignored(key, value, raw, &tun));
        } else if SET_KEYS.contains(&key.as_str()) && !(tun.auto_route && tun.auto_redirect) {
            let kind = Kind::Info("unsupported_key");
            report.add(Notice::ignored_key(kind, format!("tun.{key}"), IGNORED));
        }
    }
    Ok(tun)
}

fn ignored(key: &str, value: &Value, raw: &RawConfig, tun: &TunConfig) -> Notice {
    let info = Kind::Info("unsupported_key");
    let address = (Kind::Warn(Cause::TunAddress), IGNORED);
    let capture = (Kind::Warn(Cause::TunCapture), IGNORED);
    let (kind, text) = match key {
        // These move what the TUN captures too, but there the host picks the apps.
        "include-package" | "exclude-package" | "include-android-user" => (
            info,
            "key is not supported by this core and is ignored, so the TUN captures other apps than the profile says; an app that embeds the core picks the apps itself",
        ),
        "inet6-address" if raw.general().get("ipv6") != Some(&Value::Bool(false)) => address,
        "loopback-address" => address,
        "include-mac-address"
        | "exclude-mac-address"
        | "include-uid-range"
        | "exclude-uid-range"
        | "exclude-src-port-range"
        | "exclude-dst-port-range" => capture,
        // mihomo then leaves the system's resolver alone (sing-tun `tun.go` `DNSModeOrDefault`);
        // this core takes it over whenever `auto-route` is on.
        "dns-mode" if tun.auto_route && value.as_str() == Some("disabled") => {
            (Kind::Warn(Cause::TunDnsMode), IGNORED)
        }
        _ => (info, IGNORED),
    };
    Notice::ignored_key(kind, format!("tun.{key}"), text)
}

impl TunConfig {
    fn filters_mac(&self, platform: Platform) -> bool {
        self.enable && self.auto_route && self.auto_redirect && platform == Platform::Linux
    }

    pub fn from_map(map: &Map) -> Result<TunConfig> {
        Self::decode(map, Platform::TARGET)
    }

    fn decode(map: &Map, platform: Platform) -> Result<TunConfig> {
        let fields = TunFields::decode(map, true).map_err(|err| err.within("tun"))?;
        fields.build(map, platform, &mut LoadReport::default())
    }
}

#[derive(Clone, Debug)]
pub(crate) struct TunFields {
    rest: TunConfig,
    /// mihomo keeps one below zero, so whether it refuses the profile hangs on the platform.
    fallback_rule_index: i64,
    deferred: Option<ConfigError>,
}

impl TunFields {
    pub fn decode(map: &Map, as_written: bool) -> Result<TunFields> {
        let mut f = Fields::new(map, "tun", false);
        let mut judge = Judge::new("tun", map, as_written);
        let plain = MihomoType::Plain;
        let int64 = MihomoType::INT;
        let sets = |_: &mut Fields<'_>, key: &str| set_names(map, key);
        if as_written {
            check_unused(map, &f)?;
        }
        let rest = TunConfig {
            enable: judge.read(&mut f, "enable", plain, Fields::boolean)?,
            device: judge.read(&mut f, "device", plain, Fields::string)?,
            auto_route: judge.read(&mut f, "auto-route", plain, Fields::boolean)?,
            auto_detect_interface: judge.read(
                &mut f,
                "auto-detect-interface",
                plain,
                Fields::boolean,
            )?,
            dns_hijack: judge.read(&mut f, "dns-hijack", plain, Fields::strings)?,
            route_address: routes(
                &mut judge,
                &mut f,
                [
                    "route-address",
                    "inet4-route-address",
                    "inet6-route-address",
                ],
            )?,
            route_exclude_address: routes(
                &mut judge,
                &mut f,
                [
                    "route-exclude-address",
                    "inet4-route-exclude-address",
                    "inet6-route-exclude-address",
                ],
            )?,
            strict_route: judge.read(&mut f, "strict-route", plain, Fields::boolean)?,
            mtu: judge.read(&mut f, "mtu", MihomoType::UINT32, Fields::u32)?,
            congestion_controller: judge.read(
                &mut f,
                "congestion-controller",
                plain,
                Fields::string,
            )?,
            udp_timeout: judge.read(&mut f, "udp-timeout", int64, Fields::i64)?,
            disable_icmp_forwarding: judge.read(
                &mut f,
                "disable-icmp-forwarding",
                plain,
                Fields::boolean,
            )?,
            gso: judge.read(&mut f, "gso", plain, Fields::opt_bool)?,
            include_interface: judge.read(&mut f, "include-interface", plain, Fields::strings)?,
            exclude_interface: judge.read(&mut f, "exclude-interface", plain, Fields::strings)?,
            include_uid: ints(&mut judge, &mut f, "include-uid", u32::MAX.into())?,
            exclude_uid: ints(&mut judge, &mut f, "exclude-uid", u32::MAX.into())?,
            exclude_src_port: ints(&mut judge, &mut f, "exclude-src-port", u16::MAX.into())?,
            exclude_dst_port: ints(&mut judge, &mut f, "exclude-dst-port", u16::MAX.into())?,
            auto_redirect: judge.read(&mut f, "auto-redirect", plain, Fields::boolean)?,
            auto_redirect_input_mark: judge.read(
                &mut f,
                "auto-redirect-input-mark",
                MihomoType::UINT32,
                Fields::u32,
            )?,
            auto_redirect_output_mark: judge.read(
                &mut f,
                "auto-redirect-output-mark",
                MihomoType::UINT32,
                Fields::u32,
            )?,
            route_address_set: judge.read(&mut f, "route-address-set", plain, sets)?,
            route_exclude_address_set: judge.read(
                &mut f,
                "route-exclude-address-set",
                plain,
                sets,
            )?,
            ..TunConfig::default()
        };
        Ok(TunFields {
            rest,
            fallback_rule_index: judge.read(&mut f, FALLBACK_RULE_INDEX, int64, Fields::i64)?,
            deferred: judge.finish(),
        })
    }

    fn build(self, map: &Map, platform: Platform, report: &mut LoadReport) -> Result<TunConfig> {
        let within = |err: ConfigError| err.within("tun");
        if let Some(err) = self.deferred {
            return Err(within(err));
        }
        let mut tun = self.rest;
        let runs = tun.enable && tun.auto_redirect && platform == Platform::Linux;
        match u32::try_from(self.fallback_rule_index) {
            Ok(index) => tun.auto_redirect_iproute2_fallback_rule_index = index,
            Err(_) if runs => {
                return Err(ConfigError::new(format!(
                    "tun.{FALLBACK_RULE_INDEX}: value out of range"
                )));
            }
            Err(_) => report.add(Notice::ignored_key(
                Kind::Info("unsupported_key"),
                format!("tun.{FALLBACK_RULE_INDEX}"),
                "the value is out of range",
            )),
        }
        if tun.filters_mac(platform) {
            for (key, slot) in MAC_KEYS
                .into_iter()
                .zip([&mut tun.include_mac_address, &mut tun.exclude_mac_address])
            {
                let list = mac_list(map, key).map_err(within)?;
                if list.has_long {
                    let message = if key == "include-mac-address" && list.addresses.is_empty() {
                        "8- and 20-byte addresses are ignored, so capture is wider than configured"
                    } else {
                        "8- and 20-byte addresses are ignored because Ethernet addresses have six bytes"
                    };
                    report.warn(Cause::TunCapture, format!("tun.{key}"), message);
                }
                *slot = list.addresses;
            }
        }
        Ok(tun)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::tun_defaults;
    use serde_json::json;

    #[test]
    fn the_defaults_route_and_hijack_dns() {
        let tun = TunConfig::from_map(&tun_defaults()).unwrap();
        assert!(!tun.enable && tun.auto_route && tun.auto_detect_interface);
        assert_eq!(tun.dns_hijack, ["0.0.0.0:53"]);
    }

    #[test]
    fn route_lists_are_validated() {
        let mut map = tun_defaults();
        map.insert("route-address".into(), json!(["10.0.0.0/8", "::/0"]));
        map.insert("exclude-dst-port".into(), json!([53, "853"]));
        map.insert("mtu".into(), json!(1500));
        let tun = TunConfig::from_map(&map).unwrap();
        assert_eq!(tun.route_address.len(), 2);
        assert_eq!(tun.exclude_dst_port, [53, 853]);
        assert_eq!(tun.mtu, 1500);
        map.insert("route-address".into(), json!(["10.0.0.0"]));
        assert!(TunConfig::from_map(&map).is_err());
    }

    #[test]
    fn a_value_mihomo_refuses_fails_the_load_whether_or_not_the_key_is_used() {
        let any_list = [json!("a"), json!(true), json!([["a"]]), json!([{"a": 1}])];
        let cases: [(&[&str], &[Value]); 7] = [
            (&["stack"], &[json!("abc"), json!(""), json!(["system"])]),
            (
                &["auto-redirect", "recvmsgx", "endpoint-independent-nat"],
                &[json!("abc"), json!([])],
            ),
            (
                &["inet6-address", "loopback-address"],
                &[json!("::1"), json!(true), json!(["abc"]), json!([1])],
            ),
            (
                &[
                    "auto-redirect-input-mark",
                    "auto-redirect-output-mark",
                    "gso-max-size",
                ],
                &[
                    json!(-1),
                    json!(1_u64 << 32),
                    json!({"mark": 1}),
                    json!([1]),
                ],
            ),
            (
                &[
                    FALLBACK_RULE_INDEX,
                    "iproute2-table-index",
                    "file-descriptor",
                ],
                &[json!("abc"), json!([1])],
            ),
            (&["include-android-user"], &[json!(1), json!(["abc"])]),
            (
                &[
                    "route-address-set",
                    "route-exclude-address-set",
                    "include-mac-address",
                    "include-uid-range",
                    "exclude-dst-port-range",
                    "include-package",
                ],
                &any_list,
            ),
        ];
        for (keys, values) in cases {
            for (key, value) in keys
                .iter()
                .flat_map(|key| values.iter().map(move |v| (key, v)))
            {
                for platform in Platform::ALL {
                    let mut map = tun_defaults();
                    map.insert((*key).into(), value.clone());
                    let err = TunConfig::decode(&map, platform).unwrap_err().to_string();
                    assert!(err.contains(key), "{key}: {value}: {err}");
                }
            }
        }
    }

    #[test]
    fn a_value_mihomo_reads_does_not_fail_the_load() {
        for (key, value) in [
            ("stack", json!("gVisor")),
            ("stack", json!("mips")),
            ("stack", Value::Null),
            ("dns-mode", json!("abc")),
            ("inet6-address", json!(["fdfe:dcba:9876::1/126"])),
            ("loopback-address", json!(["10.7.0.1", "fe80::1%en0"])),
            ("include-uid-range", json!(["abc", 1000])),
            ("exclude-mac-address", json!(["abc"])),
            ("iproute2-table-index", json!(-1)),
            ("route-address-set", json!([7])),
        ] {
            let mut map = tun_defaults();
            map.insert(key.into(), value.clone());
            for platform in Platform::ALL {
                let decoded = TunConfig::decode(&map, platform);
                assert!(decoded.is_ok(), "{key}: {value}: {decoded:?}");
            }
        }
    }

    #[test]
    fn a_fallback_rule_index_below_zero_fails_the_load_only_where_auto_redirect_runs() {
        for platform in Platform::ALL {
            for (enable, redirect) in [(false, true), (true, false), (true, true)] {
                let mut map = tun_defaults();
                map.insert("enable".into(), json!(enable));
                map.insert("auto-redirect".into(), json!(redirect));
                map.insert(FALLBACK_RULE_INDEX.into(), json!(-1));
                let runs = enable && redirect && platform == Platform::Linux;
                assert_eq!(TunConfig::decode(&map, platform).is_err(), runs);
            }
        }
    }

    #[test]
    fn the_old_per_family_route_keys_add_to_the_merged_lists() {
        let mut map = tun_defaults();
        map.insert("route-address".into(), json!(["10.0.0.0/8"]));
        map.insert("inet4-route-address".into(), json!(["0.0.0.0/1"]));
        map.insert("inet6-route-address".into(), json!(["::/1"]));
        map.insert(
            "inet4-route-exclude-address".into(),
            json!(["192.168.0.0/16"]),
        );
        let tun = TunConfig::from_map(&map).unwrap();
        let text = |list: &[IpCidr]| list.iter().map(ToString::to_string).collect::<Vec<_>>();
        assert_eq!(
            text(&tun.route_address),
            ["10.0.0.0/8", "0.0.0.0/1", "::/1"]
        );
        assert_eq!(text(&tun.route_exclude_address), ["192.168.0.0/16"]);
    }
}
