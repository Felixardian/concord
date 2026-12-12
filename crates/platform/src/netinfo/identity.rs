//! What kind of network an interface is, for `SUBNET,TYPE:` rules when no
//! host reports the identity. Only a kind is claimed: an SSID, a BSSID and a
//! carrier are the host's to report through `network.update`.

use concord_common::{NetworkIdentity, NetworkType};

/// The identity of the default interface `name`, when its kind can be told.
/// `if_type` is Windows' `IfType` for it, 0 elsewhere.
pub fn classify(name: &str, if_type: u32) -> Option<NetworkIdentity> {
    kind_of(name, if_type).map(NetworkIdentity::of_kind)
}

fn kind_of(name: &str, if_type: u32) -> Option<NetworkType> {
    if if_type != 0 {
        return match if_type {
            // IF_TYPE_IEEE80211, IF_TYPE_WWANPP / WWANPP2.
            71 => Some(NetworkType::Wifi),
            243 | 244 => Some(NetworkType::Cellular),
            // IF_TYPE_ETHERNET_CSMACD and the wired family around it.
            6 | 62 | 117 | 229 => Some(NetworkType::Wired),
            _ => by_name(name),
        };
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Some(kind) = linux_kind(name) {
        return Some(kind);
    }
    by_name(name)
}

/// Linux names the kind in sysfs: a wireless device carries a `wireless`
/// directory (or `DEVTYPE=wlan`), a modem `DEVTYPE=wwan`.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn linux_kind(name: &str) -> Option<NetworkType> {
    let base = format!("/sys/class/net/{name}");
    if std::path::Path::new(&base).join("wireless").exists() {
        return Some(NetworkType::Wifi);
    }
    let uevent = std::fs::read_to_string(format!("{base}/uevent")).ok()?;
    uevent.lines().find_map(|line| match line.trim() {
        "DEVTYPE=wlan" => Some(NetworkType::Wifi),
        "DEVTYPE=wwan" => Some(NetworkType::Cellular),
        _ => None,
    })
}

/// Interface names that name their kind on their own. An ambiguous name
/// (`en0` is Wi-Fi on one Mac and Ethernet on another) stays unknown rather
/// than guessing: the host or `--network-type` says which.
fn by_name(name: &str) -> Option<NetworkType> {
    let lower = name.to_ascii_lowercase();
    let starts = |prefixes: &[&str]| prefixes.iter().any(|prefix| lower.starts_with(prefix));
    if starts(&["wlan", "wifi", "wl", "ath", "awdl", "llw"]) {
        Some(NetworkType::Wifi)
    } else if starts(&[
        "rmnet", "ccmni", "wwan", "pdp_ip", "cellular", "ppp", "usb0", "rndis",
    ]) {
        Some(NetworkType::Cellular)
    } else if starts(&["eth", "enp", "ens", "eno", "enx", "bond", "bridge", "br-"]) {
        Some(NetworkType::Wired)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_windows_types_classify() {
        assert_eq!(kind_of("wlan0", 0), Some(NetworkType::Wifi));
        assert_eq!(kind_of("rmnet_data0", 0), Some(NetworkType::Cellular));
        assert_eq!(kind_of("enp3s0", 0), Some(NetworkType::Wired));
        assert_eq!(kind_of("Wi-Fi", 71), Some(NetworkType::Wifi));
        assert_eq!(kind_of("Ethernet", 6), Some(NetworkType::Wired));
        assert_eq!(kind_of("Cellular", 244), Some(NetworkType::Cellular));
        assert_eq!(kind_of("en0", 0), None);
        assert_eq!(kind_of("utun4", 0), None);
    }
}
