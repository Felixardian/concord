use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

use super::ProxyKind;
use super::types::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsTransport {
    Udp,
    Tcp,
}

/// A WireGuard `dns` entry the core can use: plain UDP, or `udp://` or `tcp://` with an address.
pub fn wireguard_dns(text: &str) -> Option<(SocketAddr, DnsTransport)> {
    let (transport, rest) = match text.split_once("://") {
        Some(("udp", rest)) => (DnsTransport::Udp, rest),
        Some(("tcp", rest)) => (DnsTransport::Tcp, rest),
        Some(_) => return None,
        None => (DnsTransport::Udp, text),
    };
    let rest = rest.split(['#', '?', '/']).next().unwrap_or(rest);
    let addr = SocketAddr::from_str(rest).ok().or_else(|| {
        IpAddr::from_str(rest.trim_matches(['[', ']']))
            .ok()
            .map(|ip| SocketAddr::new(ip, 53))
    })?;
    Some((addr, transport))
}

/// The modern fingerprint that stands in for a name mihomo still accepts but marks deprecated.
pub fn deprecated_fingerprint(name: &str) -> Option<&'static str> {
    match name {
        "chrome_psk"
        | "chrome_psk_shuffle"
        | "chrome_padding_psk_shuffle"
        | "chrome_pq"
        | "chrome_pq_psk" => Some("chrome"),
        "randomized" => Some("random"),
        _ => None,
    }
}

/// What the notes read of a node's options. Every kind is named, so that a new one has to say what it has.
#[derive(Default)]
struct Noted<'a> {
    tls: Option<&'a TlsOpts>,
    transport: Option<&'a Transport>,
    /// Of a plugin that does its own TLS.
    fingerprint: Option<&'a str>,
    ip_stack_congestion: Option<&'a str>,
    /// Set while the names go to it, for a kind that skips the servers it cannot use.
    remote_dns: Option<&'a [String]>,
}

impl<'a> Noted<'a> {
    fn of(kind: &'a ProxyKind) -> Self {
        match kind {
            ProxyKind::Vmess(o) => Self::layered(&o.tls, &o.transport),
            ProxyKind::Vless(o) => Self::layered(&o.tls, &o.transport),
            ProxyKind::Trojan(o) => Self::layered(&o.tls, &o.transport),
            ProxyKind::Hysteria2(o) => Self::tls(&o.tls),
            ProxyKind::Tuic(o) => Self::tls(&o.tls),
            ProxyKind::AnyTls(o) => Self::tls(&o.tls),
            ProxyKind::Socks5(o) => Self::tls(&o.tls),
            ProxyKind::Http(o) => Self::tls(&o.tls),
            ProxyKind::Hysteria(o) => Self::tls(&o.tls),
            ProxyKind::GostRelay(o) => Self::tls(&o.tls),
            ProxyKind::TrustTunnel(o) => Self::tls(&o.tls),
            ProxyKind::Ss(o) => Self::plugin(&o.client_fingerprint),
            ProxyKind::Snell(o) => Self::plugin(&o.client_fingerprint),
            // Refused where it is built when a server cannot be used.
            ProxyKind::Masque(o) => Self::stack(&o.ip_stack_congestion_controller, None),
            ProxyKind::ConnectIp(o) => Noted {
                tls: Some(&o.tls),
                ..Self::stack(
                    &o.ip_stack_congestion_controller,
                    o.remote_dns_resolve.then_some(&o.dns),
                )
            },
            ProxyKind::WireGuard(o) => Self::stack(
                &o.ip_stack_congestion_controller,
                o.remote_dns_resolve.then_some(&o.dns),
            ),
            ProxyKind::OpenVpn(o) => Self::stack(
                &o.ip_stack_congestion_controller,
                o.remote_dns_resolve.then_some(&o.dns),
            ),
            ProxyKind::Direct(_)
            | ProxyKind::Reject(_)
            | ProxyKind::Dns(_)
            | ProxyKind::Rematch(_)
            | ProxyKind::Ssr(_)
            | ProxyKind::Mieru(_)
            | ProxyKind::Ssh(_)
            | ProxyKind::ShadowQuic(_)
            | ProxyKind::Naive(_)
            | ProxyKind::EasyTier(_)
            | ProxyKind::Cns(_) => Noted::default(),
            | ProxyKind::Unavailable(_) => Noted::default(),
        }
    }

    fn tls(tls: &'a TlsOpts) -> Self {
        Noted {
            tls: Some(tls),
            ..Noted::default()
        }
    }

    fn layered(tls: &'a TlsOpts, transport: &'a Transport) -> Self {
        Noted {
            transport: Some(transport),
            ..Self::tls(tls)
        }
    }

    fn plugin(fingerprint: &'a str) -> Self {
        Noted {
            fingerprint: Some(fingerprint),
            ..Noted::default()
        }
    }

    fn stack(congestion: &'a str, remote_dns: Option<&'a [String]>) -> Self {
        Noted {
            ip_stack_congestion: Some(congestion),
            remote_dns,
            ..Noted::default()
        }
    }

    fn fingerprints(&self) -> Vec<(&'static str, &'a str)> {
        let own = self.tls.map(|tls| tls.client_fingerprint.as_str());
        let own = own.or(self.fingerprint);
        let mut found: Vec<_> = own
            .map(|own| ("client-fingerprint", own))
            .into_iter()
            .collect();
        if let Some(Transport::Xhttp(xhttp)) = self.transport
            && let Some(download) = xhttp.download.as_deref()
            && let Some(value) = download.client_fingerprint.as_deref()
        {
            found.push(("download-settings.client-fingerprint", value));
        }
        found
    }
}

/// Why a node that asks for `udp` does not offer it.
fn udp_unavailable(def: &ProxyDef) -> Option<&'static str> {
    if !def.common.udp {
        return None;
    }
    match &def.kind {
        ProxyKind::Masque(o) if o.network == MasqueNetwork::H3L4Proxy => {
            Some("udp is not available with network h3-l4proxy, so the node carries TCP only")
        }
        ProxyKind::Naive(o) if !o.udp_over_tcp => {
            Some("udp needs udp-over-tcp, so the node carries TCP only")
        }
        _ => None,
    }
}

/// Mistakes mihomo connects with all the same.
pub(crate) fn miswritten(def: &ProxyDef) -> Vec<&'static str> {
    let mut out = Vec::new();
    if let ProxyKind::Tuic(tuic) = &def.kind
        && tuic.token.is_empty()
    {
        if uuid::Uuid::parse_str(&tuic.uuid).is_err() {
            out.push("uuid is missing or malformed, so the node sends one of all zeros");
        }
        if tuic.password.is_empty() {
            out.push("password is missing, so the node sends an empty one");
        }
    }
    let noted = Noted::of(&def.kind);
    if let Some(tls) = noted.tls
        && tls.is_reality()
        && !matches!(noted.transport, Some(Transport::Ws(_)))
        && !(tls.certificate.is_empty() && tls.private_key.is_empty())
    {
        out.push(
            "certificate and private-key are not used, as REALITY sends no client certificate",
        );
    }
    out
}

/// What the node's options say that the app should show, beyond the keys it ignores and what makes
/// it unsupported.
pub(crate) fn proxy_notes(def: &ProxyDef) -> Vec<String> {
    let mut out = Vec::new();
    out.extend(udp_unavailable(def).map(str::to_string));
    let noted = Noted::of(&def.kind);
    let bbr3 = |name: &&str| name.eq_ignore_ascii_case("bbr3");
    if let Some(name) = noted.ip_stack_congestion.filter(bbr3) {
        out.push(format!(
            "ip-stack.congestion-controller {name} is not available, so cubic runs instead"
        ));
    }
    for (key, value) in noted.fingerprints() {
        if let Some(modern) = deprecated_fingerprint(value) {
            out.push(format!(
                "{key} `{value}` is deprecated and is treated as `{modern}`"
            ));
        }
    }
    if let ProxyKind::WireGuard(wg) = &def.kind
        && let Some(amnezia) = wg.amnezia.as_ref().filter(|a| a.version == 3)
    {
        let cookies = amnezia.disable_cookies.then_some("disable-cookies");
        let unapplied: Vec<&str> = [
            (
                "content-padding-addition",
                &amnezia.content_padding_addition,
            ),
            ("rekey-after-time", &amnezia.rekey_after_time),
            ("rekey-timeout", &amnezia.rekey_timeout),
            ("reject-after-time", &amnezia.reject_after_time),
            ("keepalive-timeout", &amnezia.keepalive_timeout),
            ("max-handshake-attempts", &amnezia.max_handshake_attempts),
        ]
        .into_iter()
        .filter(|(_, value)| !value.is_empty())
        .map(|(key, _)| key)
        .chain(cookies)
        .collect();
        if !unapplied.is_empty() {
            out.push(format!(
                "amnezia-wg-option {} are not applied",
                unapplied.join(", ")
            ));
        }
        if amnezia.random_trailers {
            out.push(
                "amnezia-wg-option random-trailers is applied to handshake messages only, \
                 not to transport messages"
                    .to_string(),
            );
        }
    }
    if let Some(dns) = noted.remote_dns {
        let skipped: Vec<String> = dns
            .iter()
            .enumerate()
            .filter(|(_, text)| wireguard_dns(text).is_none())
            .map(|(index, _)| format!("dns[{index}]"))
            .collect();
        if !skipped.is_empty() && skipped.len() < dns.len() {
            out.push(format!(
                "{} skipped: only plain UDP and TCP servers are used",
                skipped.join(", ")
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::proxy::{Capabilities, parse_proxy};

    fn warnings(value: Value) -> Vec<String> {
        let Value::Object(map) = value else {
            panic!("not a map")
        };
        let def = parse_proxy(&map, &Capabilities::full()).unwrap();
        assert!(!matches!(def.kind, ProxyKind::Unavailable(_)), "{def:?}");
        proxy_notes(&def)
    }

    #[test]
    fn the_deprecated_names_map_to_modern_ones() {
        for name in [
            "chrome_psk",
            "chrome_psk_shuffle",
            "chrome_padding_psk_shuffle",
            "chrome_pq",
            "chrome_pq_psk",
        ] {
            assert_eq!(deprecated_fingerprint(name), Some("chrome"), "{name}");
        }
        assert_eq!(deprecated_fingerprint("randomized"), Some("random"));
        assert_eq!(deprecated_fingerprint("chrome"), None);
        assert_eq!(deprecated_fingerprint("nonsense"), None);
    }

    #[test]
    fn a_deprecated_fingerprint_is_warned_on_every_kind_that_takes_it() {
        let base = |extra: Value| {
            let mut map = json!({"name": "n", "server": "h.test", "port": 443});
            map.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            map
        };
        let cases = [
            json!({"type": "vless", "uuid": "6a4f3bc1-2c44-4a43-a5a3-3f1a2b0e6a11", "tls": true,
                   "client-fingerprint": "chrome_psk"}),
            json!({"type": "trojan", "password": "p", "client-fingerprint": "chrome_psk"}),
            json!({"type": "ss", "cipher": "aes-128-gcm", "password": "p",
                   "client-fingerprint": "chrome_psk"}),
            json!({"type": "snell", "psk": "p", "client-fingerprint": "chrome_psk"}),
            json!({"type": "vless", "uuid": "6a4f3bc1-2c44-4a43-a5a3-3f1a2b0e6a11", "tls": true,
                   "flow": "xtls-rprx-vision", "servername": "example.test",
                   "client-fingerprint": "chrome_psk",
                   "reality-opts": {"public-key": "A".repeat(43), "short-id": "ab"}}),
        ];
        for case in cases {
            let found = warnings(base(case.clone()));
            assert_eq!(
                found,
                ["client-fingerprint `chrome_psk` is deprecated and is treated as `chrome`"],
                "{case}"
            );
        }
    }

    #[test]
    fn a_node_that_asks_for_udp_it_cannot_carry_is_named() {
        let masque = |network: &str, udp: bool| {
            warnings(json!({
                "name": "m", "type": "masque", "server": "h.test", "port": 443, "udp": udp,
                "private-key": "cA==", "public-key": "cA==", "ip": "172.16.0.2/32",
                "network": network,
            }))
        };
        let naive = |uot: bool, udp: bool| {
            warnings(json!({
                "name": "n", "type": "naive", "server": "h.test", "port": 443,
                "username": "u", "password": "p", "udp": udp, "udp-over-tcp": uot,
            }))
        };
        assert_eq!(
            masque("h3-l4proxy", true),
            ["udp is not available with network h3-l4proxy, so the node carries TCP only"]
        );
        assert_eq!(
            naive(false, true),
            ["udp needs udp-over-tcp, so the node carries TCP only"]
        );
        for quiet in [
            masque("h3-l4proxy", false),
            masque("h2", true),
            naive(true, true),
            naive(false, false),
        ] {
            assert_eq!(quiet, Vec::<String>::new());
        }
    }

    #[test]
    fn the_xhttp_download_side_is_checked_too() {
        let found = warnings(json!({
            "name": "n", "type": "vless", "server": "h.test", "port": 443,
            "uuid": "6a4f3bc1-2c44-4a43-a5a3-3f1a2b0e6a11", "tls": true, "network": "xhttp",
            "xhttp-opts": {"path": "/", "download-settings": {"client-fingerprint": "randomized"}},
        }));
        assert_eq!(
            found,
            [
                "download-settings.client-fingerprint `randomized` is deprecated and is treated as `random`"
            ]
        );
    }

    #[test]
    fn current_and_unknown_fingerprints_are_not_deprecations() {
        for value in ["chrome", "random", "none", "nonsense", ""] {
            let found = warnings(json!({
                "name": "n", "type": "trojan", "server": "h.test", "port": 443,
                "password": "p", "client-fingerprint": value,
            }));
            assert!(found.is_empty(), "{value}");
        }
    }

    #[test]
    fn amnezia_v3_options_that_do_nothing_are_named() {
        let found = warnings(json!({
            "name": "n", "type": "wireguard", "server": "h.test", "port": 51820,
            "private-key": "AAAA", "public-key": "BBBB", "ip": "10.0.0.2",
            "amnezia-wg-option": {"version": 3, "rekey-timeout": "5", "keepalive-timeout": "10",
                                  "random-trailers": true},
        }));
        assert_eq!(
            found,
            [
                "amnezia-wg-option rekey-timeout, keepalive-timeout are not applied",
                "amnezia-wg-option random-trailers is applied to handshake messages only, \
                 not to transport messages",
            ]
        );
    }

    #[test]
    fn an_ip_stack_bbr3_that_runs_as_cubic_is_named() {
        let node = |kind: &str, congestion: &str| {
            warnings(json!({
                "name": "n", "type": kind, "server": "h.test", "port": 443,
                "private-key": "AAAA", "public-key": "BBBB", "ip": "10.0.0.2",
                "ip-stack": {"congestion-controller": congestion},
            }))
        };
        for kind in ["wireguard", "masque"] {
            for name in ["bbr3", "BBR3"] {
                assert_eq!(
                    node(kind, name),
                    [format!(
                        "ip-stack.congestion-controller {name} is not available, so cubic runs instead"
                    )],
                    "{kind}"
                );
            }
            for name in ["", "cubic", "reno", "bbr", "BBR"] {
                assert!(node(kind, name).is_empty(), "{kind} {name}");
            }
        }
    }

    #[test]
    fn dns_entries_a_tunnel_skips_are_named() {
        for mut node in [
            json!({"type": "wireguard", "private-key": "AAAA", "public-key": "BBBB", "ip": "10.0.0.2"}),
            json!({"type": "masque", "protocol": "connect-ip"}),
        ] {
            node["name"] = json!("n");
            node["server"] = json!("h.test");
            node["port"] = json!(443);
            node["remote-dns-resolve"] = json!(true);
            node["dns"] = json!([
                "1.1.1.1",
                "tcp://8.8.8.8:53",
                "https://dns.test/dns-query",
                "dns.test"
            ]);
            assert_eq!(
                warnings(node.clone()),
                ["dns[2], dns[3] skipped: only plain UDP and TCP servers are used"]
            );
            node["dns"] = json!(["1.1.1.1"]);
            assert!(warnings(node).is_empty());
        }
    }
}
