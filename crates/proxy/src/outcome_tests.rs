//! What becomes of a node that is written wrong or asks for what this core lacks: mihomo's own
//! refusals reject the profile, the rest leave the node unavailable or connect as mihomo does.

use std::sync::Arc;

use concord_config::{Capabilities, parse_proxy};
use concord_tls::TrustStore;
use serde_json::{Value, json};

use crate::{BuildCtx, build_outbound};

const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
const SECRET: &str = "hunter2-do-not-print";

#[derive(Debug)]
enum Outcome {
    Rejected(String),
    Unavailable(String),
    Connects,
}

#[test]
fn a_built_node_carries_udp_as_its_definition_says() {
    let mux = |only_tcp| json!({"enabled": true, "only-tcp": only_tcp});
    for (mut node, udp) in [
        (json!({"type": "direct"}), true),
        (json!({"type": "reject"}), true),
        (json!({"type": "dns"}), true),
        (json!({"type": "http", "udp": true}), false),
        (json!({"type": "http", "smux": mux(false)}), true),
        (json!({"type": "socks5"}), false),
        (json!({"type": "socks5", "udp": true}), true),
        (json!({"type": "socks5", "smux": mux(true)}), false),
        (json!({"type": "socks5", "smux": mux(false)}), true),
        (json!({"type": "hysteria2", "password": "p"}), true),
        (
            json!({"type": "ssh", "username": "u", "password": "p", "udp": true}),
            false,
        ),
        (
            json!({"type": "naive", "username": "u", "password": "p", "udp": true}),
            false,
        ),
        (
            json!({"type": "naive", "username": "u", "password": "p", "udp": true, "udp-over-tcp": true}),
            true,
        ),
    ] {
        let fields = node.as_object_mut().unwrap();
        fields.insert("name".into(), json!("n"));
        fields.insert("server".into(), json!("192.0.2.1"));
        fields.insert("port".into(), json!(443));
        let def = parse_proxy(fields, &Capabilities::full()).unwrap();
        let ctx = BuildCtx::new(
            TrustStore::new(b"", Vec::new()),
            crate::testing::test_tasks(),
        );
        let built = build_outbound(&def, &ctx).unwrap();
        assert!(built.unavailable().is_none(), "{node}");
        assert_eq!((built.info().udp, def.carries_udp()), (udp, udp), "{node}");
    }
}

fn outcome(node: &Value) -> Outcome {
    let home = tempfile::tempdir().unwrap();
    let ctx = BuildCtx::new(
        TrustStore::new(b"", Vec::new()),
        crate::testing::test_tasks(),
    )
    .with_home(Arc::new(concord_platform::HomeDir::new(home.path())));
    let def = match parse_proxy(node.as_object().unwrap(), &Capabilities::full()) {
        Ok(def) => def,
        Err(err) => return Outcome::Rejected(err.to_string()),
    };
    match build_outbound(&def, &ctx) {
        Err(err) => Outcome::Rejected(err.to_string()),
        Ok(node) => match node.unavailable() {
            Some(why) => Outcome::Unavailable(why.reason.to_string()),
            None => Outcome::Connects,
        },
    }
}

fn node(kind: &str, extra: &Value) -> Value {
    let mut node = json!({"name": "n", "type": kind, "server": "a.test", "port": 443});
    let base = match kind {
        "vless" => json!({"uuid": UUID, "tls": true}),
        "vmess" => json!({"uuid": UUID, "cipher": "auto", "alterId": 0}),
        "ss" => json!({"cipher": "aes-128-gcm", "password": "p"}),
        "ssr" => json!({"cipher": "aes-128-cfb", "password": "p", "obfs": "plain",
            "protocol": "origin"}),
        "trojan" | "anytls" | "hysteria2" => json!({"password": "p"}),
        "hysteria" => json!({"up": "10", "down": "10"}),
        "tuic" => json!({"uuid": UUID, "password": "p"}),
        "snell" => json!({"psk": "0123456789abcdef"}),
        "ssh" => json!({"username": "u", "password": "p"}),
        "mieru" => json!({"transport": "TCP", "username": "u", "password": "p"}),
        "masque" => json!({"private-key": "k", "public-key": "k", "ip": "10.0.0.2"}),
        "wireguard" => json!({"private-key": KEY, "public-key": KEY, "ip": "10.0.0.2"}),
        "openvpn" => json!({"ca": "abc", "username": "u"}),
        "easytier" => json!({"network-name": "n", "peers": ["tcp://127.0.0.1:1"]}),
        "http" | "socks5" => json!({"tls": true}),
        _ => json!({}),
    };
    for part in [&base, extra] {
        node.as_object_mut()
            .unwrap()
            .extend(part.as_object().unwrap().clone());
    }
    node
}

fn remote_dns(server: &str) -> Value {
    json!({"remote-dns-resolve": true, "dns": [server]})
}

#[test]
fn what_mihomo_refuses_to_load_rejects_the_profile() {
    let reality = json!({"public-key": "A".repeat(43)});
    let amnezia = json!({"version": 3, "header-protection-key": "%"});
    let peers = json!([{"server": "a", "port": 1, "public-key": KEY}]);
    for (kind, extra) in [
        (
            "tuic",
            json!({"udp-over-stream": true, "udp-over-stream-version": 9}),
        ),
        (
            "vless",
            json!({"smux": {"enabled": true, "protocol": "abc"}}),
        ),
        ("vmess", json!({"cipher": "abc"})),
        ("vless", json!({"flow": "xtls-rprx-direct"})),
        ("vless", json!({"encryption": "abc"})),
        (
            "ss",
            json!({"plugin": "obfs", "plugin-opts": {"mode": "abc"}}),
        ),
        (
            "ss",
            json!({"cipher": "2022-blake3-aes-128-gcm", "password": "abc"}),
        ),
        ("ss", json!({"cipher": "abc"})),
        ("ssr", json!({"cipher": "abc"})),
        ("ssr", json!({"obfs": "abc"})),
        ("ssr", json!({"protocol": "abc"})),
        ("hysteria", json!({"up": "abc"})),
        ("hysteria", json!({"auth": "%"})),
        ("hysteria2", json!({"obfs": "abc"})),
        ("hysteria2", json!({"ports": "abc"})),
        ("snell", json!({"version": 9})),
        ("snell", json!({"version": 2, "udp": true})),
        ("snell", json!({"obfs-opts": {"mode": "abc"}})),
        ("mieru", json!({"traffic-pattern": "abc"})),
        ("masque", json!({"private-key": "abc"})),
        ("wireguard", json!({"private-key": "%"})),
        ("wireguard", json!({"reserved": [1]})),
        ("wireguard", json!({"ip": ""})),
        ("wireguard", json!({"peers": peers})),
        ("wireguard", json!({"amnezia-wg-option": amnezia})),
        ("wireguard", remote_dns("abc://1")),
        ("masque", remote_dns("abc://1")),
        ("openvpn", remote_dns("abc://1")),
        ("wireguard", json!({"ip-stack": {"mode": "abc"}})),
        ("masque", json!({"ip-stack": {"mode": "abc"}})),
        ("openvpn", json!({"ip-stack": {"mode": "abc"}})),
        ("openvpn", json!({"ca": "abc"})),
        ("ssh", json!({"private-key": "abc"})),
        ("ssh", json!({"host-key": ["abc"]})),
        (
            "trojan",
            json!({"ss-opts": {"enabled": true, "password": ""}}),
        ),
        (
            "trojan",
            json!({"ss-opts": {"enabled": true, "password": "p", "method": "abc"}}),
        ),
        (
            "vless",
            json!({"tls": false, "reality-opts": reality, "client-fingerprint": "chrome"}),
        ),
        (
            "vless",
            json!({"reality-opts": {"public-key": "abc"}, "client-fingerprint": "chrome"}),
        ),
        (
            "vless",
            json!({"ech-opts": {"enable": true, "config": "%"}}),
        ),
        (
            "vless",
            json!({"shadow-tls-opts": {"password": "p", "version": 9}}),
        ),
        (
            "vless",
            json!({"network": "xhttp", "xhttp-opts": {"session-placement": "abc"}}),
        ),
        ("hysteria2", json!({"fingerprint": "abc"})),
        ("hysteria", json!({"fingerprint": "abc"})),
        ("tuic", json!({"fingerprint": "abc"})),
        ("http", json!({"fingerprint": "abc"})),
        ("socks5", json!({"fingerprint": "abc"})),
        (
            "hysteria2",
            json!({"certificate": "abc", "private-key": "abc"}),
        ),
        ("easytier", json!({"state-dir": "/outside/the/home"})),
    ] {
        let got = outcome(&node(kind, &extra));
        assert!(
            matches!(got, Outcome::Rejected(_)),
            "{kind} {extra}: {got:?}"
        );
    }
}

#[test]
fn what_only_this_core_or_a_dial_refuses_leaves_the_node_unavailable() {
    let reality = json!({"public-key": "A".repeat(43)});
    let websocket = json!({"mode": "websocket", "tls": true, "fingerprint": "abc"});
    let long = json!({"session-table": "hex", "session-length": "70000"});
    let short_key = json!({"version": 3, "header-protection-key": "YWJj"});
    for (kind, extra) in [
        ("zerotier", json!({})),
        ("sudoku", json!({})),
        ("tailscale", json!({})),
        ("abc", json!({})),
        ("vmess", json!({"network": "mkcp"})),
        ("vless", json!({"restls-opts": {"password": "x"}})),
        ("ss", json!({"plugin": "kcptun"})),
        ("ss", json!({"plugin": "restls"})),
        ("ss", json!({"plugin": "abc"})),
        ("ss", json!({"cipher": "aes-192-gcm"})),
        (
            "ss",
            json!({"plugin": "shadow-tls", "plugin-opts": {"version": 9}}),
        ),
        (
            "ss",
            json!({"plugin": "v2ray-plugin", "plugin-opts": websocket}),
        ),
        (
            "naive",
            json!({"quic": true, "quic-congestion-control": "bbr2"}),
        ),
        ("masque", json!({"protocol": "abc"})),
        ("hysteria", json!({"protocol": "faketcp"})),
        ("hysteria", json!({"protocol": "abc"})),
        ("hysteria", json!({"ports": "abc"})),
        ("snell", json!({"obfs-opts": {"mode": "restls"}})),
        ("ssh", json!({"host-key-algorithms": ["abc"]})),
        ("vless", json!({"network": "xhttp", "xhttp-opts": long})),
        (
            "vless",
            json!({"network": "xhttp", "alpn": ["h3"], "tls": false}),
        ),
        ("vless", json!({"reality-opts": reality})),
        (
            "vless",
            json!({"ech-opts": {"enable": true, "config": "YWJj"}}),
        ),
        ("vless", json!({"fingerprint": "abc"})),
        ("vless", json!({"certificate": "abc", "private-key": "abc"})),
        ("trojan", json!({"fingerprint": "abc"})),
        ("anytls", json!({"fingerprint": "abc"})),
        ("hysteria2", json!({"name-cert-verify": "a b"})),
        ("wireguard", json!({"public-key": "YWJj"})),
        (
            "wireguard",
            json!({"amnezia-wg-option": {"jc": 1, "jmin": 9, "jmax": 1}}),
        ),
        ("wireguard", json!({"amnezia-wg-option": short_key})),
        (
            "gost-relay",
            json!({"username": "u".repeat(256), "password": "p"}),
        ),
    ] {
        let got = outcome(&node(kind, &extra));
        assert!(
            matches!(got, Outcome::Unavailable(_)),
            "{kind} {extra}: {got:?}"
        );
    }
}

#[test]
fn mistakes_mihomo_connects_with_still_connect() {
    let made = rcgen::generate_simple_self_signed(vec!["client.test".into()]).unwrap();
    let (cert, key) = (made.cert.pem(), made.signing_key.serialize_pem());
    let reality = json!({"reality-opts": {"public-key": "A".repeat(43)},
        "client-fingerprint": "chrome"});
    let with = |certificate: &str| {
        let mut extra = reality.clone();
        extra["certificate"] = json!(certificate);
        extra["private-key"] = json!(key);
        outcome(&node("vless", &extra))
    };
    assert!(
        matches!(with(&cert), Outcome::Connects),
        "{:?}",
        with(&cert)
    );
    assert!(matches!(with("missing.pem"), Outcome::Unavailable(_)));
    for extra in [
        json!({"uuid": "abc"}),
        json!({"uuid": ""}),
        json!({"uuid": "", "password": ""}),
    ] {
        let got = outcome(&node("tuic", &extra));
        assert!(matches!(got, Outcome::Connects), "{extra}: {got:?}");
    }
    for extra in [json!({"mode": "default"}), json!({"userkey": "abc"})] {
        for version in [0, 4, 5] {
            let mut node = node("snell", &extra);
            node["version"] = json!(version);
            let got = outcome(&node);
            assert!(matches!(got, Outcome::Connects), "{node}: {got:?}");
        }
    }
}

#[test]
fn no_reason_names_a_password_or_a_private_key() {
    let block = format!("-----BEGIN PRIVATE KEY-----\n{SECRET}\n-----END PRIVATE KEY-----");
    let ssh =
        format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{SECRET}\n-----END OPENSSH PRIVATE KEY-----");
    let mut cases = Vec::new();
    for key in [SECRET, &block] {
        for kind in [
            "vless",
            "vmess",
            "trojan",
            "anytls",
            "hysteria",
            "hysteria2",
            "tuic",
            "http",
            "socks5",
        ] {
            let extra = json!({"tls": true, "certificate": "missing.pem", "private-key": key});
            cases.push((kind, extra));
            let made = rcgen::generate_simple_self_signed(vec!["client.test".into()]).unwrap();
            let extra = json!({"tls": true, "certificate": made.cert.pem(), "private-key": key});
            cases.push((kind, extra));
        }
        cases.push(("wireguard", json!({"private-key": key})));
        cases.push(("wireguard", json!({"pre-shared-key": key})));
        cases.push(("masque", json!({"private-key": key})));
        cases.push(("openvpn", json!({"cert": "abc", "key": key})));
    }
    let password = json!({"password": SECRET});
    let double = json!({"cipher": "2022-blake3-aes-128-gcm", "password": SECRET});
    cases.extend([
        (
            "ssh",
            json!({"private-key": ssh, "private-key-passphrase": SECRET}),
        ),
        ("ssh", json!({"private-key": SECRET})),
        ("ss", double),
        ("zerotier", password),
        ("hysteria", json!({"auth": format!("%{SECRET}")})),
        ("vless", json!({"encryption": SECRET})),
        ("snell", json!({"version": 9, "psk": SECRET})),
        ("mieru", json!({"password": SECRET.repeat(9)})),
        ("mieru", json!({"traffic-pattern": SECRET})),
    ]);
    for (kind, extra) in cases {
        match outcome(&node(kind, &extra)) {
            Outcome::Connects => panic!("{kind} {extra} was built"),
            Outcome::Rejected(text) | Outcome::Unavailable(text) => {
                assert!(!text.contains(SECRET), "{kind}: {text}");
            }
        }
    }
}
