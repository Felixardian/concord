use concord_config::{Capabilities, ProxyParse, parse_proxy};
use serde_json::{Value, json};

const SECRET: &str = "hunter2-pw";

#[test]
fn a_rejected_value_is_named_by_its_field() {
    let ss = |extra: Value| {
        let mut node = json!({"type":"ss", "cipher":"aes-128-gcm", "password":SECRET});
        node.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        node
    };
    let openvpn = |key: &str| {
        let mut node = json!({"type":"openvpn", "password":SECRET});
        node[key] = json!(SECRET);
        node
    };
    let cases = [
        (
            "smux.protocol",
            ss(json!({"smux":{"enabled":true, "protocol":SECRET}})),
        ),
        (
            "plugin-opts.mode",
            ss(json!({"plugin":"obfs", "plugin-opts":{"mode":SECRET}})),
        ),
        (
            "plugin-opts.mode",
            ss(json!({"plugin":"v2ray-plugin", "plugin-opts":{"mode":SECRET}})),
        ),
        (
            "quic-congestion-control",
            json!({"type":"naive", "password":SECRET, "quic-congestion-control":SECRET}),
        ),
        (
            "udp-over-tcp-version",
            json!({"type":"naive", "password":SECRET, "udp-over-tcp-version":4242}),
        ),
        (
            "udp-over-tcp-version",
            ss(json!({"udp-over-tcp":true, "udp-over-tcp-version":256})),
        ),
        (
            "udp-over-stream-version",
            json!({"type":"tuic", "uuid":"00000000-0000-0000-0000-000000000000",
                "password":SECRET, "udp-over-stream":true, "udp-over-stream-version":256}),
        ),
        ("proto", openvpn("proto")),
        ("dev", openvpn("dev")),
        ("cipher", openvpn("cipher")),
        ("auth", openvpn("auth")),
        ("key-direction", openvpn("key-direction")),
        (
            "reserved",
            json!({"type":"wireguard", "private-key":SECRET, "reserved":SECRET}),
        ),
    ];
    for (field, mut node) in cases {
        node["name"] = json!("n");
        node["server"] = json!("a.test");
        node["port"] = json!(443);
        let error = parse_proxy(node.as_object().unwrap(), &Capabilities::full())
            .expect_err(field)
            .to_string();
        assert!(error.contains(field), "{field}: {error}");
    }
}

#[test]
fn a_node_with_an_unknown_xhttp_placement_is_set_aside() {
    for key in [
        "x-padding-placement",
        "session-placement",
        "seq-placement",
        "uplink-data-placement",
    ] {
        let mut node = json!({
            "name": "n", "type": "vless", "server": "a.test", "port": 443, "network": "xhttp",
            "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "xhttp-opts": {},
        });
        node["xhttp-opts"][key] = json!("elsewhere");
        let parsed = parse_proxy(node.as_object().unwrap(), &Capabilities::full());
        assert!(
            matches!(&parsed, Ok(ProxyParse::Quarantined { reason, .. }) if reason.contains(key)),
            "{key}: {parsed:?}"
        );
    }
}
