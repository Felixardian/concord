//! A case's node as a sing-box client. A field without a counterpart is an error, so an arm never
//! runs with other parameters than the case's.

use std::fmt;
use std::path::Path;

use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};

use crate::cases::{self, Case, Spec};
use crate::core::Launch;

const SS_METHODS: &[&str] = &[
    "aes-128-gcm",
    "chacha20-ietf-poly1305",
    "xchacha20",
    "2022-blake3-aes-128-gcm",
];

/// Why the bench has no sing-box client for a case.
#[derive(Debug, PartialEq, Eq)]
pub enum Gap {
    Absent(String),
    /// sing-box has the feature; the bench does not write its configuration.
    Unwritten(String),
}

impl fmt::Display for Gap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Gap::Absent(what) => write!(f, "sing-box has no {what}"),
            Gap::Unwritten(what) => write!(f, "the bench writes no sing-box client for {what}"),
        }
    }
}

const PASSWORD: (&str, &str) = ("password", "password");
const UUID: (&str, &str) = ("uuid", "uuid");

struct Node(Map<String, Value>);

impl Node {
    fn take<T: DeserializeOwned + Default>(&mut self, key: &str) -> Result<T, Gap> {
        let Some(value) = self.0.remove(key) else {
            return Ok(T::default());
        };
        let field = format!("`{key}: {value}`");
        serde_json::from_value(value).map_err(|_| Gap::Unwritten(field))
    }

    fn nested(&mut self, key: &str) -> Result<Option<Node>, Gap> {
        Ok(self.take::<Option<Map<String, Value>>>(key)?.map(Node))
    }

    /// Moves the fields the node has into `out` under their sing-box names.
    fn rename(&mut self, out: &mut Value, names: &[(&str, &str)]) {
        for (from, to) in names {
            if let Some(value) = self.0.remove(*from) {
                out[*to] = value;
            }
        }
    }

    fn finish(self) -> Result<(), Gap> {
        match self.0.keys().next() {
            Some(key) => Err(Gap::Absent(format!("counterpart for `{key}`"))),
            None => Ok(()),
        }
    }
}

pub fn gap(case: &Case) -> Option<Gap> {
    client(case.proxy.as_ref(), Some(Path::new("cert.pem"))).err()
}

/// What `list` adds to a case that has no sing-box client.
pub fn remark(spec: Spec) -> String {
    let case = cases::build(spec, "127.0.0.1", 0, 0, Path::new("certs"));
    match gap(&case).filter(|_| !cases::is_mitm(spec)) {
        Some(gap) => format!(" [no sing-box client: {gap}]"),
        None => String::new(),
    }
}

pub fn profile(launch: &Launch<'_>) -> Result<Value, Gap> {
    let (proxy, tun) = (launch.proxy.as_ref(), launch.tun.as_ref());
    client_config(proxy, tun, launch.trust.as_deref(), launch.mixed)
}

/// The whole configuration: a mixed inbound for the readiness probe and the SOCKS entry, and with `tun` a TUN
/// inbound. That inbound names no `stack`, so sing-box runs sing-tun's default, its Go stack.
fn client_config(
    proxy: Option<&Value>,
    tun: Option<&Value>,
    trust: Option<&Path>,
    mixed: u16,
) -> Result<Value, Gap> {
    let mut inbounds = vec![json!({
        "type": "mixed", "tag": "mixed", "listen": "127.0.0.1", "listen_port": mixed,
    })];
    if let Some(tun) = tun {
        inbounds.push(json!({
            "type": "tun",
            "tag": "tun",
            "interface_name": tun["device"],
            "mtu": tun["mtu"],
            "address": ["172.19.0.1/30"],
            "auto_route": true,
            "strict_route": false,
        }));
    }
    let mut config = client(proxy, trust)?;
    config["log"] = json!({"level": "error"});
    config["inbounds"] = json!(inbounds);
    config["route"] = json!({"auto_detect_interface": true, "final": "out"});
    Ok(config)
}

/// The `outbounds` or `endpoints` that dial the node, the one tagged `out` first.
fn client(proxy: Option<&Value>, trust: Option<&Path>) -> Result<Value, Gap> {
    let Some(proxy) = proxy else {
        return Ok(json!({"outbounds": [{"type": "direct", "tag": "out"}]}));
    };
    let fields = proxy.as_object().cloned();
    let mut node = Node(fields.ok_or_else(|| Gap::Unwritten(proxy.to_string()))?);
    let kind: String = node.take("type")?;
    for local in ["name", "udp"] {
        node.0.remove(local);
    }
    let (name, fields): (&str, &[(&str, &str)]) = match kind.as_str() {
        "ss" => ("shadowsocks", &[("cipher", "method"), PASSWORD]),
        "trojan" | "anytls" | "hysteria2" => (kind.as_str(), &[PASSWORD]),
        "vmess" => (
            "vmess",
            &[UUID, ("alterId", "alter_id"), ("cipher", "security")],
        ),
        "vless" => ("vless", &[UUID, ("flow", "flow")]),
        "hysteria" => ("hysteria", &[("auth-str", "auth_str")]),
        "tuic" => (
            "tuic",
            &[
                UUID,
                PASSWORD,
                ("congestion-controller", "congestion_control"),
            ],
        ),
        "snell" => (
            "snell",
            &[
                ("psk", "psk"),
                ("version", "version"),
                ("mode", "mode"),
                ("userkey", "userkey"),
            ],
        ),
        "naive" => return naive(node, trust),
        "wireguard" => return wireguard(node),
        "openvpn" | "tailscale" => return Err(Gap::Unwritten(kind)),
        "masque" => return Err(Gap::Absent("MASQUE L4 proxy, only CONNECT-IP".into())),
        _ => return Err(Gap::Absent(format!("`{kind}` client"))),
    };
    let mut out = json!({"type": name, "tag": "out"});
    node.rename(&mut out, &[("server", "server"), ("port", "server_port")]);
    node.rename(&mut out, fields);
    let method = out["method"].as_str();
    if let Some(method) = method.filter(|method| !SS_METHODS.contains(method)) {
        return Err(Gap::Absent(format!("Shadowsocks method {method}")));
    }
    for (from, to) in [("up", "up_mbps"), ("down", "down_mbps")] {
        if node.0.contains_key(from) {
            let rate: String = node.take(from)?;
            let mbps: u32 = rate
                .parse()
                .map_err(|_| Gap::Absent(format!("whole Mbit/s in `{from}: {rate}`")))?;
            out[to] = json!(mbps);
        }
    }
    if let Some(mut mux) = node.nested("smux")? {
        // Concord's default; sing-box's own opens a connection for each concurrent stream.
        out["multiplex"] = json!({"protocol": "h2mux", "max_streams": 8});
        mux.rename(
            &mut out["multiplex"],
            &[("enabled", "enabled"), ("protocol", "protocol")],
        );
        mux.finish()?;
    }
    transport(&mut node, &mut out)?;
    let shadow = node.nested("shadow-tls-opts")?;
    let optional = matches!(name, "shadowsocks" | "snell" | "vmess" | "vless");
    if node.take("tls")? || !optional {
        out["tls"] = tls(&mut node)?;
    }
    node.finish()?;
    let mut outbounds = vec![out];
    if let Some(mut shadow) = shadow {
        let out = &mut outbounds[0];
        let tls = out.as_object_mut().and_then(|out| out.remove("tls"));
        let mut hop = json!({
            "type": "shadowtls", "tag": "shadowtls",
            "server": out["server"], "server_port": out["server_port"], "tls": tls,
        });
        shadow.rename(&mut hop, &[("version", "version"), PASSWORD]);
        shadow.finish()?;
        out["detour"] = json!("shadowtls");
        outbounds.push(hop);
    }
    Ok(json!({"outbounds": outbounds}))
}

fn transport(node: &mut Node, out: &mut Value) -> Result<(), Gap> {
    let network: String = node.take("network")?;
    let (kind, options, names) = match network.as_str() {
        "" => return Ok(()),
        "ws" => ("ws", "ws-opts", ("path", "path")),
        "h2" => ("http", "h2-opts", ("path", "path")),
        "grpc" => ("grpc", "grpc-opts", ("grpc-service-name", "service_name")),
        _ => return Err(Gap::Absent(format!("{network} transport"))),
    };
    out["transport"] = json!({"type": kind});
    match node.nested(options)? {
        Some(mut fields) => {
            fields.rename(&mut out["transport"], &[names]);
            fields.finish()
        }
        None => Ok(()),
    }
}

fn tls(node: &mut Node) -> Result<Value, Gap> {
    let mut tls = json!({"enabled": true});
    node.rename(
        &mut tls,
        &[
            ("sni", "server_name"),
            ("servername", "server_name"),
            ("skip-cert-verify", "insecure"),
            ("alpn", "alpn"),
        ],
    );
    let fingerprint: String = node.take("client-fingerprint")?;
    if !fingerprint.is_empty() {
        tls["utls"] = json!({"enabled": true, "fingerprint": fingerprint});
    }
    if let Some(mut reality) = node.nested("reality-opts")? {
        tls["reality"] = json!({"enabled": true});
        reality.rename(
            &mut tls["reality"],
            &[("public-key", "public_key"), ("short-id", "short_id")],
        );
        reality.finish()?;
    }
    Ok(tls)
}

fn naive(mut node: Node, trust: Option<&Path>) -> Result<Value, Gap> {
    let trust = trust.ok_or(Gap::Absent("NaiveProxy without a certificate".into()))?;
    for unverified in ["sni", "skip-cert-verify"] {
        node.0.remove(unverified);
    }
    let mut out = json!({"type": "naive", "tag": "out"});
    // cronet dials its TLS name, not `server`: `localhost` would go to ::1 first,
    // and its QUIC does not fall back to the server's 127.0.0.1.
    out["tls"] =
        json!({"enabled": true, "server_name": node.0["server"], "certificate_path": trust});
    node.rename(
        &mut out,
        &[
            ("server", "server"),
            ("port", "server_port"),
            ("username", "username"),
            ("password", "password"),
            ("quic", "quic"),
            ("udp-over-tcp", "udp_over_tcp"),
        ],
    );
    node.finish()?;
    Ok(json!({"outbounds": [out]}))
}

fn wireguard(mut node: Node) -> Result<Value, Gap> {
    let mut peer = json!({"allowed_ips": ["0.0.0.0/0"]});
    node.rename(
        &mut peer,
        &[
            ("server", "address"),
            ("port", "port"),
            ("public-key", "public_key"),
        ],
    );
    let address = format!("{}/32", node.take::<String>("ip")?);
    let mut out = json!({"type": "wireguard", "tag": "out", "address": [address], "peers": [peer]});
    node.rename(&mut out, &[("private-key", "private_key")]);
    node.finish()?;
    Ok(json!({"endpoints": [out]}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_tun_entry_runs_on_the_default_stack() {
        let tun = json!({"device": "cbtun0", "mtu": 1500, "stack": "system"});
        let given = client_config(None, Some(&tun), None, 4321).unwrap();
        assert_eq!(given["inbounds"][0]["type"], "mixed");
        assert_eq!(given["inbounds"][0]["listen_port"], 4321);
        let inbound = &given["inbounds"][1];
        assert_eq!(inbound["type"], "tun");
        assert_eq!(inbound["interface_name"], "cbtun0");
        assert_eq!(inbound["mtu"], 1500);
        assert_eq!(inbound["auto_route"], true);
        assert!(inbound.get("stack").is_none());
        assert_eq!(given["outbounds"][0]["type"], "direct");
        assert_eq!(given["route"]["final"], given["outbounds"][0]["tag"]);
        let socks_only = client_config(None, None, None, 4321).unwrap();
        assert_eq!(socks_only["inbounds"].as_array().unwrap().len(), 1);
    }

    fn node(name: &str) -> Value {
        let spec = cases::find(name).unwrap();
        let case = cases::build(spec, "192.0.2.1", 1234, 0, Path::new("certs"));
        case.proxy.unwrap()
    }

    fn written(node: &Value) -> Result<Value, Gap> {
        client(Some(node), Some(Path::new("cert.pem")))
    }

    fn insecure() -> Value {
        json!({"enabled": true, "server_name": "localhost", "insecure": true})
    }

    fn with(mut value: Value, fields: Value) -> Value {
        let fields = fields.as_object().unwrap().clone();
        value.as_object_mut().unwrap().extend(fields);
        value
    }

    #[test]
    fn every_case_sing_box_has_is_written_with_the_parameters_of_its_node() {
        let ss = |method: &str| json!({"type": "shadowsocks", "method": method, "password": "pw"});
        let mux = |protocol: &str| {
            let mux = json!({"enabled": true, "protocol": protocol, "max_streams": 8});
            with(ss("aes-128-gcm"), json!({"multiplex": mux}))
        };
        let id = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let vmess =
            |cipher: &str| json!({"type": "vmess", "uuid": id, "alter_id": 0, "security": cipher});
        let vless = json!({"type": "vless", "uuid": id, "tls": insecure()});
        let grpc = json!({"type": "grpc", "service_name": "gun"});
        let trojan = json!({"type": "trojan", "password": "trojan-pw", "tls": insecure()});
        let chrome = json!({"enabled": true, "fingerprint": "chrome"});
        let hysteria2 = json!({"type": "hysteria2", "password": "hy2-pw", "tls": insecure()});
        let rates = json!({"up_mbps": 100, "down_mbps": 100});
        let tuic = json!({"type": "tuic", "uuid": "b3f1a6d2-5c0e-4a11-9c43-7e2d8f6a0b15",
            "password": "tuic-pw", "tls": with(insecure(), json!({"alpn": ["h3"]}))});
        let snell6 = |mode: &str| json!({"type": "snell", "psk": "snell-v6-bench-psk", "version": 6, "mode": mode, "userkey": "bench"});
        let naive = |quic: bool| {
            json!({"type": "naive", "username": "bench", "password": "naive-pw", "quic": quic, "udp_over_tcp": true,
                "tls": {"enabled": true, "server_name": "192.0.2.1", "certificate_path": "cert.pem"}})
        };
        let expected = [
            ("ss-aes128", ss("aes-128-gcm")),
            ("ss-chacha", ss("chacha20-ietf-poly1305")),
            ("ss-xchacha20", ss("xchacha20")),
            (
                "ss2022",
                with(
                    ss("2022-blake3-aes-128-gcm"),
                    json!({"password": "MDEyMzQ1Njc4OWFiY2RlZg=="}),
                ),
            ),
            ("ss-smux-h2mux", mux("h2mux")),
            ("ss-smux-smux", mux("smux")),
            ("vmess", vmess("aes-128-gcm")),
            ("vmess-cfb", vmess("aes-128-cfb")),
            ("vmess-chacha", vmess("chacha20-poly1305")),
            ("vmess-none", vmess("none")),
            (
                "vmess-ws-tls",
                with(
                    vmess("aes-128-gcm"),
                    json!({"tls": insecure(), "transport": {"type": "ws", "path": "/vm"}}),
                ),
            ),
            (
                "vmess-grpc-tls",
                with(
                    vmess("aes-128-gcm"),
                    json!({"tls": insecure(), "transport": grpc}),
                ),
            ),
            ("vless", json!({"type": "vless", "uuid": id})),
            ("vless-tls", vless.clone()),
            (
                "vless-grpc-tls",
                with(vless.clone(), json!({"transport": grpc})),
            ),
            (
                "vless-h2-tls",
                with(
                    vless.clone(),
                    json!({"transport": {"type": "http", "path": "/h2"}}),
                ),
            ),
            (
                "vless-reality-vision",
                with(
                    vless,
                    json!({"flow": "xtls-rprx-vision", "tls": {
                        "enabled": true, "server_name": "localhost", "utls": chrome,
                        "reality": {"enabled": true, "short_id": "0123456789abcdef",
                            "public_key": "gnP8rteYQcQdsEDGFqm53nwdrL6HcBB6tZ4hd1c7nh4"},
                    }}),
                ),
            ),
            ("trojan-tls", trojan.clone()),
            (
                "trojan-chrome",
                with(
                    trojan,
                    json!({"tls": with(insecure(), json!({"utls": chrome}))}),
                ),
            ),
            (
                "anytls",
                json!({"type": "anytls", "password": "anytls-pw", "tls": insecure()}),
            ),
            ("naive", naive(false)),
            ("naive-quic", naive(true)),
            ("hysteria2", hysteria2.clone()),
            ("hysteria2-brutal", with(hysteria2, rates.clone())),
            (
                "hysteria-brutal",
                with(
                    json!({"type": "hysteria", "auth_str": "hy1-pw", "tls": insecure()}),
                    rates,
                ),
            ),
            ("tuic", tuic.clone()),
            ("tuic-bbr", with(tuic, json!({"congestion_control": "bbr"}))),
            (
                "snell",
                json!({"type": "snell", "psk": "snell-psk", "version": 4}),
            ),
            ("snell-v6", snell6("default")),
            ("snell-v6-unshaped", snell6("unshaped")),
            ("snell-v6-unsafe-raw", snell6("unsafe-raw")),
        ];
        let dial = json!({"tag": "out", "server": "192.0.2.1", "server_port": 1234});
        for (name, fields) in &expected {
            let outbound = with(dial.clone(), fields.clone());
            assert_eq!(
                written(&node(name)).unwrap(),
                json!({"outbounds": [outbound]}),
                "{name}"
            );
        }
        assert_eq!(
            written(&node("trojan-shadowtls")).unwrap(),
            json!({"outbounds": [
                {"type": "trojan", "tag": "out", "server": "192.0.2.1", "server_port": 1234,
                    "password": "trojan-pw", "detour": "shadowtls"},
                {"type": "shadowtls", "tag": "shadowtls", "server": "192.0.2.1", "server_port": 1234,
                    "version": 3, "password": "st-pw", "tls": insecure()},
            ]})
        );
        let wireguard = written(&node("wireguard")).unwrap();
        let endpoint = &wireguard["endpoints"][0];
        assert_eq!(endpoint["address"], json!(["10.77.0.2/32"]));
        assert_eq!(endpoint["peers"][0]["address"], "192.0.2.1");
        assert_eq!(endpoint["peers"][0]["port"], 1234);

        let without_node = |spec: &Spec| cases::is_mitm(*spec) || spec.name == "direct";
        let told = |name: &str| {
            expected.iter().any(|(case, _)| *case == name)
                || ["trojan-shadowtls", "wireguard"].contains(&name)
        };
        for spec in cases::ALL.iter().filter(|spec| !without_node(spec)) {
            let gap = !remark(*spec).is_empty();
            assert_eq!(gap, !told(spec.name), "{}", spec.name);
        }
    }

    #[test]
    fn a_node_sing_box_cannot_take_as_it_stands_is_refused() {
        let refused = |name: &str, field: &str, value: Value| {
            let mut node = node(name);
            node[field] = value;
            written(&node).unwrap_err()
        };
        assert_eq!(
            written(&node("openvpn")).unwrap_err(),
            Gap::Unwritten("openvpn".into())
        );
        for (name, field, value) in [
            ("ss-aes128", "plugin", json!("obfs")),
            ("ss-aes128", "cipher", json!("chacha20")),
            ("trojan-tls", "ss-opts", json!({"enabled": true})),
            ("vless-tls", "network", json!("xhttp")),
            (
                "vmess-ws-tls",
                "ws-opts",
                json!({"path": "/vm", "max-early-data": 2048}),
            ),
            (
                "ss-smux-smux",
                "smux",
                json!({"enabled": true, "padding": true}),
            ),
            ("hysteria2-brutal", "up", json!("100 Kbps")),
        ] {
            let gap = refused(name, field, value);
            assert!(matches!(gap, Gap::Absent(_)), "{name} {field}: {gap}");
        }
        for (name, field, value) in [
            ("vless-tls", "tls", json!("true")),
            ("trojan-chrome", "client-fingerprint", json!(1)),
            ("ss-smux-smux", "smux", json!(true)),
            ("vless-tls", "type", json!(["vless"])),
        ] {
            let gap = refused(name, field, value);
            assert!(matches!(gap, Gap::Unwritten(_)), "{name} {field}: {gap}");
        }
        assert!(client(Some(&node("naive")), None).is_err());
    }
}
