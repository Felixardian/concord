//! One outbound per protocol and the listener that serves it. Listener and
//! client fields follow `crates/proxy/tests/interop.rs`.

use std::net::IpAddr;
use std::path::Path;

use serde_json::{Value, json};

mod reality;
pub mod singbox;
mod vless;

#[derive(Clone, Copy, Debug)]
pub struct Spec {
    pub name: &'static str,
    pub udp: bool,
    pub about: &'static str,
}

pub const ALL: &[Spec] = &[
    spec(
        "direct",
        true,
        "no outbound protocol: the inbound, router and relay alone",
    ),
    spec(
        "rematch",
        true,
        "rematch name and sub-rule routing before DIRECT",
    ),
    spec(
        "mitm-off",
        false,
        "MITM tier: no mitm section, HTTPS relayed as is",
    ),
    spec(
        "mitm-pass",
        false,
        "MITM tier: on, the origin not in hostname, so its connections take the fast path",
    ),
    spec(
        "mitm",
        false,
        "MITM tier: the origin decrypted, no rule acting on requests",
    ),
    spec(
        "mitm-route",
        false,
        "MITM tier: decrypted, --mitm-rules URL-REGEX routing rules none of which match",
    ),
    spec(
        "mitm-rewrite",
        false,
        "MITM tier: decrypted, --mitm-rules url-rewrite lines none of which match",
    ),
    spec(
        "mitm-script",
        false,
        "MITM tier: decrypted, an http-request script that changes nothing runs on every request",
    ),
    spec(
        "mitm-modules",
        false,
        "MITM tier: decrypted, every module of the config crate's corpus on, their resources refused",
    ),
    spec("ss-aes128", true, "shadowsocks aes-128-gcm"),
    spec("gost-relay", true, "gost relay with authentication"),
    spec(
        "ss-gost",
        false,
        "shadowsocks aes-128-gcm over gost WebSocket and smux v1",
    ),
    spec("ss-chacha", true, "shadowsocks chacha20-ietf-poly1305"),
    spec("ss-chacha20", true, "shadowsocks djb chacha20"),
    spec("ss-xchacha20", true, "shadowsocks xchacha20 stream"),
    spec(
        "trojan-ss-chacha20",
        true,
        "trojan with djb chacha20 ss-opts",
    ),
    spec("trojan-ss-xchacha20", true, "trojan with xchacha20 ss-opts"),
    spec("ss2022", true, "shadowsocks 2022-blake3-aes-128-gcm"),
    spec(
        "ss2022-chacha8",
        true,
        "shadowsocks 2022-blake3-chacha8-poly1305",
    ),
    spec("vmess", true, "vmess aes-128-gcm, alterId 0"),
    spec("vmess-cfb", true, "vmess aes-128-cfb, alterId 0"),
    spec("vmess-chacha", true, "vmess chacha20-poly1305, alterId 0"),
    spec("vmess-none", true, "vmess unencrypted body, alterId 0"),
    spec(
        "vmess-ws-tls",
        false,
        "vmess aes-128-gcm over WebSocket and TLS",
    ),
    spec(
        "vmess-grpc-tls",
        false,
        "vmess aes-128-gcm over gRPC and TLS",
    ),
    spec("vless", true, "vless unencrypted over TCP"),
    spec("vless-tls", true, "vless over TLS"),
    spec("vless-grpc-tls", false, "vless over gRPC and TLS"),
    spec(
        "vless-h2-tls",
        false,
        "vless over HTTP/2 and TLS (sing-box server, needs --sing-box)",
    ),
    spec("vless-jls", true, "vless over TCP JLS"),
    spec(
        "vless-reality-vision",
        true,
        "vless with Vision over REALITY, whose dest is the origin's HTTPS port",
    ),
    spec(
        "vless-encryption",
        true,
        "VLESS ML-KEM-768 + X25519 encryption, 1-RTT",
    ),
    spec(
        "vless-encryption-0rtt",
        true,
        "VLESS ML-KEM-768 + X25519 encryption, ticket resumption",
    ),
    spec(
        "vless-xhttp-packet-up",
        false,
        "vless XHTTP packet-up over HTTP/2",
    ),
    spec(
        "vless-xhttp-stream-up",
        false,
        "vless XHTTP stream-up over HTTP/2",
    ),
    spec(
        "vless-xhttp-stream-one",
        false,
        "vless XHTTP stream-one over HTTP/2",
    ),
    spec(
        "vless-xhttp-h3-stream-one",
        false,
        "vless XHTTP stream-one over HTTP/3 (CONCORD_XRAY server)",
    ),
    spec(
        "vless-xhttp-h3-stream-up",
        false,
        "vless XHTTP stream-up over HTTP/3 (CONCORD_XRAY server)",
    ),
    spec(
        "vless-xhttp-h3-packet-up",
        false,
        "vless XHTTP packet-up over HTTP/3 (CONCORD_XRAY server)",
    ),
    spec(
        "ss-smux-h2mux",
        true,
        "shadowsocks aes-128-gcm with sing h2mux",
    ),
    spec(
        "ss-smux-smux",
        true,
        "shadowsocks aes-128-gcm with sing smux v1",
    ),
    spec("trojan-tls", true, "trojan over TLS"),
    spec(
        "trojan-shadowtls",
        true,
        "trojan with ShadowTLS v3 in place of TLS",
    ),
    spec(
        "trojan-chrome",
        false,
        "trojan over TLS with the chrome client fingerprint (BoringSSL)",
    ),
    spec("anytls", true, "anytls"),
    spec(
        "naive",
        true,
        "NaiveProxy over HTTP/2, UDP over TCP (sing-box server, needs --sing-box)",
    ),
    spec(
        "naive-quic",
        true,
        "NaiveProxy over HTTP/3, UDP over TCP (sing-box server, needs --sing-box)",
    ),
    spec("hysteria2", true, "hysteria2 over QUIC"),
    spec(
        "hysteria-brutal",
        true,
        "hysteria v1, Brutal at 100 Mbit/s (needs --sing-box)",
    ),
    spec("hysteria2-brutal", true, "hysteria2, Brutal at 100 Mbit/s"),
    spec(
        "shadowquic-brutal",
        true,
        "shadowquic, Brutal at 100 Mbit/s",
    ),
    spec("tuic", true, "tuic v5 over QUIC"),
    spec("tuic-bbr", false, "tuic v5 over QUIC with BBR"),
    spec("wireguard", true, "WireGuard (needs --sing-box and --link)"),
    spec("trusttunnel", true, "TrustTunnel over HTTP/2"),
    spec("trusttunnel-quic", true, "TrustTunnel over HTTP/3"),
    spec(
        "masque-l4",
        false,
        "MASQUE H3 L4 proxy over a local QUIC peer",
    ),
    spec(
        "snell",
        false,
        "snell v4; mihomo's listener stalls some flows",
    ),
    spec("snell-v6", true, "snell v6 with the default profile"),
    spec(
        "snell-v6-unshaped",
        true,
        "snell v6 without traffic shaping",
    ),
    spec(
        "snell-v6-unsafe-raw",
        true,
        "snell v6 without encryption or shaping",
    ),
    spec("mieru-tcp", false, "mieru over TCP"),
    spec(
        "openvpn",
        true,
        "OpenVPN over UDP, tls-crypt, AES-256-GCM (needs --openvpn and --link)",
    ),
    spec(
        "openvpn-tcp",
        true,
        "OpenVPN over TCP, tls-crypt, AES-256-GCM (needs --openvpn and --link)",
    ),
    spec(
        "easytier",
        true,
        "EasyTier over TCP to an official easytier-core routing the origin (needs --easytier and --link)",
    ),
    spec(
        "easytier-udp",
        true,
        "EasyTier over UDP to an official easytier-core routing the origin (needs --easytier and --link)",
    ),
    spec(
        "tailscale",
        true,
        "Tailscale: headscale and a tailscaled peer routing the origin (needs --tailscale and --link)",
    ),
];

pub const QUICK: &[&str] = &[
    "direct",
    "ss-aes128",
    "trojan-tls",
    "vmess-grpc-tls",
    "hysteria2",
];

const fn spec(name: &'static str, udp: bool, about: &'static str) -> Spec {
    Spec { name, udp, about }
}

/// A tier of Concord's MITM, served DIRECT; see `mitm.rs`.
pub fn is_mitm(spec: Spec) -> bool {
    spec.name.starts_with("mitm")
}

pub fn find(name: &str) -> Option<Spec> {
    ALL.iter().copied().find(|s| s.name == name)
}

const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
const TUIC_UUID: &str = "b3f1a6d2-5c0e-4a11-9c43-7e2d8f6a0b15";
const KEY16: &str = "MDEyMzQ1Njc4OWFiY2RlZg==";
const KEY32: &str = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";

pub enum Server {
    Origin,
    Mihomo(String),
    SingBox(Value),
    Xray(Value),
    Masque,
    Gost {
        variable: &'static str,
        listen: String,
    },
    OpenVpn(String),
    Tailscale,
    EasyTier(&'static str),
}

pub struct Case {
    pub spec: Spec,
    pub server: Server,
    pub proxy: Option<Value>,
}

impl Case {
    pub fn bare(spec: Spec) -> Case {
        Case {
            spec,
            server: Server::Origin,
            proxy: None,
        }
    }

    pub fn name(&self) -> &'static str {
        self.spec.name
    }

    pub fn listener(&self) -> Option<&str> {
        match &self.server {
            Server::Mihomo(listener) => Some(listener),
            _ => None,
        }
    }

    pub fn is_tailscale(&self) -> bool {
        matches!(self.server, Server::Tailscale)
    }

    pub fn rule_target(&self) -> &str {
        if self.proxy.is_some() {
            self.spec.name
        } else {
            "DIRECT"
        }
    }
}

pub fn needs_mihomo(spec: Spec) -> bool {
    matches!(outline(spec).server, Server::Mihomo(_))
}

pub fn needs_singbox(spec: Spec) -> bool {
    matches!(outline(spec).server, Server::SingBox(_))
}

/// Served by a program a run is not given unless it asks for the case.
pub fn needs_more(spec: Spec) -> bool {
    match outline(spec).server {
        Server::Origin | Server::Mihomo(_) | Server::SingBox(_) | Server::Masque => false,
        Server::Xray(_)
        | Server::Gost { .. }
        | Server::OpenVpn(_)
        | Server::Tailscale
        | Server::EasyTier(_) => true,
    }
}

/// The case as built for no run in particular, to ask what it is made of.
pub fn outline(spec: Spec) -> Case {
    build(spec, "127.0.0.1", 0, 0, Path::new("certs"))
}

/// The case needs a second listener: the TLS server its handshake is relayed to.
pub fn needs_decoy(spec: Spec) -> bool {
    spec.name == "trojan-shadowtls"
}

pub fn build(spec: Spec, host: &str, port: u16, decoy: u16, certs: &Path) -> Case {
    let tls = format!(
        "    certificate: {}\n    private-key: {}\n",
        certs.join("cert.pem").display(),
        certs.join("key.pem").display()
    );
    let insecure = json!({"sni": "localhost", "skip-cert-verify": true});
    if let Some(case) = vless::h3_case(spec, host, port, certs) {
        return case;
    }
    if spec.name == "rematch" {
        return Case {
            proxy: Some(
                json!({"name": spec.name, "type": "rematch", "target-rematch-name": "bench", "target-sub-rule": "bench-rematch"}),
            ),
            ..Case::bare(spec)
        };
    }
    if spec.name == "masque-l4" {
        // Public test keys; the local benchmark peer does not request client authentication.
        return Case {
            spec,
            server: Server::Masque,
            proxy: Some(
                json!({"name":spec.name,"type":"masque","server":host,"port":port,
                "network":"h3-l4proxy", "private-key":"MHcCAQEEIIv8E335vR4FW1LFLLzFZYMueRGUm5fHUPlx0KCzPu23oAoGCCqGSM49AwEHoUQDQgAEd3X4sHYlzsLE8QDt31G5xCXnaY4+1L7dHARLSuUbcuFTRwyFFmwAnH5A2jwjs1A/HHd1yP28nuFTMXWKdgQh2A==",
                "public-key":"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEd3X4sHYlzsLE8QDt31G5xCXnaY4+1L7dHARLSuUbcuFTRwyFFmwAnH5A2jwjs1A/HHd1yP28nuFTMXWKdgQh2A==", "skip-cert-verify":true, "sni":"localhost"}),
            ),
        };
    }
    if let Some(case) = singbox::case(spec, host, port, certs) {
        return case;
    }
    if let Some(case) = crate::peers::case(spec, host, port) {
        return case;
    }
    if let Some(case) = crate::openvpn::case(spec, host, port, certs) {
        return case;
    }
    if spec.name == "gost-relay" {
        return Case {
            spec,
            server: Server::Gost {
                variable: "CONCORD_GOST3",
                listen: format!("relay://user:password@{host}:{port}?nodelay=true"),
            },
            proxy: Some(
                json!({"name":spec.name, "type":"gost-relay", "server":host, "port":port,
                "username":"user", "password":"password", "udp":true}),
            ),
        };
    }
    if spec.name == "ss-gost" {
        return Case {
            spec,
            server: Server::Gost {
                variable: "CONCORD_GOST2",
                listen: format!("ss+mws://aes-128-gcm:pw@{host}:{port}?path=/gost"),
            },
            proxy: Some(
                json!({"name":spec.name, "type":"ss", "server":host, "port":port,
                "cipher":"aes-128-gcm", "password":"pw", "plugin":"gost-plugin",
                "plugin-opts":{"mode":"websocket", "host":"localhost", "path":"/gost"}}),
            ),
        };
    }
    let ss = |cipher: &str, password: &str| {
        (
            "ss",
            "shadowsocks",
            format!("    password: {password}\n    cipher: {cipher}\n    udp: true\n"),
            json!({"cipher": cipher, "password": password}),
        )
    };
    let trojan = |extra: Value| {
        (
            "trojan",
            "trojan",
            format!("    users:\n      - username: a\n        password: trojan-pw\n{tls}"),
            merge(merge(json!({"password": "trojan-pw"}), &insecure), &extra),
        )
    };
    let (kind, listener_kind, body, extra) = match spec.name {
        "ss-aes128" => ss("aes-128-gcm", "pw"),
        "ss-chacha" => ss("chacha20-ietf-poly1305", "pw"),
        "ss-chacha20" => ss("chacha20", "pw"),
        "ss-xchacha20" => ss("xchacha20", "pw"),
        "ss2022" => ss("2022-blake3-aes-128-gcm", KEY16),
        "ss2022-chacha8" => ss("2022-blake3-chacha8-poly1305", KEY32),
        "vmess" | "vmess-cfb" | "vmess-chacha" | "vmess-none" => (
            "vmess",
            "vmess",
            format!("    users:\n      - username: a\n        uuid: {UUID}\n        alterId: 0\n"),
            json!({"uuid": UUID, "alterId": 0, "cipher": match spec.name {
                "vmess-cfb" => "aes-128-cfb",
                "vmess-chacha" => "chacha20-poly1305",
                "vmess-none" => "none",
                _ => "aes-128-gcm",
            }}),
        ),
        "vmess-ws-tls" => (
            "vmess",
            "vmess",
            format!(
                "    users:\n      - username: a\n        uuid: {UUID}\n        alterId: 0\n    ws-path: /vm\n{tls}"
            ),
            json!({"uuid": UUID, "alterId": 0, "cipher": "aes-128-gcm", "tls": true, "servername": "localhost", "skip-cert-verify": true, "network": "ws", "ws-opts": {"path": "/vm"}}),
        ),
        "vmess-grpc-tls" => (
            "vmess",
            "vmess",
            format!(
                "    users:\n      - username: a\n        uuid: {UUID}\n        alterId: 0\n    grpc-service-name: gun\n{tls}"
            ),
            json!({"uuid": UUID, "alterId": 0, "cipher": "aes-128-gcm", "tls": true, "servername": "localhost", "skip-cert-verify": true, "network": "grpc", "grpc-opts": {"grpc-service-name": "gun"}}),
        ),
        "ss-smux-h2mux" | "ss-smux-smux" => {
            let (kind, listener_kind, body, extra) = ss("aes-128-gcm", "pw");
            let smux = match spec.name {
                "ss-smux-smux" => json!({"smux": {"enabled": true, "protocol": "smux"}}),
                _ => json!({"smux": {"enabled": true}}),
            };
            (kind, listener_kind, body, merge(extra, &smux))
        }
        "trojan-tls" => trojan(json!({})),
        "trojan-ss-chacha20" | "trojan-ss-xchacha20" => {
            let method = if spec.name == "trojan-ss-chacha20" {
                "CHACHA20"
            } else {
                "XCHACHA20"
            };
            let (kind, listener, mut body, extra) = trojan(json!({"ss-opts": {
                "enabled": true, "method": method, "password": "ss-pw"
            }}));
            body.push_str(&format!("    ss-option:\n      enabled: true\n      method: {method}\n      password: ss-pw\n"));
            (kind, listener, body, extra)
        }
        "trojan-chrome" => trojan(json!({"client-fingerprint": "chrome"})),
        "trojan-shadowtls" => (
            "trojan",
            "trojan",
            format!(
                "    users:\n      - username: a\n        password: trojan-pw\n    shadow-tls:\n      enable: true\n      version: 3\n      users:\n        - name: u\n          password: st-pw\n      handshake:\n        dest: {host}:{decoy}\n  - name: trojan-shadowtls-decoy\n    type: http\n    listen: {host}\n    port: {decoy}\n{tls}"
            ),
            merge(
                json!({"password": "trojan-pw", "shadow-tls-opts": {"password": "st-pw", "version": 3}}),
                &insecure,
            ),
        ),
        "anytls" => (
            "anytls",
            "anytls",
            format!("    users:\n      user: anytls-pw\n{tls}"),
            merge(json!({"password": "anytls-pw"}), &insecure),
        ),
        "hysteria2" => (
            "hysteria2",
            "hysteria2",
            format!("    users:\n      user: hy2-pw\n{tls}"),
            merge(json!({"password": "hy2-pw"}), &insecure),
        ),
        "hysteria2-brutal" => (
            "hysteria2",
            "hysteria2",
            format!("    users:\n      user: hy2-pw\n    up: 100\n    down: 100\n{tls}"),
            merge(
                json!({"password": "hy2-pw", "up": "100", "down": "100"}),
                &insecure,
            ),
        ),
        "shadowquic-brutal" => (
            "shadowquic",
            "shadowquic",
            format!(
                "    users:\n      - username: bench\n        password: sq-pw\n    up: 100\n    down: 100\n    jls-upstream:\n      addr: {host}:{port}\n      sni: localhost\n  - name: shadowquic-tls\n    type: trojan\n    listen: {host}\n    port: {port}\n    users:\n      - username: bench\n        password: unused\n{tls}"
            ),
            merge(
                json!({"username": "bench", "password": "sq-pw", "up": "100", "down": "100"}),
                &insecure,
            ),
        ),
        "tuic" | "tuic-bbr" => tuic_case(spec.name, &tls, &insecure),
        "trusttunnel" | "trusttunnel-quic" => trusttunnel_case(spec.name, &tls, &insecure),
        "snell" => (
            "snell",
            "snell",
            "    psk: snell-psk\n    version: 4\n".to_string(),
            json!({"psk": "snell-psk", "version": 4}),
        ),
        "snell-v6" | "snell-v6-unshaped" | "snell-v6-unsafe-raw" => {
            let mode = match spec.name {
                "snell-v6-unshaped" => "unshaped",
                "snell-v6-unsafe-raw" => "unsafe-raw",
                _ => "default",
            };
            (
                "snell",
                "snell",
                format!(
                    "    psk: snell-v6-bench-psk\n    version: 6\n    mode: {mode}\n    udp: true\n"
                ),
                json!({"psk":"snell-v6-bench-psk","version":6,"mode":mode,"udp":true,"userkey":"bench"}),
            )
        }
        "mieru-tcp" => (
            "mieru",
            "mieru",
            "    transport: TCP\n    users:\n      mu: mp\n".to_string(),
            json!({"transport": "TCP", "username": "mu", "password": "mp"}),
        ),
        _ => {
            let Some((body, extra)) = vless::entry(spec.name, host, decoy, &tls) else {
                return Case::bare(spec);
            };
            ("vless", "vless", body, extra)
        }
    };
    let listener = format!(
        "  - name: {}\n    type: {listener_kind}\n    listen: {host}\n    port: {port}\n{body}",
        spec.name
    );
    let base =
        json!({"name": spec.name, "type": kind, "server": host, "port": port, "udp": spec.udp});
    Case {
        spec,
        server: Server::Mihomo(listener),
        proxy: Some(merge(base, &extra)),
    }
}

fn merge(mut base: Value, more: &Value) -> Value {
    if let (Some(base), Some(more)) = (base.as_object_mut(), more.as_object()) {
        for (key, value) in more {
            base.insert(key.clone(), value.clone());
        }
    }
    base
}

fn tuic_case(
    name: &str,
    tls: &str,
    insecure: &Value,
) -> (&'static str, &'static str, String, Value) {
    let mut server = format!("    users:\n      {TUIC_UUID}: tuic-pw\n    alpn: [h3]\n");
    let mut client = json!({"uuid": TUIC_UUID, "password": "tuic-pw", "alpn": ["h3"]});
    if name == "tuic-bbr" {
        server.push_str("    congestion-controller: bbr\n");
        client["congestion-controller"] = json!("bbr");
    }
    server.push_str(tls);
    ("tuic", "tuic", server, merge(client, insecure))
}

fn trusttunnel_case(
    name: &str,
    tls: &str,
    insecure: &Value,
) -> (&'static str, &'static str, String, Value) {
    let quic = name == "trusttunnel-quic";
    let network = if quic { "udp" } else { "tcp" };
    let server = format!(
        "    users:\n      - username: bench\n        password: tt-pw\n    network: [{network}]\n{tls}"
    );
    let client = json!({"username": "bench", "password": "tt-pw", "quic": quic});
    (
        "trusttunnel",
        "trusttunnel",
        server,
        merge(client, insecure),
    )
}

/// Also names the server's address, for a client that dials its TLS name. Valid for days, not
/// rcgen's centuries: Chromium (sing-box's naive client) refuses a certificate valid for longer
/// than 398 days even from a root it was handed (ERR_CERT_VALIDITY_TOO_LONG).
pub fn write_certs(dir: &Path, server: IpAddr) -> std::io::Result<()> {
    let names = vec!["localhost".to_string(), server.to_string()];
    let mut params = rcgen::CertificateParams::new(names).map_err(std::io::Error::other)?;
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::days(1);
    params.not_after = now + time::Duration::days(30);
    let key = rcgen::KeyPair::generate().map_err(std::io::Error::other)?;
    let cert = params.self_signed(&key).map_err(std::io::Error::other)?;
    std::fs::write(dir.join("cert.pem"), cert.pem())?;
    std::fs::write(dir.join("key.pem"), key.serialize_pem())?;
    crate::openvpn::write_pki(dir)
}

/// Concord's `mesh` section for the case, which goes in the `config.apply` overlay as the app sets it.
pub fn mesh_section(case: &Case) -> Option<Value> {
    if !case.is_tailscale() {
        return None;
    }
    let mut node = case.proxy.clone()?;
    let map = node.as_object_mut()?;
    for proxy_only in ["name", "type", "udp"] {
        map.remove(proxy_only);
    }
    map.insert("enable".into(), json!(true));
    Some(json!({"tailscale": node}))
}

/// Both clients get the same profile, including rematch's second rule walk, except for
/// Tailscale: mihomo takes it as a proxy entry, Concord as the built-in `TAILSCALE` policy of
/// its [`mesh_section`].
pub fn client_profile(case: &Case, mixed: u16, tun: Option<&Value>, concord: bool) -> String {
    let (proxies, target) = if concord && case.is_tailscale() {
        (String::new(), "TAILSCALE")
    } else {
        let proxies = match &case.proxy {
            Some(proxy) => format!("proxies:\n  - {proxy}\n"),
            None => String::new(),
        };
        (proxies, case.rule_target())
    };
    let tun = tun.map(|t| format!("tun: {t}\n")).unwrap_or_default();
    let sub_rules = if case.spec.name == "rematch" {
        "sub-rules:\n  bench-rematch:\n    - REMATCH-NAME,bench,DIRECT\n    - MATCH,REJECT\n"
    } else {
        ""
    };
    format!(
        "mixed-port: {mixed}\nallow-lan: false\nmode: rule\nlog-level: error\nipv6: false\n\
         find-process-mode: off\ngeo-auto-update: false\nunified-delay: false\n\
         dns:\n  enable: false\n{tun}{proxies}rules:\n  - MATCH,{target}\n{sub_rules}"
    )
}

pub fn server_config(cases: &[Case]) -> String {
    let mut config = "log-level: error\nmode: direct\nipv6: false\nfind-process-mode: off\n\
                      geo-auto-update: false\nlisteners:\n"
        .to_string();
    for listener in cases.iter().filter_map(Case::listener) {
        config.push_str(listener);
    }
    if cases.iter().all(|c| c.listener().is_none()) {
        config = config.replace("listeners:\n", "");
    }
    config
}

/// A profile shaped like a large subscription: `proxies` shadowsocks nodes in one
/// select group and `rules` domain rules with an IP tail, all unreachable, so only
/// parse, compile and resident cost are measured.
pub fn large_profile(mixed: u16, proxies: usize, rules: usize) -> String {
    use std::fmt::Write;
    let mut out = format!(
        "mixed-port: {mixed}\nallow-lan: false\nmode: rule\nlog-level: error\nipv6: false\n\
         find-process-mode: off\ngeo-auto-update: false\ndns:\n  enable: false\nproxies:\n"
    );
    for i in 0..proxies {
        let _ = writeln!(
            out,
            "  - {{name: n{i}, type: ss, server: 10.{}.{}.{}, port: {}, cipher: aes-128-gcm, password: p{i}}}",
            (i >> 16) & 255,
            (i >> 8) & 255,
            i & 255,
            10_000 + i % 50_000
        );
    }
    out.push_str("proxy-groups:\n  - name: all\n    type: select\n    proxies:\n");
    for i in 0..proxies {
        let _ = writeln!(out, "      - n{i}");
    }
    out.push_str("rules:\n");
    for i in 0..rules {
        let _ = match i % 10 {
            0..=5 => writeln!(out, "  - DOMAIN-SUFFIX,s{i}.example{}.com,all", i % 97),
            6 | 7 => writeln!(out, "  - DOMAIN,h{i}.example.net,DIRECT"),
            8 => writeln!(out, "  - DOMAIN-KEYWORD,kw{i},all"),
            _ => writeln!(
                out,
                "  - IP-CIDR,{}.{}.{}.0/24,DIRECT,no-resolve",
                1 + (i >> 16) % 220,
                (i >> 8) & 255,
                i & 255
            ),
        };
    }
    out.push_str("  - MATCH,DIRECT\n");
    out
}

pub fn xray_config(cases: &[Case]) -> Value {
    let inbound = |case: &Case| match &case.server {
        Server::Xray(inbound) => Some(inbound.clone()),
        _ => None,
    };
    json!({"log": {"loglevel": "warning"},
        "inbounds": cases.iter().filter_map(inbound).collect::<Vec<_>>(),
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}]})
}
