use std::path::Path;

use serde_json::{Value, json};

use super::{Case, Spec, UUID, reality};

pub(super) fn h3_case(spec: Spec, host: &str, port: u16, certs: &Path) -> Option<Case> {
    let mode = spec.name.strip_prefix("vless-xhttp-h3-")?;
    Some(Case {
        xray_listener: Some(json!({
            "listen": host, "port": port, "protocol": "vless",
            "settings": {"clients": [{"id": UUID}], "decryption": "none"},
            "streamSettings": {"network": "xhttp", "security": "tls",
                "tlsSettings": {"alpn": ["h3"], "certificates": [{"certificateFile": certs.join("cert.pem"), "keyFile": certs.join("key.pem")}]},
                "xhttpSettings": {"path": "/xh", "mode": "auto"}}
        })),
        proxy: Some(
            json!({"name": spec.name, "type": "vless", "server": host, "port": port,
            "uuid": UUID, "tls": true, "servername": "localhost", "skip-cert-verify": true,
            "network": "xhttp", "alpn": ["h3"], "xhttp-opts": {"path": "/xh", "mode": mode}}),
        ),
        ..Case::bare(spec)
    })
}

/// The body of the mihomo listener and the client's own fields.
pub(super) fn entry(name: &str, host: &str, decoy: u16, tls: &str) -> Option<(String, Value)> {
    Some(match name {
        "vless" => (
            format!(
                "    users:\n      - username: a\n        uuid: {UUID}\n    allow-insecure: true\n"
            ),
            json!({"uuid": UUID}),
        ),
        "vless-jls" => (
            format!(
                "    users:\n      - username: a\n        uuid: {UUID}\n    jls-config:\n      enable: true\n      sni: localhost\n      dest: 127.0.0.1:9\n      users:\n        - username: name\n          password: secret\n"
            ),
            json!({"uuid": UUID, "tls": true, "servername": "localhost", "jls-opts": {"username": "name", "password": "secret"}}),
        ),
        "vless-reality-vision" => reality::vision(host, decoy),
        "vless-tls" | "vless-grpc-tls" => over_tls(tls, name == "vless-grpc-tls"),
        "vless-encryption" | "vless-encryption-0rtt" => {
            let rtt = if name.ends_with("0rtt") {
                "0rtt"
            } else {
                "1rtt"
            };
            (
                format!(
                    "    users:\n      - username: a\n        uuid: {UUID}\n    decryption: mlkem768x25519plus.native.600s.4FPB64XuuLf_4rH6cRUelA49KX6LfpmlVNKDKuionHo\n"
                ),
                json!({"uuid": UUID, "encryption": format!("mlkem768x25519plus.native.{rtt}.gnP8rteYQcQdsEDGFqm53nwdrL6HcBB6tZ4hd1c7nh4")}),
            )
        }
        "vless-xhttp-packet-up" | "vless-xhttp-stream-up" | "vless-xhttp-stream-one" => {
            let mode = name.strip_prefix("vless-xhttp-").unwrap();
            (
                format!(
                    "    users:\n      - username: a\n        uuid: {UUID}\n    xhttp-config:\n      path: /xh\n      mode: {mode}\n{tls}"
                ),
                json!({"uuid": UUID, "tls": true, "servername": "localhost", "skip-cert-verify": true, "network": "xhttp", "alpn": ["h2"], "xhttp-opts": {"path": "/xh", "mode": mode}}),
            )
        }
        _ => return None,
    })
}

fn over_tls(tls: &str, grpc: bool) -> (String, Value) {
    let mut server = format!("    users:\n      - username: a\n        uuid: {UUID}\n");
    let mut client =
        json!({"uuid": UUID, "tls": true, "servername": "localhost", "skip-cert-verify": true});
    if grpc {
        server.push_str("    grpc-service-name: gun\n");
        client["network"] = json!("grpc");
        client["grpc-opts"] = json!({"grpc-service-name": "gun"});
    }
    server.push_str(tls);
    (server, client)
}
