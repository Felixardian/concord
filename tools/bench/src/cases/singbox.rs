use std::net::IpAddr;
use std::path::Path;

use serde_json::{Value, json};

use super::{Case, Server, Spec, UUID};

const WG_SERVER_KEY: &str = "ACZQygs1XuXUpChWgYMPVUrFqv8/8pcc9+SbWcXWu0s=";
const WG_SERVER_PUBLIC: &str = "6vdKWTNfdMIhixXAsEWfF/JPdOZ0rGjTahYP2CWofXY=";
const WG_CLIENT_KEY: &str = "eDlZpjApE6V8EUhiBalAJlb6PxCufegZg9RxlYf6kkk=";
const WG_CLIENT_PUBLIC: &str = "eZme+9eIq0m9kFYpxDUY17WRJxV1zbAanS2OtB7Gbx4=";

/// A case whose server is sing-box: Hysteria v1 and WireGuard, which mihomo cannot serve, NaiveProxy,
/// and VLESS over HTTP/2, which mihomo's VLESS inbound does not offer.
pub(super) fn case(spec: Spec, host: &str, port: u16, certs: &Path) -> Option<Case> {
    if spec.name == "hysteria-brutal" {
        return Some(Case {
            spec,
            server: Server::SingBox(json!({
                "type": "hysteria", "tag": spec.name, "listen": host, "listen_port": port,
                "up_mbps": 100, "down_mbps": 100,
                "users": [{"name": "bench", "auth_str": "hy1-pw"}],
                "tls": {"enabled": true, "alpn": ["hysteria"],
                    "certificate_path": certs.join("cert.pem"), "key_path": certs.join("key.pem")}
            })),
            proxy: Some(json!({
                "name": spec.name, "type": "hysteria", "server": host, "port": port,
                "udp": true, "auth-str": "hy1-pw", "up": "100", "down": "100",
                "sni": "localhost", "skip-cert-verify": true
            })),
        });
    }
    if spec.name == "vless-h2-tls" {
        return Some(Case {
            spec,
            server: Server::SingBox(json!({
                "type": "vless", "tag": spec.name, "listen": host, "listen_port": port,
                "users": [{"uuid": UUID}],
                "tls": {"enabled": true, "alpn": ["h2"],
                    "certificate_path": certs.join("cert.pem"), "key_path": certs.join("key.pem")},
                "transport": {"type": "http", "path": "/h2"}
            })),
            proxy: Some(json!({
                "name": spec.name, "type": "vless", "server": host, "port": port, "uuid": UUID,
                "tls": true, "servername": "localhost", "skip-cert-verify": true,
                "network": "h2", "h2-opts": {"path": "/h2"}
            })),
        });
    }
    if spec.name == "wireguard" {
        return Some(Case {
            spec,
            server: Server::SingBox(json!({
                "type": "wireguard", "tag": spec.name, "listen_port": port,
                "address": ["10.77.0.1/24"], "private_key": WG_SERVER_KEY,
                "peers": [{"public_key": WG_CLIENT_PUBLIC, "allowed_ips": ["10.77.0.2/32"]}]
            })),
            proxy: Some(json!({
                "name": spec.name, "type": "wireguard", "server": host, "port": port, "udp": true,
                "ip": "10.77.0.2", "private-key": WG_CLIENT_KEY, "public-key": WG_SERVER_PUBLIC
            })),
        });
    }
    if matches!(spec.name, "naive" | "naive-quic") {
        let quic = spec.name == "naive-quic";
        return Some(Case {
            spec,
            server: Server::SingBox(json!({
                "type": "naive", "tag": spec.name, "listen": host, "listen_port": port,
                "network": if quic { "udp" } else { "tcp" },
                "users": [{"username": "bench", "password": "naive-pw"}],
                "tls": {"enabled": true,
                    "certificate_path": certs.join("cert.pem"), "key_path": certs.join("key.pem")}
            })),
            proxy: Some(json!({
                "name": spec.name, "type": "naive", "server": host, "port": port, "quic": quic,
                "username": "bench", "password": "naive-pw", "udp": true, "udp-over-tcp": true,
                "sni": "localhost", "skip-cert-verify": true
            })),
        });
    }
    None
}

pub fn config(cases: &[Case], host: IpAddr) -> Result<Value, &'static str> {
    if host.is_loopback() && cases.iter().any(|case| case.name() == "wireguard") {
        return Err("wireguard needs --link: its tunnel carries no loopback origin");
    }
    let listeners = cases.iter().filter_map(|case| match &case.server {
        Server::SingBox(listener) => Some(listener.clone()),
        _ => None,
    });
    let (endpoints, inbounds): (Vec<_>, Vec<_>) =
        listeners.partition(|listener| listener["type"] == "wireguard");
    Ok(json!({
        "log": {"level": "error"},
        "endpoints": endpoints,
        "inbounds": inbounds,
        "outbounds": [{"type": "direct", "tag": "direct"}]
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wireguard_is_served_as_an_endpoint_and_never_on_loopback() {
        let built: Vec<Case> = ["wireguard", "naive"]
            .map(|name| {
                let spec = crate::cases::find(name).unwrap();
                case(spec, "192.0.2.1", 1234, Path::new("certs")).unwrap()
            })
            .into();
        let config = config(&built, [192, 0, 2, 1].into()).unwrap();
        assert_eq!(config["endpoints"][0]["type"], "wireguard");
        assert_eq!(config["endpoints"][0]["listen_port"], 1234);
        assert_eq!(config["inbounds"].as_array().unwrap().len(), 1);
        assert!(super::config(&built, [127, 0, 0, 1].into()).is_err());
        assert!(super::config(&built[1..], [127, 0, 0, 1].into()).is_ok());
    }
}
