use serde_json::{Value, json};

use super::{Case, Certs, Udp, case, merge, tls_lines};

fn trusttunnel_case(name: &str, extra: Value, certs: &Certs) -> Case {
    let body = format!(
        "    network: [tcp, udp]\n    users:\n      - username: a\n        password: tt-pw\n{}",
        tls_lines(certs)
    );
    let base = json!({
        "username": "a", "password": "tt-pw", "sni": "localhost", "skip-cert-verify": true,
    });
    let extra = merge(base, extra);
    case(name, "trusttunnel", "trusttunnel", &body, extra, Udp::Many)
}

pub(super) fn cases(certs: &Certs) -> Vec<Case> {
    vec![
        trusttunnel_case("trusttunnel-h2", json!({}), certs),
        trusttunnel_case("trusttunnel-h3", json!({"quic": true}), certs),
        trusttunnel_case(
            "trusttunnel-h2-options",
            json!({"health-check": true, "max-streams": 1, "client-fingerprint": "chrome"}),
            certs,
        ),
        trusttunnel_case(
            "trusttunnel-h3-options",
            json!({"quic": true, "health-check": true, "congestion-controller": "bbr"}),
            certs,
        ),
    ]
}
