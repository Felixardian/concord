use super::*;

pub(super) fn parse(f: &mut Fields<'_>) -> R<TrustTunnelOpts> {
    let (server, port) = server_port(f)?;
    let quic = f.boolean("quic")?;
    let mut tls = tls_without_reality(f, "sni")?;
    tls.enabled = true;
    let required = if quic { "h3" } else { "h2" };
    if tls.alpn.is_empty() {
        tls.alpn = vec![required.into()];
    } else if !tls.alpn.iter().any(|alpn| alpn == required) {
        return Err(Fail::Hard(ConfigError::new(format!(
            "'alpn': trusttunnel requires alpn {required}"
        ))));
    }
    Ok(TrustTunnelOpts {
        server,
        port,
        username: f.string("username")?,
        password: f.string("password")?,
        tls,
        health_check: f.boolean("health-check")?,
        quic,
        congestion_controller: congestion_controller(f)?,
        cwnd: f.loose("cwnd", 0)?,
        bbr_profile: bbr_profile(f)?,
        max_connections: f.loose("max-connections", 0)?,
        min_streams: f.loose("min-streams", 0)?,
        max_streams: f.loose("max-streams", 0)?,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test code")]

    use serde_json::{Value, json};

    use super::TrustTunnelOpts;
    use crate::congestion::{BbrProfile, Congestion};
    use crate::proxy::{ProxyKind, ProxyParse};
    use crate::{Capabilities, parse_proxy};

    fn parse(extra: Value) -> crate::Result<(bool, TrustTunnelOpts)> {
        let mut raw = json!({
            "name": "n", "type": "trusttunnel", "server": "a.example.com", "port": 443,
        });
        let fields = raw.as_object_mut().unwrap();
        fields.extend(extra.as_object().unwrap().clone());
        let ProxyParse::Ok(def) = parse_proxy(fields, &Capabilities::full())? else {
            panic!("trusttunnel was set aside");
        };
        let ProxyKind::TrustTunnel(opts) = &def.kind else {
            panic!("not trusttunnel: {:?}", def.kind);
        };
        Ok((def.common.udp, (**opts).clone()))
    }

    #[test]
    fn reads_every_option_mihomo_has() {
        let (udp, opts) = parse(json!({
            "username": "u", "password": "p", "alpn": ["h3", "h2"], "sni": "b.example.com",
            "client-fingerprint": "firefox", "skip-cert-verify": true,
            "name-cert-verify": "c.example.com", "udp": true, "health-check": true, "quic": true,
            "congestion-controller": "bbr", "cwnd": 40, "bbr-profile": "aggressive",
            "max-connections": 3, "min-streams": 4, "max-streams": 5,
        }))
        .unwrap();
        assert!(udp && opts.health_check && opts.quic);
        assert_eq!((opts.server.as_str(), opts.port), ("a.example.com", 443));
        assert_eq!((opts.username.as_str(), opts.password.as_str()), ("u", "p"));
        assert!(opts.tls.enabled && opts.tls.skip_cert_verify);
        assert_eq!(opts.tls.alpn, ["h3", "h2"]);
        assert_eq!(opts.tls.server_name, "b.example.com");
        assert_eq!(opts.tls.client_fingerprint, "firefox");
        assert_eq!(opts.tls.name_cert_verify, "c.example.com");
        assert_eq!(opts.congestion_controller, Congestion::Bbr);
        assert_eq!((opts.cwnd, opts.bbr_profile), (40, BbrProfile::Aggressive));
        let pool = (opts.max_connections, opts.min_streams, opts.max_streams);
        assert_eq!(pool, (3, 4, 5));
    }

    #[test]
    fn alpn_defaults_to_the_carrier_and_must_name_it() {
        for (quic, wanted, other) in [(false, "h2", "h3"), (true, "h3", "h2")] {
            let (_, opts) = parse(json!({ "quic": quic })).unwrap();
            assert_eq!(opts.tls.alpn, [wanted]);
            assert!(!opts.tls.skip_cert_verify);
            let err = parse(json!({ "quic": quic, "alpn": [other] })).unwrap_err();
            let wanted = format!("requires alpn {wanted}");
            assert!(err.to_string().contains(&wanted), "{err}");
        }
    }
}
