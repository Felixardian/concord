use super::super::ProxyKind;
use super::super::types::{ConnectIpOpts, ConnectIpVersion, MasqueNetwork, MasqueOpts, TlsOpts};
use super::tls::certificates;
use super::{Fail, R, quarantine};
use crate::congestion::{bbr_profile, congestion_controller};
use crate::error::ConfigError;
use crate::lenient::Fields;

const CONNECT_IP_KEYS: [&str; 4] = ["username", "password", "path", "headers"];
const CLOUDFLARE_KEYS: [&str; 8] = [
    "public-key",
    "ip",
    "ipv6",
    "uri",
    "handshake-timeout",
    "congestion-controller",
    "cwnd",
    "bbr-profile",
];

pub(super) fn kind(f: &mut Fields<'_>) -> R<ProxyKind> {
    match f.string("protocol")?.as_str() {
        "" => {
            for key in CONNECT_IP_KEYS {
                f.ignore(key, "only `protocol: connect-ip` reads it");
            }
            Ok(ProxyKind::Masque(Box::new(cloudflare(f)?)))
        }
        "connect-ip" => Ok(ProxyKind::ConnectIp(Box::new(connect_ip(f)?))),
        other => quarantine(format!("unknown masque protocol '{other}'")),
    }
}

fn connect_ip(f: &mut Fields<'_>) -> R<ConnectIpOpts> {
    for key in CLOUDFLARE_KEYS {
        f.ignore(key, "`protocol: connect-ip` does not read it");
    }
    if f.string("certificate")?.is_empty() {
        let why = "`protocol: connect-ip` reads it only with a client `certificate`";
        f.ignore("private-key", why);
    }
    let network = match f.string("network")?.as_str() {
        "" => None,
        "h3" => Some(ConnectIpVersion::H3),
        "h2" => Some(ConnectIpVersion::H2),
        "h1" => Some(ConnectIpVersion::H1),
        other => return quarantine(format!("unknown network '{other}' for connect-ip")),
    };
    Ok(ConnectIpOpts {
        server: f.req_string("server")?,
        port: f.req_u16("port")?,
        username: f.string("username")?,
        password: f.string("password")?,
        path: f.string("path")?,
        headers: f.string_map("headers")?,
        tls: TlsOpts {
            enabled: true,
            server_name: f.string("sni")?,
            ..certificates(f)?
        },
        network,
        mtu: f.u32("mtu")?,
        ip_stack_congestion_controller: ip_stack(f)?,
        remote_dns_resolve: f.boolean("remote-dns-resolve")?,
        dns: f.strings("dns")?,
    })
}

fn ip_stack(f: &mut Fields<'_>) -> R<String> {
    Ok(match f.sub("ip-stack")? {
        Some(mut stack) => stack.string("congestion-controller")?,
        None => String::new(),
    })
}

fn cloudflare(f: &mut Fields<'_>) -> R<MasqueOpts> {
    let handshake_timeout = f.i64("handshake-timeout")?;
    if handshake_timeout < 0 {
        return Err(Fail::Hard(ConfigError::new(
            "masque handshake timeout must be non-negative",
        )));
    }
    let out = MasqueOpts {
        server: f.req_string("server")?,
        port: f.req_u16("port")?,
        private_key: f.req_string("private-key")?,
        public_key: f.req_string("public-key")?,
        ip: f.string("ip")?,
        ipv6: f.string("ipv6")?,
        uri: f.string("uri")?,
        sni: f.string("sni")?,
        mtu: f.u32("mtu")?,
        handshake_timeout: handshake_timeout as u64,
        skip_cert_verify: f.boolean("skip-cert-verify")?,
        network: match f.string("network")?.as_str() {
            "h2" => MasqueNetwork::H2,
            "h3-l4proxy" => MasqueNetwork::H3L4Proxy,
            _ => MasqueNetwork::H3,
        },
        congestion_controller: congestion_controller(f)?,
        cwnd: f.u32("cwnd")?,
        bbr_profile: bbr_profile(f)?,
        remote_dns_resolve: f.boolean("remote-dns-resolve")?,
        dns: f.strings("dns")?,
        ip_stack_congestion_controller: ip_stack(f)?,
    };
    // mihomo accepts this placeholder but pins the endpoint key instead of its name.
    f.string("name-cert-verify")?;
    Ok(out)
}
