use super::super::types::{MasqueNetwork, MasqueOpts};
use super::{Fail, R};
use crate::congestion::{bbr_profile, congestion_controller};
use crate::error::ConfigError;
use crate::lenient::Fields;

pub(super) fn parse(f: &mut Fields<'_>) -> R<MasqueOpts> {
    let handshake_timeout = f.i64("handshake-timeout")?;
    if handshake_timeout < 0 {
        return Err(Fail::Hard(ConfigError::new(
            "masque handshake timeout must be non-negative",
        )));
    }
    let mut out = MasqueOpts {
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
        ..MasqueOpts::default()
    };
    // mihomo accepts this placeholder but pins the endpoint key instead of its name.
    f.string("name-cert-verify")?;
    if let Some(mut stack) = f.sub("ip-stack")? {
        out.ip_stack_congestion_controller = stack.string("congestion-controller")?;
    }
    Ok(out)
}
