use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use concord_common::Address;
use concord_config::proxy::{WgPeer, WireGuardOpts};
use ipnetwork::{IpNetwork, Ipv4Network, Ipv6Network};

use super::amnezia::Settings;
use crate::ctx::BuildError;
use crate::stack::remote_dns::{DnsServer, dns_servers};
use crate::stack::{Congestion, options};

const DEFAULT_MTU: usize = 1408;

pub(super) struct PeerConfig {
    pub(super) server: String,
    pub(super) port: u16,
    pub(super) public_key: [u8; 32],
    pub(super) preshared_key: Option<[u8; 32]>,
    pub(super) reserved: [u8; 3],
    pub(super) allowed_ips: Vec<IpNetwork>,
}

impl PeerConfig {
    pub(super) fn address(&self) -> Address {
        Address::new(&self.server, self.port)
    }
}

pub(super) struct WgConfig {
    pub(super) private_key: [u8; 32],
    pub(super) addrs: Vec<IpNetwork>,
    pub(super) mtu: usize,
    pub(super) keepalive: Option<u16>,
    pub(super) peers: Vec<PeerConfig>,
    pub(super) congestion: Congestion,
    pub(super) remote_dns: Vec<DnsServer>,
    pub(super) refresh: Option<Duration>,
    pub(super) amnezia: Option<Arc<Settings>>,
    pub(super) tcp_buffers: Option<crate::stack::TcpBufferCeilings>,
}

fn key(text: &str, what: &str) -> Result<[u8; 32], BuildError> {
    let bytes = STANDARD
        .decode(text.trim())
        .map_err(|err| BuildError::invalid(format!("decode {what}: {err}")))?;
    <[u8; 32]>::try_from(bytes.as_slice())
        .map_err(|_| BuildError::unavailable(format!("decode {what}: key must be 32 bytes")))
}

fn network(text: &str, default_prefix: u8) -> Result<IpNetwork, BuildError> {
    let with_prefix = if text.contains('/') {
        text.to_string()
    } else {
        format!("{text}/{default_prefix}")
    };
    IpNetwork::from_str(&with_prefix)
        .map_err(|err| BuildError::unavailable(format!("parse {text:?}: {err}")))
}

fn host_prefix(text: &str) -> u8 {
    if text.contains(':') { 128 } else { 32 }
}

fn all_ips(addrs: &[IpNetwork]) -> Vec<IpNetwork> {
    let mut out = Vec::new();
    if addrs.iter().any(IpNetwork::is_ipv4) {
        out.extend(Ipv4Network::new(Ipv4Addr::UNSPECIFIED, 0).map(IpNetwork::V4));
    }
    if addrs.iter().any(IpNetwork::is_ipv6) {
        out.extend(Ipv6Network::new(Ipv6Addr::UNSPECIFIED, 0).map(IpNetwork::V6));
    }
    out
}

fn peer(index: usize, raw: &WgPeer, addrs: &[IpNetwork]) -> Result<PeerConfig, BuildError> {
    let public_key = key(&raw.public_key, &format!("public key for peer {index}"))?;
    let preshared_key = if raw.pre_shared_key.is_empty() {
        None
    } else {
        Some(key(
            &raw.pre_shared_key,
            &format!("pre shared key for peer {index}"),
        )?)
    };
    let reserved = match raw.reserved.as_slice() {
        [] => [0; 3],
        [a, b, c] => [*a, *b, *c],
        other => {
            return Err(BuildError::invalid(format!(
                "invalid reserved value for peer {index}, required 3 bytes, got {}",
                other.len()
            )));
        }
    };
    let allowed_ips = if raw.allowed_ips.is_empty() {
        all_ips(addrs)
    } else {
        raw.allowed_ips
            .iter()
            .map(|text| network(text, host_prefix(text)))
            .collect::<Result<_, _>>()?
    };
    Ok(PeerConfig {
        server: raw.server.clone(),
        port: raw.port,
        public_key,
        preshared_key,
        reserved,
        allowed_ips,
    })
}

pub(super) fn parse(
    opts: &WireGuardOpts,
    tcp_buffers: Option<crate::stack::TcpBufferCeilings>,
) -> Result<WgConfig, BuildError> {
    let amnezia = match &opts.amnezia {
        Some(amnezia) => Settings::parse(amnezia)?.map(Arc::new),
        None => None,
    };
    let mut addrs = Vec::new();
    if !opts.ip.is_empty() {
        addrs.push(
            network(&opts.ip, 32)
                .map_err(|err| BuildError::invalid(format!("ip address parse error: {err}")))?,
        );
    }
    if !opts.ipv6.is_empty() {
        addrs.push(
            network(&opts.ipv6, 128)
                .map_err(|err| BuildError::invalid(format!("ipv6 address parse error: {err}")))?,
        );
    }
    if addrs.is_empty() {
        return Err(BuildError::invalid("missing local address"));
    }
    let peers = opts
        .peers
        .iter()
        .enumerate()
        .map(|(index, raw)| peer(index, raw, &addrs))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(WgConfig {
        tcp_buffers,
        private_key: key(&opts.private_key, "private key")?,
        addrs,
        mtu: options::mtu(opts.mtu, DEFAULT_MTU),
        keepalive: Some(opts.persistent_keepalive).filter(|secs| *secs != 0),
        peers,
        congestion: options::congestion(&opts.ip_stack_congestion_controller)?,
        remote_dns: dns_servers(opts.remote_dns_resolve, &opts.dns)?,
        refresh: (opts.refresh_server_ip_interval != 0)
            .then(|| Duration::from_secs(u64::from(opts.refresh_server_ip_interval))),
        amnezia,
    })
}

#[cfg(test)]
mod tests {
    use concord_config::proxy::AmneziaWgOpts;

    use super::*;

    const KEY: &str = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";

    fn opts() -> WireGuardOpts {
        WireGuardOpts {
            ip: "10.0.0.2".into(),
            private_key: KEY.into(),
            peers: vec![WgPeer {
                server: "198.51.100.1".into(),
                port: 51820,
                public_key: KEY.into(),
                ..WgPeer::default()
            }],
            ..WireGuardOpts::default()
        }
    }

    #[test]
    fn a_bare_address_is_a_host_route_and_allowed_ips_default_to_everything() {
        let config = parse(&opts(), None).unwrap();
        assert_eq!(
            config.addrs,
            vec![IpNetwork::from_str("10.0.0.2/32").unwrap()]
        );
        assert_eq!(config.mtu, 1408);
        let peer = config.peers.first().unwrap();
        assert_eq!(
            peer.allowed_ips,
            vec![IpNetwork::from_str("0.0.0.0/0").unwrap()]
        );
    }

    #[test]
    fn reserved_must_be_three_bytes() {
        let mut bad = opts();
        bad.peers[0].reserved = vec![1, 2];
        assert!(parse(&bad, None).is_err());
        let mut good = opts();
        good.peers[0].reserved = vec![1, 2, 3];
        assert_eq!(parse(&good, None).unwrap().peers[0].reserved, [1, 2, 3]);
    }

    #[test]
    fn keys_are_checked() {
        let mut bad = opts();
        bad.private_key = "nope".into();
        assert!(parse(&bad, None).is_err());
        let mut short = opts();
        short.peers[0].public_key = "AAAA".into();
        assert!(parse(&short, None).is_err());
    }

    #[test]
    fn a_missing_local_address_is_an_error() {
        let mut bad = opts();
        bad.ip.clear();
        assert!(parse(&bad, None).is_err());
    }

    #[test]
    fn amnezia_options_that_leave_the_wire_unchanged_build_a_plain_tunnel() {
        let mut plain = opts();
        plain.amnezia = Some(Default::default());
        assert!(parse(&plain, None).unwrap().amnezia.is_none());
        let mut junk = opts();
        junk.amnezia = Some(AmneziaWgOpts {
            jc: 3,
            jmin: 40,
            jmax: 70,
            ..AmneziaWgOpts::default()
        });
        assert!(parse(&junk, None).unwrap().amnezia.is_some());
    }
}
