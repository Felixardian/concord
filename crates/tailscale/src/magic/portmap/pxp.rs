//! The packets of NAT-PMP (RFC 6886) and PCP (RFC 6887), as far as mapping one UDP port takes.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub(super) const PORT: u16 = 5351;
pub(super) const ASK_ADDRESS: [u8; 2] = [PMP, PMP_ADDRESS];

const PMP: u8 = 0;
const PMP_ADDRESS: u8 = 0;
const PMP_MAP_UDP: u8 = 1;
const PCP: u8 = 2;
const PCP_ANNOUNCE: u8 = 0;
const PCP_MAP: u8 = 1;
const REPLY: u8 = 0x80;
const PCP_HEADER_BYTES: usize = 24;
const PCP_MAP_BYTES: usize = PCP_HEADER_BYTES + 36;
const UDP: u8 = 17;

/// Names a PCP mapping to the router when it is renewed or withdrawn.
pub(super) type Nonce = [u8; 12];

/// A code other than 0 is a refusal. The epoch is the seconds since the router lost its mappings.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Reply {
    PmpAddress {
        code: u16,
        epoch: u32,
        address: Ipv4Addr,
    },
    PmpMapped {
        code: u16,
        epoch: u32,
        port: u16,
        lifetime: u32,
    },
    PcpAnnounced {
        code: u8,
        epoch: u32,
    },
    PcpMapped {
        code: u8,
        epoch: u32,
        lifetime: u32,
        nonce: Nonce,
        external: SocketAddr,
    },
}

/// `external` is the port asked for, 0 for any. A lifetime of 0 withdraws the mapping.
pub(super) fn pmp_map(local: u16, external: u16, lifetime: u32) -> Vec<u8> {
    let mut packet = vec![PMP, PMP_MAP_UDP, 0, 0];
    packet.extend(local.to_be_bytes());
    packet.extend(external.to_be_bytes());
    packet.extend(lifetime.to_be_bytes());
    packet
}

pub(super) fn pcp_announce(own: Ipv4Addr) -> Vec<u8> {
    pcp_header(PCP_ANNOUNCE, own, 0)
}

/// As [`pmp_map`]. The address is unspecified, of the family that is wanted or held.
pub(super) fn pcp_map(
    own: Ipv4Addr,
    local: u16,
    external: SocketAddr,
    lifetime: u32,
    nonce: &Nonce,
) -> Vec<u8> {
    let mut packet = pcp_header(PCP_MAP, own, lifetime);
    packet.extend(nonce);
    packet.extend([UDP, 0, 0, 0]);
    packet.extend(local.to_be_bytes());
    packet.extend(external.port().to_be_bytes());
    let address = match external.ip() {
        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        IpAddr::V6(v6) => v6,
    };
    packet.extend(address.octets());
    packet
}

fn pcp_header(operation: u8, own: Ipv4Addr, lifetime: u32) -> Vec<u8> {
    let mut packet = vec![PCP, operation, 0, 0];
    packet.extend(lifetime.to_be_bytes());
    packet.extend(own.to_ipv6_mapped().octets());
    packet
}

pub(super) fn parse(packet: &[u8]) -> Option<Reply> {
    let [version, operation, high, low, ..] = *packet else {
        return None;
    };
    let word = |at| Some(u32::from_be_bytes(*packet.get(at..)?.first_chunk()?));
    let half = |at| Some(u16::from_be_bytes(*packet.get(at..)?.first_chunk()?));
    let operation = operation.checked_sub(REPLY)?;
    match (version, operation) {
        (PMP, PMP_ADDRESS) if packet.len() == 12 => Some(Reply::PmpAddress {
            code: u16::from_be_bytes([high, low]),
            epoch: word(4)?,
            address: Ipv4Addr::from(word(8)?),
        }),
        (PMP, PMP_MAP_UDP) if packet.len() == 16 => Some(Reply::PmpMapped {
            code: u16::from_be_bytes([high, low]),
            epoch: word(4)?,
            port: half(10)?,
            lifetime: word(12)?,
        }),
        (PCP, PCP_ANNOUNCE) if packet.len() >= PCP_HEADER_BYTES => Some(Reply::PcpAnnounced {
            code: low,
            epoch: word(8)?,
        }),
        (PCP, PCP_MAP) if packet.len() >= PCP_MAP_BYTES => {
            let address = Ipv6Addr::from(*packet.get(44..)?.first_chunk::<16>()?);
            Some(Reply::PcpMapped {
                code: low,
                epoch: word(8)?,
                lifetime: word(4)?,
                nonce: *packet.get(PCP_HEADER_BYTES..)?.first_chunk()?,
                external: SocketAddr::new(IpAddr::V6(address).to_canonical(), half(42)?),
            })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(text: &str) -> Vec<u8> {
        hex::decode(text.replace(' ', "")).unwrap()
    }

    #[test]
    fn requests_are_gos() {
        let gos: serde_json::Value =
            serde_json::from_str(include_str!("../../../testdata/port-mapping.json")).unwrap();
        let own = Ipv4Addr::new(192, 168, 1, 7);
        let nonce = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let any = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));
        for (name, ours) in [
            ("pmp_address", ASK_ADDRESS.to_vec()),
            ("pmp_map", pmp_map(41641, 0, 7200)),
            ("pmp_renew", pmp_map(41641, 1234, 7200)),
            ("pmp_withdraw", pmp_map(41641, 1234, 0)),
            ("pcp_announce", pcp_announce(own)),
            ("pcp_map", pcp_map(own, 41641, any, 7200, &nonce)),
            ("pcp_withdraw", pcp_map(own, 41641, any, 0, &nonce)),
        ] {
            assert_eq!(gos[name], hex::encode(ours), "{name}");
        }
    }

    #[test]
    fn replies_are_read_and_others_are_not() {
        let address = parse(&bytes("0080 0000 0000000a cb007109"));
        let expected = Reply::PmpAddress {
            code: 0,
            epoch: 10,
            address: Ipv4Addr::new(203, 0, 113, 9),
        };
        assert_eq!(address, Some(expected));
        let mapped = parse(&bytes("0081 0002 0000000a a2a9 04d2 00001c20"));
        let expected = Reply::PmpMapped {
            code: 2,
            epoch: 10,
            port: 1234,
            lifetime: 7200,
        };
        assert_eq!(mapped, Some(expected));
        let announced = parse(&bytes(&format!(
            "0280 000c 00000000 00000009 {}",
            "00".repeat(12)
        )));
        assert_eq!(announced, Some(Reply::PcpAnnounced { code: 12, epoch: 9 }));
        let mapped = format!(
            "0281 0000 00000e10 00000009 {} 0102030405060708090a0b0c 11000000 a2a9 04d2 \
             00000000000000000000ffffcb007109",
            "00".repeat(12)
        );
        let expected = Reply::PcpMapped {
            code: 0,
            epoch: 9,
            lifetime: 3600,
            nonce: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12],
            external: "203.0.113.9:1234".parse().unwrap(),
        };
        assert_eq!(parse(&bytes(&mapped)), Some(expected));
        assert_eq!(parse(&bytes(&mapped)[..59]), None);
        for other in [
            "",
            "00",
            "0000",
            "0001 0000 a2a9 0000 00001c20",
            "0380 0000 00000000",
        ] {
            assert_eq!(parse(&bytes(other)), None, "{other}");
        }
    }
}
