use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use bytes::BytesMut;
use concord_netstack::wire::{
    IPV4_HEADER, IPV6_HEADER, PROTO_ICMP, PROTO_ICMPV6, PROTO_IPV6_FRAG, emit_ip, finish,
    pseudo_header, sum_bytes,
};
use gotatun::packet::Packet;

const ERROR_HEADER: usize = 8;
/// RFC 1812 §4.3.2.3 quotes as much as fits this.
const V4_ERROR_MAX: usize = 576;
/// RFC 4443 §2.4(c).
const V6_ERROR_MAX: usize = 1280;
const V4_MTU_MIN: usize = 68;
const HOP_BY_HOP: u8 = 0;
const ROUTING: u8 = 43;
const DESTINATION: u8 = 60;

/// Why a packet goes no further, in sing-tun's words (`icmp_error.go:12-19`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reason {
    NoRoute,
    AddressUnreachable,
    SourcePolicy,
    HopLimit,
    TooBig(usize),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Head {
    pub(crate) src: IpAddr,
    pub(crate) dst: IpAddr,
    /// The transport's; `None` where the packet does not tell it.
    pub(crate) protocol: Option<u8>,
}

struct Whole<'a> {
    head: Head,
    packet: &'a [u8],
    /// The transport's header and what follows it; `None` where the packet does not hold it.
    upper: Option<&'a [u8]>,
    later_fragment: bool,
}

fn whole(packet: &[u8]) -> Option<Whole<'_>> {
    match packet.first()? >> 4 {
        4 => {
            let header = packet.first_chunk::<IPV4_HEADER>()?;
            let start = usize::from(header[0] & 0x0f) * 4;
            let total = usize::from(u16::from_be_bytes([header[2], header[3]]));
            if start < IPV4_HEADER || total < start {
                return None;
            }
            let packet = packet.get(..total)?;
            let v4 = |at: usize| Some(Ipv4Addr::from(*packet.get(at..)?.first_chunk::<4>()?));
            Some(Whole {
                head: Head {
                    src: v4(12)?.into(),
                    dst: v4(16)?.into(),
                    protocol: Some(header[9]),
                },
                packet,
                upper: packet.get(start..),
                later_fragment: u16::from_be_bytes([header[6] & 0x1f, header[7]]) != 0,
            })
        }
        6 => {
            let header = packet.first_chunk::<IPV6_HEADER>()?;
            let total = IPV6_HEADER + usize::from(u16::from_be_bytes([header[4], header[5]]));
            let packet = packet.get(..total)?;
            let v6 = |at: usize| Some(Ipv6Addr::from(*packet.get(at..)?.first_chunk::<16>()?));
            let (protocol, upper) = transport(header[6], packet.get(IPV6_HEADER..)?).unzip();
            Some(Whole {
                head: Head {
                    src: v6(8)?.into(),
                    dst: v6(24)?.into(),
                    protocol,
                },
                packet,
                upper: upper.flatten(),
                later_fragment: false,
            })
        }
        _ => None,
    }
}

fn is_extension(next: u8) -> bool {
    matches!(next, HOP_BY_HOP | ROUTING | DESTINATION | PROTO_IPV6_FRAG)
}

fn transport(mut next: u8, mut body: &[u8]) -> Option<(u8, Option<&[u8]>)> {
    while is_extension(next) {
        let head = body.first_chunk::<8>()?;
        let len = if next == PROTO_IPV6_FRAG {
            if u16::from_be_bytes([head[2], head[3]]) >> 3 != 0 {
                return (!is_extension(head[0])).then_some((head[0], None));
            }
            head.len()
        } else {
            (usize::from(head[1]) + 1) * 8
        };
        next = head[0];
        body = body.get(len..)?;
    }
    Some((next, Some(body)))
}

/// `None` for what is no whole IP packet.
pub(crate) fn head(packet: &[u8]) -> Option<Head> {
    whole(packet).map(|whole| whole.head)
}

/// The ICMP error that tells the sender of `packet`, from the address of `own` of its IP
/// version or else from where it was going. `None` where none may be sent (RFC 1122 §3.2.2, RFC 4443 §2.4(e)).
pub(crate) fn error(packet: &[u8], reason: Reason, own: &[IpAddr]) -> Option<Packet> {
    let whole = whole(packet)?;
    let Head { src, dst, .. } = whole.head;
    if whole.later_fragment || src.is_unspecified() || src.is_multicast() {
        return None;
    }
    let to_many = dst.is_multicast() || dst == IpAddr::V4(Ipv4Addr::BROADCAST);
    if to_many && !(dst.is_ipv6() && matches!(reason, Reason::TooBig(_))) {
        return None;
    }
    let v4 = src.is_ipv4();
    let (protocol, header, limit) = if v4 {
        (PROTO_ICMP, IPV4_HEADER, V4_ERROR_MAX)
    } else {
        (PROTO_ICMPV6, IPV6_HEADER, V6_ERROR_MAX)
    };
    if whole.head.protocol == Some(protocol)
        && let Some(upper) = whole.upper
    {
        let kind = *upper.get(..ERROR_HEADER)?.first()?;
        let is_error = match v4 {
            true => matches!(kind, 3 | 4 | 5 | 11 | 12),
            false => kind < 128 || kind == 137,
        };
        if is_error {
            return None;
        }
    }
    let quote = whole.packet;
    let quote = quote.get(..quote.len().min(limit - header - ERROR_HEADER))?;
    let len = ERROR_HEADER + quote.len();
    let from = own.iter().find(|own| own.is_ipv4() == v4);
    let from = from.copied().unwrap_or(dst);

    let mut out = BytesMut::zeroed(header + len);
    emit_ip(&mut out, from, src, protocol, len)?;
    let icmp = out.get_mut(header..)?;
    let (kind, code) = kind(reason, v4);
    icmp.get_mut(..2)?.copy_from_slice(&[kind, code]);
    if let Reason::TooBig(mtu) = reason {
        let floor = if v4 { V4_MTU_MIN } else { V6_ERROR_MAX };
        let mtu = u32::try_from(mtu.max(floor)).unwrap_or(u32::MAX);
        let mtu = if v4 { mtu.min(u16::MAX.into()) } else { mtu };
        icmp.get_mut(4..8)?.copy_from_slice(&mtu.to_be_bytes());
    }
    icmp.get_mut(ERROR_HEADER..)?.copy_from_slice(quote);
    let pseudo = if v4 {
        0
    } else {
        pseudo_header(from, src, protocol, len)
    };
    let sum = finish(sum_bytes(pseudo, icmp));
    icmp.get_mut(2..4)?.copy_from_slice(&sum.to_be_bytes());
    Some(Packet::from_bytes(out))
}

fn kind(reason: Reason, v4: bool) -> (u8, u8) {
    match (reason, v4) {
        (Reason::NoRoute | Reason::AddressUnreachable, true) => (3, 1),
        (Reason::SourcePolicy, true) => (3, 13),
        (Reason::TooBig(_), true) => (3, 4),
        (Reason::HopLimit, true) => (11, 0),
        (Reason::NoRoute, false) => (1, 0),
        (Reason::AddressUnreachable, false) => (1, 3),
        (Reason::SourcePolicy, false) => (1, 5),
        (Reason::TooBig(_), false) => (2, 0),
        (Reason::HopLimit, false) => (3, 0),
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, reason = "unit tests")]
mod tests {
    use super::*;

    fn behind_an_extension(kind: u8) -> Vec<u8> {
        let mut packet = vec![0u8; IPV6_HEADER];
        packet[0] = 0x60;
        packet[5] = 16;
        packet[6] = DESTINATION;
        packet[7] = 64;
        packet[8] = 0xfd;
        packet[24] = 0xfd;
        packet[39] = 1;
        packet.extend([PROTO_ICMPV6, 0, 1, 4, 0, 0, 0, 0]);
        packet.extend([kind, 0, 0, 0, 0, 0, 0, 0]);
        packet
    }

    #[test]
    fn an_error_behind_an_extension_header_gets_no_error_back() {
        assert!(error(&behind_an_extension(1), Reason::NoRoute, &[]).is_none());
        assert!(error(&behind_an_extension(128), Reason::NoRoute, &[]).is_some());
    }
}
