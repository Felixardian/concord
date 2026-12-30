//! The headers of one IP packet, trusting no length or offset in it.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const UNKNOWN: u8 = 0;
pub(crate) const ICMPV4: u8 = 1;
const IGMP: u8 = 2;
pub(crate) const TCP: u8 = 6;
pub(crate) const UDP: u8 = 17;
const IPV6_FRAGMENT: u8 = 44;
pub(crate) const ICMPV6: u8 = 58;
pub(crate) const TSMP: u8 = 99;
pub(crate) const SCTP: u8 = 132;
const RESERVED: u8 = 255;

const IPV4_HEADER: usize = 20;
const IPV6_HEADER: usize = 40;
const ICMP_HEADER: usize = 4;
const IGMP_HEADER: usize = 8;
const TCP_HEADER: usize = 20;
const UDP_HEADER: usize = 8;
const SCTP_HEADER: usize = 12;
const TSMP_MIN: usize = 7;

/// In blocks of 8 bytes: a later fragment starting below this could rewrite the transport header
/// its first fragment was judged by (RFC 1858).
const MIN_LATER_FRAGMENT: u16 = (60 + 20) / 8;

const SYN: u8 = 0x02;
const ACK: u8 = 0x10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fragment {
    Whole,
    First,
    Later,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Parsed<'a> {
    pub(crate) src: IpAddr,
    pub(crate) dst: IpAddr,
    /// A later fragment's is only what its IP header claims.
    pub(crate) protocol: u8,
    pub(crate) fragment: Fragment,
    /// Zero without ports, and in a later fragment.
    pub(crate) src_port: u16,
    pub(crate) dst_port: u16,
    /// Cut to the length its header states.
    pub(crate) packet: &'a [u8],
    pub(crate) transport_offset: usize,
}

impl<'a> Parsed<'a> {
    pub(crate) fn parse(packet: &'a [u8]) -> Result<Self, &'static str> {
        if packet.len() < IPV4_HEADER {
            return Err("too short");
        }
        let parsed = match packet.first().map(|byte| byte >> 4) {
            Some(4) => Self::v4(packet)?,
            Some(6) => Self::v6(packet)?,
            _ => return Err("not an IP packet"),
        };
        parsed.with_transport()
    }

    fn v4(buffer: &'a [u8]) -> Result<Self, &'static str> {
        let header = buffer.first_chunk::<IPV4_HEADER>().ok_or("too short")?;
        let total = usize::from(u16::from_be_bytes([header[2], header[3]]));
        let packet = buffer.get(..total).ok_or("cut short")?;
        let transport_offset = usize::from(header[0] & 0x0f) * 4;
        if transport_offset < IPV4_HEADER || transport_offset > total {
            return Err("bad header length");
        }
        let field = u16::from_be_bytes([header[6], header[7]]);
        Ok(Self {
            src: Ipv4Addr::new(header[12], header[13], header[14], header[15]).into(),
            dst: Ipv4Addr::new(header[16], header[17], header[18], header[19]).into(),
            protocol: header[9],
            fragment: fragment(field & 0x1fff, field & 0x2000 != 0)?,
            src_port: 0,
            dst_port: 0,
            packet,
            transport_offset,
        })
    }

    fn v6(buffer: &'a [u8]) -> Result<Self, &'static str> {
        let header = buffer.first_chunk::<IPV6_HEADER>().ok_or("too short")?;
        let total = IPV6_HEADER + usize::from(u16::from_be_bytes([header[4], header[5]]));
        let packet = buffer.get(..total).ok_or("cut short")?;
        let (mut src, mut dst) = ([0; 16], [0; 16]);
        src.copy_from_slice(&header[8..24]);
        dst.copy_from_slice(&header[24..40]);
        let mut parsed = Self {
            src: Ipv6Addr::from(src).into(),
            dst: Ipv6Addr::from(dst).into(),
            protocol: header[6],
            fragment: Fragment::Whole,
            src_port: 0,
            dst_port: 0,
            packet,
            transport_offset: IPV6_HEADER,
        };
        // The one extension header read; any other counts as the packet's protocol.
        if parsed.protocol == IPV6_FRAGMENT {
            let &[next, _, high, low, _, _, _, _] = parsed
                .transport()
                .first_chunk::<8>()
                .ok_or("fragment header cut short")?;
            let field = u16::from_be_bytes([high, low]);
            parsed.protocol = next;
            parsed.fragment = fragment(field >> 3, field & 1 != 0)?;
            parsed.transport_offset += 8;
        }
        Ok(parsed)
    }

    fn with_transport(mut self) -> Result<Self, &'static str> {
        if self.fragment == Fragment::Later {
            return Ok(self);
        }
        let v4 = self.src.is_ipv4();
        let needed = match self.protocol {
            UNKNOWN | RESERVED => return Err("unknown protocol"),
            ICMPV4 if v4 => ICMP_HEADER,
            ICMPV6 if !v4 => ICMP_HEADER,
            IGMP if v4 => IGMP_HEADER,
            TCP => TCP_HEADER,
            UDP => UDP_HEADER,
            SCTP => SCTP_HEADER,
            TSMP if v4 && self.fragment == Fragment::First => return Err("fragmented TSMP"),
            TSMP => TSMP_MIN,
            _ => 0,
        };
        let transport = self.transport();
        if transport.len() < needed {
            return Err("transport header cut short");
        }
        if matches!(self.protocol, TCP | UDP | SCTP)
            && let &[s0, s1, d0, d1, ..] = transport
        {
            self.src_port = u16::from_be_bytes([s0, s1]);
            self.dst_port = u16::from_be_bytes([d0, d1]);
        }
        Ok(self)
    }

    pub(crate) fn transport(&self) -> &'a [u8] {
        self.packet.get(self.transport_offset..).unwrap_or_default()
    }

    pub(crate) fn tcp_flags(&self) -> Option<u8> {
        if self.protocol != TCP || self.fragment == Fragment::Later {
            return None;
        }
        self.transport().get(13).copied()
    }

    pub(crate) fn is_tcp_syn(&self) -> bool {
        self.tcp_flags()
            .is_some_and(|flags| flags & (SYN | ACK) == SYN)
    }

    /// Type and code of an ICMP message of the packet's own family, if its 8 bytes are there.
    pub(crate) fn icmp(&self) -> Option<(u8, u8)> {
        let own = if self.src.is_ipv4() { ICMPV4 } else { ICMPV6 };
        if self.protocol != own || self.fragment == Fragment::Later {
            return None;
        }
        let &[kind, code, ..] = self.transport().first_chunk::<8>()?;
        Some((kind, code))
    }

    pub(crate) fn is_icmp_answer(&self) -> bool {
        let Some((kind, code)) = self.icmp() else {
            return false;
        };
        if self.src.is_ipv4() {
            // 18 is not ICMPv4's parameter problem (12); it is what Go takes for one.
            matches!((kind, code), (0, 0) | (3 | 11 | 18, _))
        } else {
            matches!((kind, code), (129, 0) | (1..=4, _))
        }
    }
}

fn fragment(offset: u16, more: bool) -> Result<Fragment, &'static str> {
    match offset {
        0 if more => Ok(Fragment::First),
        0 => Ok(Fragment::Whole),
        MIN_LATER_FRAGMENT.. => Ok(Fragment::Later),
        _ => Err("fragment over the transport header"),
    }
}

#[cfg(test)]
pub(super) mod tests {
    use std::net::SocketAddr;

    use super::*;

    pub(crate) fn ip(src: &str, dst: &str, protocol: u8, payload: &[u8]) -> Vec<u8> {
        let length = u16::try_from(payload.len()).unwrap();
        let mut packet;
        match (src.parse().unwrap(), dst.parse().unwrap()) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => {
                packet = vec![0x45, 0];
                packet.extend((20 + length).to_be_bytes());
                packet.extend([0, 0, 0, 0, 64, protocol, 0, 0]);
                packet.extend(src.octets());
                packet.extend(dst.octets());
            }
            (IpAddr::V6(src), IpAddr::V6(dst)) => {
                packet = vec![0x60, 0, 0, 0];
                packet.extend(length.to_be_bytes());
                packet.extend([protocol, 64]);
                packet.extend(src.octets());
                packet.extend(dst.octets());
            }
            _ => panic!("two families"),
        }
        packet.extend(payload);
        packet
    }

    /// `src` and `dst` carry ports.
    pub(crate) fn ported(src: &str, dst: &str, protocol: u8, header: usize) -> Vec<u8> {
        let src: SocketAddr = src.parse().unwrap();
        let dst: SocketAddr = dst.parse().unwrap();
        let mut payload = vec![0; header];
        payload[..2].copy_from_slice(&src.port().to_be_bytes());
        payload[2..4].copy_from_slice(&dst.port().to_be_bytes());
        ip(
            &src.ip().to_string(),
            &dst.ip().to_string(),
            protocol,
            &payload,
        )
    }

    pub(crate) fn udp(src: &str, dst: &str) -> Vec<u8> {
        ported(src, dst, UDP, UDP_HEADER)
    }

    pub(crate) fn tcp(src: &str, dst: &str, flags: u8) -> Vec<u8> {
        let mut packet = ported(src, dst, TCP, TCP_HEADER);
        let at = packet.len() - TCP_HEADER + 13;
        packet[at] = flags;
        packet
    }

    /// Sets the fragment field of an IPv4 packet; `offset` is in blocks of 8 bytes.
    pub(crate) fn fragmented(mut packet: Vec<u8>, offset: u16, more: bool) -> Vec<u8> {
        let field = offset | if more { 0x2000 } else { 0 };
        packet[6..8].copy_from_slice(&field.to_be_bytes());
        packet
    }

    #[test]
    fn addresses_ports_and_flags_of_both_families_are_read() {
        let packet = udp("100.64.0.2:5000", "100.64.0.1:53");
        let parsed = Parsed::parse(&packet).unwrap();
        assert_eq!(parsed.protocol, UDP);
        assert_eq!(parsed.src, "100.64.0.2".parse::<IpAddr>().unwrap());
        assert_eq!((parsed.src_port, parsed.dst_port), (5000, 53));
        assert_eq!(parsed.transport_offset, 20);

        let packet = tcp("[fd7a::2]:40000", "[fd7a::1]:443", SYN);
        let parsed = Parsed::parse(&packet).unwrap();
        assert_eq!(parsed.dst, "fd7a::1".parse::<IpAddr>().unwrap());
        assert_eq!(parsed.dst_port, 443);
        assert!(parsed.is_tcp_syn());
    }

    #[test]
    fn lengths_that_do_not_fit_are_refused() {
        let whole = udp("100.64.0.2:5000", "100.64.0.1:53");
        assert!(Parsed::parse(&whole[..whole.len() - 1]).is_err());
        for header_length in [0x44, 0x4f] {
            let mut packet = whole.clone();
            packet[0] = header_length;
            assert!(Parsed::parse(&packet).is_err());
        }
        let mut packet = udp("[fd7a::2]:5000", "[fd7a::1]:53");
        packet[5] += 1;
        assert!(Parsed::parse(&packet).is_err());
    }

    #[test]
    fn bytes_past_the_stated_length_are_not_read() {
        let mut packet = udp("100.64.0.2:5000", "100.64.0.1:53");
        packet.extend([0; 12]);
        assert_eq!(Parsed::parse(&packet).unwrap().packet.len(), 28);
        packet[3] = 24;
        assert!(Parsed::parse(&packet).is_err());
    }

    #[test]
    fn a_first_fragment_holds_its_transport_header() {
        let short = ip("100.64.0.2", "100.64.0.1", TCP, &[0; 8]);
        assert!(Parsed::parse(&fragmented(short, 0, true)).is_err());
    }

    #[test]
    fn the_ipv6_fragment_header_is_stepped_over() {
        let mut payload = vec![UDP, 0, 0, 1, 0, 0, 0, 7];
        payload.extend([0x13, 0x88, 0, 53, 0, 8, 0, 0]);
        let first = ip("fd7a::2", "fd7a::1", IPV6_FRAGMENT, &payload);
        let parsed = Parsed::parse(&first).unwrap();
        assert_eq!(parsed.fragment, Fragment::First);
        assert_eq!((parsed.protocol, parsed.dst_port), (UDP, 53));

        for (blocks, ok) in [(9u16, false), (10, true)] {
            payload[2..4].copy_from_slice(&(blocks << 3).to_be_bytes());
            let later = ip("fd7a::2", "fd7a::1", IPV6_FRAGMENT, &payload);
            assert_eq!(Parsed::parse(&later).is_ok(), ok);
        }
    }
}
