//! Go's peer address translation (`net/tstun/wrap.go`): a peer may know this node by another
//! address than the node's own.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::packet::{Fragment, ICMPV6, Parsed, TCP, UDP};
use crate::types::{Own, Peer};

/// This node's own addresses. What each peer knows them as is in its [`Peer`].
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Masquerade {
    v4: Option<Ipv4Addr>,
    v6: Option<Ipv6Addr>,
}

#[derive(Clone, Copy)]
enum End {
    Source,
    Destination,
}

impl Masquerade {
    pub(crate) fn new(own: &Own) -> Self {
        Self {
            v4: own.addrs.iter().find_map(|addr| match addr {
                IpAddr::V4(addr) => Some(*addr),
                IpAddr::V6(_) => None,
            }),
            v6: own.addrs.iter().find_map(|addr| match addr {
                IpAddr::V6(addr) => Some(*addr),
                IpAddr::V4(_) => None,
            }),
        }
    }

    /// For a packet to `peer` that the filter has passed: its flows are under the node's own
    /// address.
    pub(crate) fn outbound(&self, peer: &Peer, packet: &mut [u8]) {
        for (own, known_as) in self.pairs(peer) {
            translate(packet, End::Source, own, known_as);
        }
    }

    /// For a packet from `peer`, before the filter.
    pub(crate) fn inbound(&self, peer: &Peer, packet: &mut [u8]) {
        for (own, known_as) in self.pairs(peer) {
            translate(packet, End::Destination, known_as, own);
        }
    }

    /// Each of the node's addresses with what `peer` knows it as, where that is set.
    fn pairs(&self, peer: &Peer) -> impl Iterator<Item = (IpAddr, IpAddr)> {
        let v4 = self.v4.zip(peer.masquerade_v4);
        let v6 = self.v6.zip(peer.masquerade_v6);
        let v4 = v4.map(|(own, known_as)| (own.into(), known_as.into()));
        let v6 = v6.map(|(own, known_as)| (own.into(), known_as.into()));
        v4.into_iter().chain(v6)
    }
}

/// Rewrites the address at `end` to `to` where it is `from`, of the same family.
fn translate(packet: &mut [u8], end: End, from: IpAddr, to: IpAddr) {
    let Ok(parsed) = Parsed::parse(packet) else {
        return;
    };
    let held = match end {
        End::Source => parsed.src,
        End::Destination => parsed.dst,
    };
    if held != from {
        return;
    }
    let protocol = parsed.protocol;
    let later = parsed.fragment == Fragment::Later;
    let (start, len) = (parsed.transport_offset, parsed.packet.len());
    let Some((ip, transport)) = packet
        .get_mut(..len)
        .and_then(|packet| packet.split_at_mut_checked(start))
    else {
        return;
    };
    match (from, to) {
        (IpAddr::V4(from), IpAddr::V4(to)) => {
            let at = match end {
                End::Source => 12..16,
                End::Destination => 16..20,
            };
            let Some(address) = ip.get_mut(at) else {
                return;
            };
            address.copy_from_slice(&to.octets());
            if let Some(header) = ip.get_mut(10..).and_then(<[u8]>::first_chunk_mut) {
                adjust(header, &from.octets(), &to.octets());
            }
            if !later {
                adjust_transport(transport, protocol, false, &from.octets(), &to.octets());
            }
        }
        (IpAddr::V6(from), IpAddr::V6(to)) => {
            let at = match end {
                End::Source => 8..24,
                End::Destination => 24..40,
            };
            let Some(address) = ip.get_mut(at) else {
                return;
            };
            address.copy_from_slice(&to.octets());
            if !later {
                adjust_transport(transport, protocol, true, &from.octets(), &to.octets());
            }
        }
        _ => {}
    }
}

/// The checksums that cover the addresses; ICMPv4's and other protocols' are left alone.
fn adjust_transport(transport: &mut [u8], protocol: u8, v6: bool, from: &[u8], to: &[u8]) {
    let at = match protocol {
        TCP => 16,
        UDP => 6,
        ICMPV6 if v6 => 2,
        _ => return,
    };
    let Some(field) = transport.get_mut(at..).and_then(<[u8]>::first_chunk_mut) else {
        return;
    };
    // In UDP zero says there is none, both as found and as written.
    if protocol == UDP && *field == [0; 2] {
        return;
    }
    adjust(field, from, to);
    if protocol == UDP && *field == [0; 2] {
        *field = [0xff; 2];
    }
}

/// RFC 1624, equation 3, for `old` replaced by `new`, both of the same even length.
fn adjust(field: &mut [u8; 2], old: &[u8], new: &[u8]) {
    let words = old.as_chunks::<2>().0.iter().zip(new.as_chunks::<2>().0);
    let mut sum = words.fold(u32::from(!u16::from_be_bytes(*field)), |sum, (old, new)| {
        sum + u32::from(!u16::from_be_bytes(*old)) + u32::from(u16::from_be_bytes(*new))
    });
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    *field = (!(sum as u16)).to_be_bytes();
}

#[cfg(test)]
mod tests {
    use ts_keys::NodePublicKey;

    use super::super::packet::tests::{fragmented, ip};
    use super::super::segment::tests::{assert_checksums, seal};
    use super::*;
    use crate::types::NodeId;

    const V4: [&str; 3] = ["100.64.0.1", "100.64.0.2", "100.99.0.1"];
    const V6: [&str; 3] = ["fd7a::1", "fd7a::2", "fd7a::99"];

    fn table() -> Masquerade {
        Masquerade::new(&Own {
            addrs: vec![V4[0].parse().unwrap(), V6[0].parse().unwrap()],
            local: Vec::new(),
        })
    }

    fn peer(masquerade: bool) -> Peer {
        Peer {
            id: NodeId(2),
            stable_id: "".into(),
            key: NodePublicKey::default(),
            disco: None,
            addrs: Vec::new(),
            routes: Vec::new(),
            endpoints: Vec::new(),
            home_relay: Some(1),
            masquerade_v4: masquerade.then(|| V4[2].parse().unwrap()),
            masquerade_v6: masquerade.then(|| V6[2].parse().unwrap()),
            jailed: false,
            wireguard_only: false,
            owner: false,
        }
    }

    fn body(protocol: u8) -> Vec<u8> {
        let mut body = vec![0x13, 0x88, 0, 53, 0, 12, 0, 0, 1, 2, 3, 4];
        match protocol {
            TCP => {
                body.resize(24, 7);
                body[12] = 0x50;
                body[16..18].fill(0);
            }
            UDP => {}
            _ => body[2..4].fill(0),
        }
        body
    }

    fn sealed(src: &str, dst: &str, protocol: u8, body: &[u8]) -> Vec<u8> {
        let mut packet = ip(src, dst, protocol, body);
        seal(&mut packet);
        packet
    }

    #[test]
    fn a_peer_sees_its_own_name_for_the_node_and_answers_to_it() {
        let (table, peer) = (table(), peer(true));
        for ([own, other, known_as], icmp) in [(V4, 1), (V6, ICMPV6)] {
            for protocol in [TCP, UDP, icmp] {
                let body = body(protocol);
                let mut packet = sealed(own, other, protocol, &body);
                table.outbound(&peer, &mut packet);
                assert_checksums(&packet);
                assert_eq!(packet, sealed(known_as, other, protocol, &body));

                let mut reply = sealed(other, known_as, protocol, &body);
                table.inbound(&peer, &mut reply);
                assert_checksums(&reply);
                assert_eq!(reply, sealed(other, own, protocol, &body));
            }
        }
    }

    #[test]
    fn other_addresses_and_other_peers_are_left_alone() {
        let table = table();
        let body = body(UDP);
        for [own, other, known_as] in [V4, V6] {
            // Forwarded for a subnet, not the node's own.
            let forwarded = sealed(other, own, UDP, &body);
            let mut packet = forwarded.clone();
            table.outbound(&peer(true), &mut packet);
            assert_eq!(packet, forwarded);

            let direct = sealed(other, own, UDP, &body);
            let mut packet = direct.clone();
            table.inbound(&peer(true), &mut packet);
            assert_eq!(packet, direct);

            let out = sealed(own, other, UDP, &body);
            let back = sealed(other, known_as, UDP, &body);
            let (mut a, mut b) = (out.clone(), back.clone());
            table.outbound(&peer(false), &mut a);
            table.inbound(&peer(false), &mut b);
            assert_eq!((a, b), (out, back));
        }
    }

    #[test]
    fn a_datagram_without_a_checksum_keeps_none() {
        let (table, peer) = (table(), peer(true));
        for [own, other, _] in [V4, V6] {
            let mut packet = sealed(own, other, UDP, &body(UDP));
            let at = packet.len() - body(UDP).len() + 6;
            packet[at..at + 2].fill(0);
            table.outbound(&peer, &mut packet);
            assert_eq!(packet[at..at + 2], [0, 0]);
        }
    }

    #[test]
    fn a_udp_checksum_that_comes_to_zero_is_written_as_ones() {
        let (table, peer) = (table(), peer(true));
        let [own, other, known_as] = V4;
        let mut body = body(UDP);
        body[8..10].fill(0);
        // Adding a checksum to what it covers brings the sum to all ones.
        let checksum = sealed(known_as, other, UDP, &body)[26..28].to_vec();
        body[8..10].copy_from_slice(&checksum);
        let mut packet = sealed(own, other, UDP, &body);
        table.outbound(&peer, &mut packet);
        assert_eq!(packet[26..28], [0xff, 0xff]);
        assert_checksums(&packet);
    }

    #[test]
    fn a_first_fragment_is_translated_whole_and_a_later_one_in_its_ip_header() {
        let (table, peer) = (table(), peer(true));
        let [own, other, known_as] = V4;
        let body = body(UDP);
        // The checksum of a first fragment covers the whole datagram, here the same as its own.
        let mut first = fragmented(sealed(own, other, UDP, &body), 0, true);
        seal_header(&mut first);
        table.outbound(&peer, &mut first);
        assert_checksums(&first);
        assert_eq!(first[26..28], sealed(known_as, other, UDP, &body)[26..28]);

        let mut later = fragmented(ip(own, other, UDP, &body), 10, false);
        seal_header(&mut later);
        table.outbound(&peer, &mut later);
        let mut expected = fragmented(ip(known_as, other, UDP, &body), 10, false);
        seal_header(&mut expected);
        assert_eq!(later, expected);
    }

    #[test]
    fn the_ipv6_fragment_header_is_stepped_over() {
        let (table, peer) = (table(), peer(true));
        let [own, other, known_as] = V6;
        let fragment = |src: &str, offset: u16| {
            let mut payload = vec![UDP, 0];
            payload.extend((offset << 3 | 1).to_be_bytes());
            payload.extend([0, 0, 0, 7]);
            payload.extend(body(UDP));
            let mut packet = ip(src, other, 44, &payload);
            // As over the datagram without its fragment header.
            let whole = sealed(src, other, UDP, &body(UDP));
            if offset == 0 {
                packet[54..56].copy_from_slice(&whole[46..48]);
            }
            packet
        };
        for offset in [0, 10] {
            let mut packet = fragment(own, offset);
            table.outbound(&peer, &mut packet);
            assert_eq!(packet, fragment(known_as, offset));
        }
    }

    #[test]
    fn another_protocol_changes_in_its_addresses_alone() {
        let (table, peer) = (table(), peer(true));
        for [own, other, known_as] in [V4, V6] {
            let mut packet = sealed(own, other, 47, &[0x80; 8]);
            table.outbound(&peer, &mut packet);
            assert_eq!(packet, sealed(known_as, other, 47, &[0x80; 8]));
        }
    }

    fn seal_header(packet: &mut [u8]) {
        packet[10..12].fill(0);
        let mut sum: u32 = packet[..20]
            .chunks(2)
            .map(|pair| u32::from(u16::from_be_bytes([pair[0], pair[1]])))
            .sum();
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        packet[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    }
}
