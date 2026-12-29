//! TSMP: what the nodes themselves say to each other inside the tunnel (`net/packet/tsmp.go`).

use std::net::IpAddr;

use ts_keys::DiscoPublicKey;
use ts_packet::PacketMut;

use super::packet::{Parsed, TSMP};
use super::queue::sealable;
use super::segment::{fold, put, sum};

const DISCO_KEY: u8 = b'a';
const PING: u8 = b'p';
const PONG: u8 = b'o';
/// The TTL of Go's replies.
const HOPS: u8 = 64;

#[derive(Debug, PartialEq)]
pub(super) enum Control {
    /// The disco key the peer uses now, which the control server may not have told of yet.
    DiscoKey(DiscoPublicKey),
    Ping([u8; 8]),
}

pub(super) fn read(packet: &Parsed<'_>) -> Option<Control> {
    let (kind, body) = packet
        .packet
        .get(packet.transport_offset..)?
        .split_first()?;
    match *kind {
        DISCO_KEY => {
            let key = body.first_chunk::<32>().filter(|key| **key != [0; 32])?;
            Some(Control::DiscoKey(DiscoPublicKey::from_bytes(*key)))
        }
        PING => body.first_chunk().map(|data| Control::Ping(*data)),
        _ => None,
    }
}

/// The answer to a ping from `to`, with the port of this node's `PeerAPI` or zero, to be sealed where
/// it is.
pub(super) fn pong(from: IpAddr, to: IpAddr, data: [u8; 8], port: u16) -> Option<PacketMut> {
    let mut body = [PONG, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    put(&mut body, 1, data);
    put(&mut body, 9, port.to_be_bytes());
    let len = body.len() as u16;
    let mut packet = sealable(40 + body.len());
    match (from, to) {
        (IpAddr::V4(from), IpAddr::V4(to)) => {
            let mut header = [0; 20];
            put(&mut header, 0, [0x45, 0]);
            put(&mut header, 2, (20 + len).to_be_bytes());
            put(&mut header, 8, [HOPS, TSMP]);
            put(&mut header, 12, from.octets());
            put(&mut header, 16, to.octets());
            let checksum = !fold(sum(0, &header));
            put(&mut header, 10, checksum.to_be_bytes());
            packet.extend_from_slice(&header);
        }
        (IpAddr::V6(from), IpAddr::V6(to)) => {
            let mut header = [0; 40];
            put(&mut header, 0, [0x60]);
            put(&mut header, 4, len.to_be_bytes());
            put(&mut header, 6, [TSMP, HOPS]);
            put(&mut header, 8, from.octets());
            put(&mut header, 24, to.octets());
            packet.extend_from_slice(&header);
        }
        _ => return None,
    }
    packet.extend_from_slice(&body);
    Some(packet)
}

#[cfg(test)]
mod tests {
    use super::super::packet::tests::ip;
    use super::super::queue::contents;
    use super::super::segment::tests::ones;
    use super::*;

    fn parsed(body: &[u8]) -> Option<Control> {
        let packet = ip("100.64.0.2", "100.64.0.1", TSMP, body);
        read(&Parsed::parse(&packet).unwrap())
    }

    #[test]
    fn only_a_whole_message_counts() {
        let key = DiscoPublicKey::from_bytes([7; 32]);
        let mut advert = vec![b'a'];
        advert.extend_from_slice(&[7; 32]);
        assert_eq!(parsed(&advert), Some(Control::DiscoKey(key)));
        assert_eq!(parsed(&advert[..32]), None);
        assert_eq!(parsed(&[&b"a"[..], &[0; 32]].concat()), None);
        assert_eq!(parsed(b"p12345678"), Some(Control::Ping(*b"12345678")));
        assert_eq!(parsed(b"p1234567"), None);
        assert_eq!(parsed(b"o1234567899"), None);
    }

    #[test]
    fn a_pong_is_a_whole_packet_of_either_family() {
        for [from, to] in [["100.64.0.1", "100.64.0.2"], ["fd7a::1", "fd7a::2"]] {
            let (from, to): (IpAddr, IpAddr) = (from.parse().unwrap(), to.parse().unwrap());
            let mut packet = pong(from, to, *b"12345678", 80).unwrap();
            let packet = contents(&mut packet);
            let read = Parsed::parse(packet).unwrap();
            assert_eq!((read.src, read.dst, read.protocol), (from, to, TSMP));
            assert_eq!(read.packet.len(), packet.len());
            let (header, body) = packet.split_at(read.transport_offset);
            assert_eq!(body, b"o12345678\x00\x50");
            if from.is_ipv4() {
                assert_eq!(ones(header), 0xffff);
            }
        }
        let mixed = ["100.64.0.1", "fd7a::2"].map(|addr| addr.parse().unwrap());
        assert!(pong(mixed[0], mixed[1], [0; 8], 0).is_none());
    }
}
