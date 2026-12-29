//! STUN (RFC 5389), as far as learning this node's mapped address needs it.

use std::net::{IpAddr, SocketAddr};

use super::path::TxId;

const HEADER_LEN: usize = 20; // net/stun/stun.go:33
const MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42]; // net/stun/stun.go:31
const BINDING_REQUEST: [u8; 2] = [0x00, 0x01]; // net/stun/stun.go:30
const SUCCESS_RESPONSE: [u8; 2] = [0x01, 0x01]; // net/stun/stun.go:170
const SOFTWARE: &[u8; 8] = b"tailnode"; // net/stun/stun.go:29
const ATTR_SOFTWARE: u16 = 0x8022; // net/stun/stun.go:18
const ATTR_FINGERPRINT: u16 = 0x8028; // net/stun/stun.go:19
const ATTR_MAPPED: u16 = 0x0001; // net/stun/stun.go:20
const ATTR_XOR_MAPPED: u16 = 0x0020; // net/stun/stun.go:21
const ATTR_XOR_MAPPED_ALT: u16 = 0x8020; // net/stun/stun.go:27
const FINGERPRINT_XOR: u32 = 0x5354_554e; // net/stun/stun.go:73
const SOFTWARE_LEN: u16 = 4 + 8;
const FINGERPRINT_LEN: u16 = 4 + 4;

pub(super) fn binding_request(tx: TxId) -> Vec<u8> {
    let attributes = SOFTWARE_LEN + FINGERPRINT_LEN;
    let mut packet = Vec::with_capacity(HEADER_LEN + usize::from(attributes));
    packet.extend_from_slice(&BINDING_REQUEST);
    packet.extend_from_slice(&attributes.to_be_bytes());
    packet.extend_from_slice(&MAGIC_COOKIE);
    packet.extend_from_slice(&tx);
    packet.extend_from_slice(&ATTR_SOFTWARE.to_be_bytes());
    packet.extend_from_slice(&(SOFTWARE_LEN - 4).to_be_bytes());
    packet.extend_from_slice(SOFTWARE);
    let fingerprint = crc32fast::hash(&packet) ^ FINGERPRINT_XOR;
    packet.extend_from_slice(&ATTR_FINGERPRINT.to_be_bytes());
    packet.extend_from_slice(&(FINGERPRINT_LEN - 4).to_be_bytes());
    packet.extend_from_slice(&fingerprint.to_be_bytes());
    packet
}

/// Whether a datagram is for STUN. The second byte is zero in a `WireGuard` packet.
pub(super) fn is_stun(packet: &[u8]) -> bool {
    packet.first_chunk::<HEADER_LEN>().is_some_and(|header| {
        header[0] & 0xc0 == 0 && header[1] == 0x01 && header[4..8] == MAGIC_COOKIE
    })
}

/// The transaction and the mapped address of a success response, unmapped.
pub(super) fn parse_response(packet: &[u8]) -> Option<(TxId, SocketAddr)> {
    let (header, rest) = packet.split_first_chunk::<HEADER_LEN>()?;
    if header[..2] != SUCCESS_RESPONSE || header[4..8] != MAGIC_COOKIE {
        return None;
    }
    let mut tx: TxId = [0; 12];
    tx.copy_from_slice(&header[8..]);
    let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
    let mut attributes = rest.get(..length)?;

    let mut xored = None;
    let mut plain = None;
    while !attributes.is_empty() {
        let (head, rest) = attributes.split_first_chunk::<4>()?;
        let kind = u16::from_be_bytes([head[0], head[1]]);
        let length = usize::from(u16::from_be_bytes([head[2], head[3]]));
        let value = rest.get(..length)?;
        attributes = rest.get(length.next_multiple_of(4)..)?;
        match kind {
            ATTR_XOR_MAPPED | ATTR_XOR_MAPPED_ALT => xored = Some(address(value, Some(tx))?),
            ATTR_MAPPED => plain = Some(address(value, None)?),
            _ => {}
        }
    }
    Some((tx, xored.or(plain)?))
}

fn address(value: &[u8], xored_with: Option<TxId>) -> Option<SocketAddr> {
    let [_, family, high, low, ip @ ..] = value else {
        return None;
    };
    let mut port = u16::from_be_bytes([*high, *low]);
    let mut mask = [0; 16];
    if let Some(tx) = xored_with {
        mask[..4].copy_from_slice(&MAGIC_COOKIE);
        mask[4..].copy_from_slice(&tx);
        port ^= u16::from_be_bytes([MAGIC_COOKIE[0], MAGIC_COOKIE[1]]);
    }
    let ip = match family {
        1 => IpAddr::from(unmask::<4>(*ip.first_chunk()?, &mask)),
        2 => IpAddr::from(unmask::<16>(*ip.first_chunk()?, &mask)),
        _ => return None,
    };
    Some(SocketAddr::new(ip.to_canonical(), port))
}

fn unmask<const N: usize>(mut bytes: [u8; N], mask: &[u8; 16]) -> [u8; N] {
    for (byte, mask) in bytes.iter_mut().zip(mask) {
        *byte ^= mask;
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        let digits: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
        digits
            .chunks(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    /// Go's response vectors, taken from real servers.
    const RESPONSES: [(&str, &str); 8] = [
        (
            "0101000c 2112a442 2360b11e 3ec68ffa 93e08007 00200008 0001c786 6957856f",
            "72.69.33.45:59028",
        ),
        (
            "0101000c 2112a442 f9f121cb de7d7c75 923ce271 00200008 0001c787 6957856f",
            "72.69.33.45:59029",
        ),
        (
            "01010044 2112a442 482eb647 15e8b28e aead6444 \
             00010008 0001e4ab 4845212d 00040008 00012710 d90a4498 00050008 00012711 d9747a8a \
             80200008 0001c5b9 6957856f \
             80220010 566f7669 64612e6f 72672030 2e393800",
            "72.69.33.45:58539",
        ),
        (
            "01010024 2112a442 7e579668 29f44460 9d1deaa6 \
             00010008 0001e9d3 4845212d 00040008 00010d96 4d48a9d4 00050008 00010d97 4d48a9d5",
            "72.69.33.45:59859",
        ),
        // Padded software name, fingerprint, and the start of another message behind.
        (
            "01010024 2112a442 ebc2d36e f471217c 4f3e308e \
             8022000a 656e6470 6f696e74 65720000 00200008 0001ce66 5e12a443 80280004 b699bb02 \
             01010024 2112a442",
            "127.0.0.1:61300",
        ),
        (
            "01010048 2112a442 06f56685 d28af3e6 9ce341e2 \
             00010014 000290ce 260200d1 b4cfc100 38b231ff feef96f6 \
             802b0014 00020d96 2604a880 000200d1 00000000 00c57001 \
             00200014 0002b1dc 0710a493 b23aa785 ea38c219 620cd714",
            "[2602:d1:b4cf:c100:38b2:31ff:feef:96f6]:37070",
        ),
        (
            "01010014 2112a442 ebc2d36e f471217c 4f3e308e \
             80220001 61000000 00200008 0001ce66 5e12a443",
            "127.0.0.1:61300",
        ),
        (
            "01010018 2112a442 4fd5d202 dcb37d31 fc773306 \
             00200014 0002cd3d 2112a442 4fd5d202 dcb382ce 2dc3fcc7",
            "209.180.207.193:60463",
        ),
    ];

    #[test]
    fn responses_of_real_servers_are_read() {
        for (wire, address) in RESPONSES {
            let packet = hex(wire);
            assert!(is_stun(&packet));
            let (tx, mapped) = parse_response(&packet).unwrap();
            assert_eq!(tx, packet[8..20]);
            assert_eq!(mapped, address.parse().unwrap(), "{wire}");
        }
    }

    #[test]
    fn a_truncated_response_is_refused() {
        for (wire, _) in RESPONSES {
            let packet = hex(wire);
            let whole = HEADER_LEN + usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            for length in 0..whole {
                assert_eq!(parse_response(&packet[..length]), None, "{wire} {length}");
                assert_eq!(is_stun(&packet[..length]), length >= HEADER_LEN);
            }
        }
    }

    #[test]
    fn hostile_attributes_are_refused() {
        let header = "2112a442 000000000000000000000000";
        for attributes in [
            "",
            "00200004 00010000",
            "00200008 0003c786 6957856f",
            "00200008 0002c786 6957856f",
            "00010002 00010000",
            "0020ffff 0001c786",
            "80220001 61",
        ] {
            let length = hex(attributes).len();
            let packet = hex(&format!("0101{length:04x} {header} {attributes}"));
            assert_eq!(parse_response(&packet), None, "{attributes}");
        }
    }

    #[test]
    fn the_request_is_as_go_sends_it() {
        let tx = [7; 12];
        let request = binding_request(tx);
        let mut expected = hex("00010014 2112a442");
        expected.extend_from_slice(&tx);
        expected.extend_from_slice(&hex("80220008"));
        expected.extend_from_slice(b"tailnode");
        let fingerprint = crc32fast::hash(&expected) ^ FINGERPRINT_XOR;
        expected.extend_from_slice(&hex("80280004"));
        expected.extend_from_slice(&fingerprint.to_be_bytes());
        assert_eq!(request, expected);
        assert!(is_stun(&request));
        assert_eq!(parse_response(&request), None);
    }

    #[test]
    fn wireguard_is_not_taken_for_stun() {
        let mut data = [0; 32];
        data[0] = 4;
        data[4..8].copy_from_slice(&MAGIC_COOKIE);
        assert!(!is_stun(&data));
    }
}
