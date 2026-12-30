//! Cuts a GSO packet from the stack into packets of its segment size, as wireguard-go's `gsoSplit`
//! does. Every checksum is computed anew, so what the stack left in them does not matter.

use std::io::IoSlice;
use std::iter;

use ts_packet::PacketMut;

use super::packet::{TCP, UDP};
use super::queue::{contents, sealable};

const IPV4_HEADER: usize = 20;
const IPV6_HEADER: usize = 40;
const TCP_HEADER: usize = 20;
const UDP_HEADER: usize = 8;

const FIN: u8 = 0x01;
const PSH: u8 = 0x08;
const CWR: u8 = 0x80;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum SegmentError {
    #[error("no segment size")]
    NoSegmentSize,
    #[error("not an IP packet")]
    NotIp,
    #[error("IP header does not describe the packet")]
    IpHeader,
    #[error("IP fragment")]
    Fragment,
    #[error("protocol {0} has no segments")]
    Protocol(u8),
    #[error("transport header cut short")]
    TransportHeader,
    #[error("no payload")]
    NoPayload,
}

/// Appends nothing on an error.
pub(super) fn split(
    head: &[u8],
    payload: &[IoSlice<'_>],
    size: u16,
    into: &mut Vec<PacketMut>,
) -> Result<(), SegmentError> {
    if size == 0 {
        return Err(SegmentError::NoSegmentSize);
    }
    let frame = Frame::read(head, payload.iter().map(|part| part.len()).sum())?;
    let size = usize::from(size);
    let mut parts = iter::once(frame.first).chain(payload.iter().map(|part| &**part));
    let mut part: &[u8] = &[];
    into.reserve(frame.payload.div_ceil(size));
    for (index, offset) in (0..frame.payload).step_by(size).enumerate() {
        let len = size.min(frame.payload - offset);
        let mut packet = sealable(frame.headers.len() + len);
        packet.extend_from_slice(frame.headers);
        let mut left = len;
        while left > 0 {
            if part.is_empty() {
                let Some(next) = parts.next() else { break };
                part = next;
            }
            let (now, later) = part.split_at(part.len().min(left));
            packet.extend_from_slice(now);
            part = later;
            left -= now.len();
        }
        let last = offset + len == frame.payload;
        frame.finish(contents(&mut packet), index, offset, last);
        into.push(packet);
    }
    Ok(())
}

struct Frame<'a> {
    /// IP and transport headers.
    headers: &'a [u8],
    first: &'a [u8],
    /// With what lies elsewhere.
    payload: usize,
    ip_len: usize,
    v4: bool,
    protocol: u8,
}

impl<'a> Frame<'a> {
    fn read(packet: &'a [u8], rest: usize) -> Result<Self, SegmentError> {
        let first = *packet.first().ok_or(SegmentError::NotIp)?;
        let (v4, ip_len, protocol) = match first >> 4 {
            4 => {
                let header = packet
                    .first_chunk::<IPV4_HEADER>()
                    .ok_or(SegmentError::IpHeader)?;
                let ip_len = usize::from(first & 0x0f) * 4;
                let total = usize::from(u16::from_be_bytes([header[2], header[3]]));
                if ip_len < IPV4_HEADER || total != packet.len() + rest {
                    return Err(SegmentError::IpHeader);
                }
                // The more-fragments flag and the offset.
                if u16::from_be_bytes([header[6], header[7]]) & 0x3fff != 0 {
                    return Err(SegmentError::Fragment);
                }
                (true, ip_len, header[9])
            }
            6 => {
                let header = packet
                    .first_chunk::<IPV6_HEADER>()
                    .ok_or(SegmentError::IpHeader)?;
                let len = usize::from(u16::from_be_bytes([header[4], header[5]]));
                if IPV6_HEADER + len != packet.len() + rest {
                    return Err(SegmentError::IpHeader);
                }
                (false, IPV6_HEADER, header[6])
            }
            _ => return Err(SegmentError::NotIp),
        };
        let transport = packet.get(ip_len..).ok_or(SegmentError::IpHeader)?;
        let transport_len = match protocol {
            TCP => {
                let header = transport
                    .first_chunk::<TCP_HEADER>()
                    .ok_or(SegmentError::TransportHeader)?;
                let len = usize::from(header[12] >> 4) * 4;
                if len < TCP_HEADER {
                    return Err(SegmentError::TransportHeader);
                }
                len
            }
            UDP => UDP_HEADER,
            other => return Err(SegmentError::Protocol(other)),
        };
        let (headers, first) = packet
            .split_at_checked(ip_len + transport_len)
            .ok_or(SegmentError::TransportHeader)?;
        let payload = first.len() + rest;
        if payload == 0 {
            return Err(SegmentError::NoPayload);
        }
        Ok(Self {
            headers,
            first,
            payload,
            ip_len,
            v4,
            protocol,
        })
    }

    /// No length here passes the whole frame's, which its own header holds in 16 bits.
    fn finish(&self, packet: &mut [u8], index: usize, offset: usize, last: bool) {
        let len = packet.len();
        let Some((ip, transport)) = packet.split_at_mut_checked(self.ip_len) else {
            return;
        };
        let addresses = if self.v4 {
            let id = u16::from_be_bytes(get(ip, 4)).wrapping_add(index as u16);
            put(ip, 2, (len as u16).to_be_bytes());
            put(ip, 4, id.to_be_bytes());
            put(ip, 10, [0; 2]);
            let header = !fold(sum(0, ip));
            put(ip, 10, header.to_be_bytes());
            ip.get(12..20)
        } else {
            put(ip, 4, (transport.len() as u16).to_be_bytes());
            ip.get(8..40)
        };
        let length = transport.len() as u64;
        let field = if self.protocol == TCP {
            let sequence = u32::from_be_bytes(get(transport, 4)).wrapping_add(offset as u32);
            put(transport, 4, sequence.to_be_bytes());
            let [mut flags] = get::<1>(transport, 13);
            if !last {
                flags &= !(FIN | PSH);
            }
            if index != 0 {
                flags &= !CWR;
            }
            put(transport, 13, [flags]);
            16
        } else {
            put(transport, 4, (length as u16).to_be_bytes());
            6
        };
        put(transport, field, [0; 2]);
        let pseudo = sum(
            u64::from(self.protocol) + length,
            addresses.unwrap_or_default(),
        );
        let mut checksum = !fold(sum(pseudo, transport));
        // In UDP zero says there is none.
        if checksum == 0 && self.protocol == UDP {
            checksum = 0xffff;
        }
        put(transport, field, checksum.to_be_bytes());
    }
}

/// The `N` bytes at `at`, zeros where `from` ends before them.
fn get<const N: usize>(from: &[u8], at: usize) -> [u8; N] {
    let found = from.get(at..).and_then(<[u8]>::first_chunk);
    found.copied().unwrap_or([0; N])
}

pub(super) fn put<const N: usize>(into: &mut [u8], at: usize, bytes: [u8; N]) {
    if let Some(field) = into.get_mut(at..).and_then(<[u8]>::first_chunk_mut) {
        *field = bytes;
    }
}

/// The one's-complement sum of `data` added to `sum`, not yet folded (RFC 1071). Only the last
/// part summed may have an odd length.
pub(super) fn sum(sum: u64, data: &[u8]) -> u64 {
    let (words, rest) = data.as_chunks::<4>();
    let mut tail = [0; 4];
    for (to, from) in tail.iter_mut().zip(rest) {
        *to = *from;
    }
    words
        .iter()
        .fold(sum + u64::from(u32::from_be_bytes(tail)), |sum, word| {
            sum + u64::from(u32::from_be_bytes(*word))
        })
}

pub(super) fn fold(mut sum: u64) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

#[cfg(test)]
pub(super) mod tests {
    use super::super::packet::tests::ip;
    use super::*;

    const ACK: u8 = 0x10;
    const V4: (&str, &str) = ("100.64.0.1", "100.64.0.2");
    const V6: (&str, &str) = ("fd7a:115c:a1e0::1", "fd7a:115c:a1e0::2");

    /// Word by word, apart from the code under test.
    pub(crate) fn ones(bytes: &[u8]) -> u16 {
        let mut sum = 0u32;
        for pair in bytes.chunks(2) {
            sum += u32::from(pair[0]) << 8 | pair.get(1).map_or(0, |&low| u32::from(low));
            sum = (sum & 0xffff) + (sum >> 16);
        }
        sum as u16
    }

    /// Where the transport header starts, its protocol, and whether this is a later fragment.
    fn layout(packet: &[u8]) -> (usize, u8, bool) {
        if packet[0] >> 4 == 4 {
            let offset = u16::from_be_bytes([packet[6], packet[7]]) & 0x1fff;
            (usize::from(packet[0] & 0x0f) * 4, packet[9], offset != 0)
        } else if packet[6] == 44 {
            let offset = u16::from_be_bytes([packet[42], packet[43]]) >> 3;
            (48, packet[40], offset != 0)
        } else {
            (40, packet[6], false)
        }
    }

    fn checksum_at(protocol: u8) -> Option<usize> {
        match protocol {
            TCP => Some(16),
            UDP => Some(6),
            1 | 58 => Some(2),
            _ => None,
        }
    }

    /// What the transport checksum of an unfragmented packet covers.
    fn covered(packet: &[u8]) -> Vec<u8> {
        let (at, protocol, _) = layout(packet);
        let transport = &packet[at..];
        if protocol == 1 {
            return transport.to_vec();
        }
        let addresses = if packet[0] >> 4 == 4 {
            &packet[12..20]
        } else {
            &packet[8..40]
        };
        let length = u16::try_from(transport.len()).unwrap().to_be_bytes();
        [addresses, &[0, protocol], &length, transport].concat()
    }

    /// Fills in every checksum of an unfragmented packet.
    pub(crate) fn seal(packet: &mut [u8]) {
        let (at, protocol, _) = layout(packet);
        if packet[0] >> 4 == 4 {
            packet[10..12].fill(0);
            let header = !ones(&packet[..at]);
            packet[10..12].copy_from_slice(&header.to_be_bytes());
        }
        if let Some(field) = checksum_at(protocol) {
            let field = at + field;
            packet[field..field + 2].fill(0);
            let mut checksum = !ones(&covered(packet));
            if checksum == 0 && protocol == UDP {
                checksum = 0xffff;
            }
            packet[field..field + 2].copy_from_slice(&checksum.to_be_bytes());
        }
    }

    pub(crate) fn assert_checksums(packet: &[u8]) {
        let (at, protocol, _) = layout(packet);
        if packet[0] >> 4 == 4 {
            assert_eq!(ones(&packet[..at]), 0xffff, "IPv4 header checksum");
        }
        if checksum_at(protocol).is_some() {
            assert_eq!(ones(&covered(packet)), 0xffff, "transport checksum");
        }
    }

    fn payload(len: usize) -> Vec<u8> {
        (0..len).map(|at| (at % 251) as u8).collect()
    }

    /// A TCP packet with 12 bytes of options, sequence number `sequence` and IPv4 ID `id`.
    fn tcp((src, dst): (&str, &str), flags: u8, sequence: u32, id: u16, len: usize) -> Vec<u8> {
        let mut segment = vec![0x9c, 0x40, 0x01, 0xbb];
        segment.extend(sequence.to_be_bytes());
        segment.extend([0, 0, 0, 1, 0x80, flags, 0xff, 0xff, 0, 0, 0, 0]);
        segment.extend([1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2]);
        segment.extend(payload(len));
        let mut packet = ip(src, dst, TCP, &segment);
        if packet[0] >> 4 == 4 {
            packet[4..6].copy_from_slice(&id.to_be_bytes());
        }
        packet
    }

    fn udp((src, dst): (&str, &str), body: &[u8]) -> Vec<u8> {
        let mut datagram = vec![0x13, 0x88, 0, 53, 0, 0, 0, 0];
        datagram[4..6].copy_from_slice(&u16::try_from(8 + body.len()).unwrap().to_be_bytes());
        datagram.extend(body);
        ip(src, dst, UDP, &datagram)
    }

    pub(crate) fn frame(payload: &[u8]) -> Vec<u8> {
        let mut frame = tcp(V4, ACK, 1, 0, payload.len());
        let at = frame.len() - payload.len();
        frame[at..].copy_from_slice(payload);
        seal(&mut frame);
        frame
    }

    fn segments(packet: &[u8], size: u16) -> Vec<Vec<u8>> {
        let cut = |parts: &[&[u8]]| {
            let (head, rest) = parts.split_first().unwrap();
            let rest: Vec<IoSlice<'_>> = rest.iter().map(|part| IoSlice::new(part)).collect();
            let mut out = Vec::new();
            split(head, &rest, size, &mut out).unwrap();
            let room = |packet: &PacketMut| packet.capacity() - packet.len();
            assert!(out.iter().all(|packet| room(packet) >= 32));
            let plain = out.iter_mut().map(|packet| contents(packet).to_vec());
            plain.collect::<Vec<_>>()
        };
        let whole = cut(&[packet]);
        whole.iter().for_each(|segment| assert_checksums(segment));
        let headers = packet.len().min(72);
        let (head, payload) = packet.split_at(headers);
        assert!(cut(&[head, payload]) == whole);
        let (one, two) = payload.split_at(payload.len() / 3);
        assert!(cut(&[head, one, &[], two]) == whole);
        whole
    }

    #[test]
    fn a_tcp_frame_is_cut_with_its_numbers_and_flags() {
        for ends in [V4, V6] {
            let flags = CWR | ACK | PSH | FIN;
            let whole = tcp(ends, flags, 1000, 7, 2500);
            let out = segments(&whole, 1000);
            let v4 = whole[0] >> 4 == 4;
            let at = if v4 { 20 } else { 40 };
            assert_eq!(out.len(), 3);
            let mut joined: Vec<u8> = Vec::new();
            for (index, segment) in out.iter().enumerate() {
                let bytes = segment.as_slice();
                let body = &bytes[at + 32..];
                assert_eq!(body.len(), [1000, 1000, 500][index]);
                joined.extend(body);
                if v4 {
                    assert_eq!(usize::from(u16::from_be_bytes(get(bytes, 2))), bytes.len());
                    assert_eq!(u16::from_be_bytes(get(bytes, 4)), 7 + index as u16);
                } else {
                    let stated = usize::from(u16::from_be_bytes(get(bytes, 4)));
                    assert_eq!(stated, bytes.len() - 40);
                }
                let sequence = u32::from_be_bytes(get(bytes, at + 4));
                assert_eq!(sequence, 1000 + 1000 * index as u32);
                assert_eq!(bytes[at + 13], [CWR | ACK, ACK, ACK | PSH | FIN][index]);
                assert_eq!(bytes[at + 20..at + 32], whole[at + 20..at + 32]);
            }
            assert_eq!(joined, payload(2500));
        }
    }

    #[test]
    fn an_exact_multiple_has_no_empty_tail_and_a_short_frame_is_one_packet() {
        let out = segments(&tcp(V4, ACK | PSH, 1, 0, 2000), 1000);
        assert_eq!(out.len(), 2);
        assert_eq!(out[1].len(), 20 + 32 + 1000);
        assert_eq!(out[1][33], ACK | PSH);

        let whole = tcp(V6, CWR | ACK | FIN, 1, 0, 40);
        let out = segments(&whole, 1000);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0][53], CWR | ACK | FIN);
    }

    #[test]
    fn sequence_numbers_and_ids_wrap() {
        let out = segments(&tcp(V4, ACK, u32::MAX - 499, u16::MAX, 2000), 1000);
        assert_eq!(u32::from_be_bytes(get(&out[1], 24)), 500);
        assert_eq!(u16::from_be_bytes(get(&out[1], 4)), 0);
    }

    #[test]
    fn a_udp_frame_is_cut_into_datagrams() {
        for ends in [V4, V6] {
            let out = segments(&udp(ends, &payload(2401)), 1200);
            let at = if ends == V4 { 20 } else { 40 };
            let lengths: Vec<u16> = out
                .iter()
                .map(|datagram| u16::from_be_bytes(get(datagram, at + 4)))
                .collect();
            assert_eq!(lengths, [1208, 1208, 9]);
        }
    }

    #[test]
    fn a_udp_checksum_of_zero_is_sent_as_ones() {
        let mut probe = udp(V4, &[0, 0]);
        seal(&mut probe);
        // Adding a checksum to what it covers brings the sum to all ones.
        let body: [u8; 2] = get(&probe, 26);
        let out = segments(&udp(V4, &body), 2);
        assert_eq!(out[0][26..28], [0xff, 0xff]);
    }

    #[test]
    fn what_the_checksums_held_does_not_matter() {
        let mut whole = tcp(V4, ACK, 5, 9, 2500);
        let expected = segments(&whole, 1000);
        seal(&mut whole);
        assert!(segments(&whole, 1000) == expected);
        whole[10..12].fill(0xab);
        whole[36..38].fill(0xcd);
        assert!(segments(&whole, 1000) == expected);
    }

    #[test]
    fn metadata_that_does_not_fit_yields_no_packet() {
        let good = tcp(V4, ACK, 1, 0, 100);
        let changed = |at: usize, byte: u8| {
            let mut packet = good.clone();
            packet[at] = byte;
            packet
        };
        let mut longer = good.clone();
        longer.push(0);
        let mut v6 = tcp(V6, ACK, 1, 0, 100);
        v6[5] += 1;
        let cases = [
            (Vec::new(), SegmentError::NotIp),
            (changed(0, 0x75), SegmentError::NotIp),
            (good[..10].to_vec(), SegmentError::IpHeader),
            (good[..good.len() - 1].to_vec(), SegmentError::IpHeader),
            (longer, SegmentError::IpHeader),
            (changed(0, 0x44), SegmentError::IpHeader),
            (v6, SegmentError::IpHeader),
            (changed(6, 0x20), SegmentError::Fragment),
            (changed(9, 1), SegmentError::Protocol(1)),
            (changed(32, 0x40), SegmentError::TransportHeader),
            (changed(0, 0x4f), SegmentError::TransportHeader),
            (ip(V4.0, V4.1, TCP, &[0; 19]), SegmentError::TransportHeader),
            (ip(V4.0, V4.1, UDP, &[0; 7]), SegmentError::TransportHeader),
            (tcp(V4, ACK, 1, 0, 0), SegmentError::NoPayload),
        ];
        let mut out = Vec::new();
        for (packet, why) in cases {
            assert_eq!(split(&packet, &[], 50, &mut out), Err(why));
        }
        assert_eq!(
            split(&good, &[], 0, &mut out),
            Err(SegmentError::NoSegmentSize)
        );
        assert!(out.is_empty());
    }

    #[test]
    fn a_changed_byte_never_panics() {
        for good in [tcp(V4, ACK, 1, 0, 100), udp(V6, &payload(100))] {
            for at in 0..good.len().min(80) {
                for byte in [0, 1, 0x0f, 0x45, 0x60, 0xf0, 0xff] {
                    let mut packet = good.clone();
                    packet[at] = byte;
                    let _ = split(&packet, &[], 7, &mut Vec::new());
                    packet.truncate(at);
                    let _ = split(&packet, &[], 7, &mut Vec::new());
                }
            }
        }
    }
}
