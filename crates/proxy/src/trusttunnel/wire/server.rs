use std::io;
use std::net::SocketAddr;
use std::ops::Range;

use concord_common::Address;
use concord_common::addr::unmap_socket;

use super::{ENDPOINT, LENGTH, MAX_PAYLOAD, read_endpoint, write_endpoint};

pub(crate) const ICMP_HOST: &str = "_icmp";

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Upload {
    NeedMore,
    /// A frame no datagram fits, whole; most of it may be yet to come.
    Skip(u64),
    Packet {
        source: [u8; ENDPOINT],
        dst: SocketAddr,
        payload: Range<usize>,
    },
}

/// Reads what `ToServer` writes. The official endpoint steps over a frame whose length is wrong and
/// reads on (`lib/src/http_udp_codec.rs:89-135`), so one does not end the others.
pub(crate) fn read_upload(input: &[u8]) -> Upload {
    const HEAD: usize = LENGTH + 2 * ENDPOINT + 1;
    const MOST: usize = HEAD + u8::MAX as usize + MAX_PAYLOAD;
    let Some((length, rest)) = input.split_first_chunk::<LENGTH>() else {
        return Upload::NeedMore;
    };
    let frame = u64::from(u32::from_be_bytes(*length)).saturating_add(LENGTH as u64);
    let Some(end) = usize::try_from(frame)
        .ok()
        .filter(|end| (HEAD..=MOST).contains(end))
    else {
        return Upload::Skip(frame);
    };
    let Some((source, rest)) = rest.split_first_chunk::<ENDPOINT>() else {
        return Upload::NeedMore;
    };
    let Some((dst, rest)) = rest.split_first_chunk::<ENDPOINT>() else {
        return Upload::NeedMore;
    };
    let Some(&name) = rest.first() else {
        return Upload::NeedMore;
    };
    let start = HEAD + usize::from(name);
    if start > end || end - start > MAX_PAYLOAD {
        return Upload::Skip(frame);
    }
    if input.len() < end {
        return Upload::NeedMore;
    }
    Upload::Packet {
        source: *source,
        dst: unmap_socket(read_endpoint(dst)),
        payload: start..end,
    }
}

/// The reply `FromServer` reads. It repeats the source the client gave its datagram, by which
/// the official client tells its flows apart.
pub(crate) fn write_reply(
    out: &mut Vec<u8>,
    payload: &[u8],
    from: &Address,
    client: &[u8; ENDPOINT],
) -> io::Result<()> {
    let &Address::Socket(from) = from else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "trusttunnel answers UDP from an IP address only",
        ));
    };
    let length = u32::try_from(2 * ENDPOINT + payload.len()).map_err(io::Error::other)?;
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(&write_endpoint(from));
    out.extend_from_slice(client);
    out.extend_from_slice(payload);
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        reason = "tests use fixed wire shapes"
    )]

    use super::super::FromServer;
    use super::*;
    use crate::dgram::{Decoded, Decoder};

    fn upload(name: &[u8], payload: &[u8]) -> Vec<u8> {
        let length = 2 * ENDPOINT + 1 + name.len() + payload.len();
        let mut frame = u32::try_from(length).unwrap().to_be_bytes().to_vec();
        frame.extend_from_slice(&write_endpoint("10.0.0.2:4000".parse().unwrap()));
        frame.extend_from_slice(&write_endpoint("[::ffff:192.0.2.7]:53".parse().unwrap()));
        frame.push(name.len().try_into().unwrap());
        frame.extend_from_slice(name);
        frame.extend_from_slice(payload);
        frame
    }

    #[test]
    fn a_datagram_from_a_client_is_read_only_once_whole() {
        for (name, payload) in [
            (&b"app"[..], &b"abc"[..]),
            (b"", b""),
            (&[b'n'; 255], &[7; MAX_PAYLOAD]),
        ] {
            let mut frame = upload(name, payload);
            for cut in (0..frame.len()).step_by(1 + frame.len() / 64) {
                assert_eq!(read_upload(&frame[..cut]), Upload::NeedMore, "{cut}");
            }
            let whole = frame.len();
            frame.extend_from_slice(b"next");
            let expected = Upload::Packet {
                source: write_endpoint("10.0.0.2:4000".parse().unwrap()),
                dst: "192.0.2.7:53".parse().unwrap(),
                payload: whole - payload.len()..whole,
            };
            assert_eq!(read_upload(&frame), expected);
        }
    }

    #[test]
    fn a_frame_no_datagram_fits_is_stepped_over_whole() {
        for length in [0, 36, 37 + 255 + 65536, u32::MAX] {
            let frame = length.to_be_bytes();
            assert_eq!(read_upload(&frame), Upload::Skip(u64::from(length) + 4));
        }
        let mut short = upload(b"app", b"");
        short[LENGTH + 2 * ENDPOINT] = 4;
        assert_eq!(read_upload(&short), Upload::Skip(short.len() as u64));
        let long = upload(b"", &[0; MAX_PAYLOAD + 1]);
        assert_eq!(read_upload(&long), Upload::Skip(long.len() as u64));
    }

    #[test]
    fn a_reply_repeats_the_source_and_reads_back() {
        let client = write_endpoint("10.0.0.2:4000".parse().unwrap());
        let from = Address::Socket("[2001:db8::1]:53".parse().unwrap());
        let mut frame = Vec::new();
        write_reply(&mut frame, b"abc", &from, &client).unwrap();
        assert_eq!(frame[LENGTH + ENDPOINT..LENGTH + 2 * ENDPOINT], client);
        let Decoded::Packet {
            addr,
            payload,
            consumed,
        } = FromServer.decode(&mut frame).unwrap()
        else {
            panic!("expected a packet");
        };
        assert_eq!((addr, consumed), (Some(from), frame.len()));
        assert_eq!(frame[payload], *b"abc");
        assert!(write_reply(&mut frame, b"", &Address::new("a.example", 53), &client).is_err());
    }
}
