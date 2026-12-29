use std::io::{ErrorKind, Read};

use self::bounded::{Allowance, Zstd, brotli};
use crate::body::Coding;
use crate::capture::{Body, BodyPart, MemoryShort};

mod bounded;

struct Decoded {
    data: Vec<u8>,
    size: usize,
    is_cut: bool,
}

fn codings(encoding: &str) -> impl DoubleEndedIterator<Item = String> + '_ {
    encoding
        .split(',')
        .map(|coding| coding.trim().to_ascii_lowercase())
        .filter(|coding| !coding.is_empty() && coding != "identity")
}

pub(crate) fn is_coded(encoding: &str) -> bool {
    codings(encoding).next().is_some()
}

/// `part` of the body with its content codings removed, in the order they were applied.
/// A coding it cannot read leaves the body encoded and names the codings.
pub(crate) fn decode_body(
    data: &[u8],
    truncated: bool,
    encoding: &str,
    limit: i64,
    part: BodyPart,
    left: &impl Fn() -> Option<u64>,
) -> Result<Body, MemoryShort> {
    let as_kept = |encoding: &str| Body {
        data: part.of(data, 0).to_vec(),
        size: data.len(),
        truncated,
        encoding: encoding.to_string(),
    };
    if data.is_empty() || !is_coded(encoding) {
        return Ok(as_kept(""));
    }
    let mut decoded: Option<Decoded> = None;
    let mut is_cut = truncated;
    let mut rest = codings(encoding).rev().peekable();
    while let Some(coding) = rest.next() {
        let from = decoded.as_ref().map_or(data, |decoded| &decoded.data);
        let keep = match rest.peek() {
            Some(_) => BodyPart::WHOLE,
            None => part,
        };
        let Some(next) = decode(&coding, from, limit, keep, left())? else {
            return Ok(as_kept(encoding));
        };
        is_cut |= next.is_cut;
        decoded = Some(next);
    }
    let Some(Decoded { data, size, .. }) = decoded else {
        return Ok(as_kept(""));
    };
    Ok(Body {
        data,
        size,
        truncated: is_cut,
        encoding: String::new(),
    })
}

fn decode(
    coding: &str,
    data: &[u8],
    limit: i64,
    part: BodyPart,
    left: Option<u64>,
) -> Result<Option<Decoded>, MemoryShort> {
    let cap = usize::try_from(limit.max(0)).unwrap_or(usize::MAX);
    let allowance = Allowance::of(left);
    let reader = decoder(coding, data, cap, &allowance).filter(|_| !allowance.is_short());
    let decoded = reader.and_then(|reader| read_limited(reader, cap, part));
    match allowance.is_short() {
        true => Err(MemoryShort),
        false => Ok(decoded),
    }
}

fn decoder<'a>(
    coding: &str,
    data: &'a [u8],
    cap: usize,
    allowance: &'a Allowance,
) -> Option<Box<dyn Read + 'a>> {
    Some(match coding {
        "br" => Box::new(brotli(data, allowance)),
        "zstd" => Box::new(Zstd::new(data, cap.saturating_add(1))?),
        coding => Coding::named(coding)?.decoder(data),
    })
}

/// Returns what it read before the data or the limit ran out, so a cut body still shows its start.
fn read_limited(mut reader: Box<dyn Read + '_>, cap: usize, part: BodyPart) -> Option<Decoded> {
    let mut piece = [0u8; 8192];
    let (mut data, mut size, mut is_cut) = (Vec::new(), 0, false);
    while !is_cut {
        match reader.read(&mut piece) {
            Ok(0) => break,
            Ok(read) => {
                let within = read.min(cap - size);
                let piece = piece.get(..within).unwrap_or_default();
                data.extend_from_slice(part.of(piece, size));
                size += within;
                is_cut = within < read;
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Err(_) if size == 0 => return None,
            Err(_) => is_cut = true,
        }
    }
    Some(Decoded { data, size, is_cut })
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    fn decode_body(data: Vec<u8>, truncated: bool, encoding: &str, limit: i64) -> Body {
        super::decode_body(&data, truncated, encoding, limit, BodyPart::WHOLE, &|| None).unwrap()
    }

    fn gzip(text: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(text).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn identity_and_empty_are_left_alone() {
        let body = decode_body(b"plain".to_vec(), false, "identity", 100);
        assert_eq!(
            (body.data.as_slice(), body.encoding.as_str()),
            (&b"plain"[..], "")
        );
        assert!(decode_body(Vec::new(), true, "gzip", 100).truncated);
    }

    #[test]
    fn gzip_deflate_and_stacked_codings_decode() {
        assert_eq!(
            decode_body(gzip(b"hello"), false, "gzip", 100).data,
            b"hello"
        );
        let mut zlib = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        zlib.write_all(b"zlib body").unwrap();
        assert_eq!(
            decode_body(zlib.finish().unwrap(), false, "deflate", 100).data,
            b"zlib body"
        );
        let mut raw =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        raw.write_all(b"raw body").unwrap();
        assert_eq!(
            decode_body(raw.finish().unwrap(), false, "deflate", 100).data,
            b"raw body"
        );
        let stacked = gzip(&gzip(b"twice"));
        assert_eq!(
            decode_body(stacked, false, "gzip, gzip", 100).data,
            b"twice"
        );
    }

    #[test]
    fn every_member_of_a_gzip_body_decodes() {
        let members = [gzip(b"first "), gzip(b"second")].concat();
        assert_eq!(
            decode_body(members, false, "gzip", 100).data,
            b"first second"
        );
    }

    #[test]
    fn an_unknown_coding_keeps_the_body_encoded() {
        let body = decode_body(b"???".to_vec(), false, "rot13", 100);
        assert_eq!(body.encoding, "rot13");
        assert_eq!(body.data, b"???");
    }

    #[test]
    fn a_cut_body_still_shows_its_start() {
        let encoded = gzip(&b"0123456789".repeat(100));
        let body = decode_body(encoded.clone(), false, "gzip", 25);
        assert_eq!(body.data, b"0123456789012345678901234");
        assert!(body.truncated);
        let noisy: Vec<u8> = (0..4000u32)
            .map(|n| (n.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        let packed = gzip(&noisy);
        let half = packed.get(..packed.len() * 3 / 4).unwrap().to_vec();
        let body = decode_body(half, false, "gzip", 10_000);
        assert!(body.truncated && !body.data.is_empty());
    }

    #[test]
    fn brotli_and_zstd_decode() {
        let mut brotli = vec![0xa0, 0x00, 0x10];
        brotli.extend_from_slice(b"brotli body");
        brotli.push(0x03);
        assert_eq!(decode_body(brotli, false, "br", 100).data, b"brotli body");
        let mut zstd = vec![0x28, 0xb5, 0x2f, 0xfd, 0x20, 0x09, 0x49, 0x00, 0x00];
        zstd.extend_from_slice(b"zstd body");
        assert_eq!(decode_body(zstd, false, "zstd", 100).data, b"zstd body");
    }

    #[test]
    fn a_part_of_a_body_comes_with_the_size_of_the_whole() {
        let part = |offset, length| BodyPart { offset, length };
        for (encoding, data) in [
            ("", b"0123456789".to_vec()),
            ("gzip", gzip(b"0123456789")),
            ("gzip, gzip", gzip(&gzip(b"0123456789"))),
        ] {
            for (part, given) in [
                (part(2, 3), &b"234"[..]),
                (part(8, 5), b"89"),
                (part(0, 10), b"0123456789"),
                (part(20, 5), b""),
            ] {
                let body = super::decode_body(&data, false, encoding, 100, part, &|| None);
                let body = body.unwrap();
                assert_eq!((body.data.as_slice(), body.size), (given, 10), "{encoding}");
                assert!(!body.truncated);
            }
        }
    }
}
