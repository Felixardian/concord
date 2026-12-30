use super::super::decode_body;
use crate::capture::{Body, BodyPart, MemoryShort};

const MIB: usize = 1 << 20;
const BLOCK: usize = 128 << 10;
const MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];
/// A window of 8 MiB, with a checksum or without.
const WIDE: [u8; 2] = [0x00, 13 << 3];
const CHECKED: [u8; 2] = [0x04, 13 << 3];

fn block(kind: u32, size: usize, content: &[u8], is_last: bool) -> Vec<u8> {
    let header = u32::from(is_last) | kind << 1 | (size as u32) << 3;
    [&header.to_le_bytes()[..3], content].concat()
}

/// `count` blocks, each of another letter.
fn frame(header: &[u8], count: usize) -> Vec<u8> {
    let mut frame = [&MAGIC[..], header].concat();
    for at in 0..count {
        let letter = b'a' + (at % 26) as u8;
        frame.extend(block(1, BLOCK, &[letter], at + 1 == count));
    }
    frame
}

fn plain(size: usize) -> Vec<u8> {
    let letters = (0..size).map(|at| b'a' + (at / BLOCK % 26) as u8);
    letters.collect()
}

fn decoded(coding: &str, data: &[u8], left: Option<u64>) -> Result<Body, MemoryShort> {
    decode_body(data, false, coding, MIB as i64, BodyPart::WHOLE, &|| left)
}

#[test]
fn a_zstd_body_in_any_frame_gives_its_start_up_to_the_limit() {
    let single = |size: usize| [&[0xa0][..], &(size as u32).to_le_bytes()].concat();
    let ended = |header: &[u8], count| [frame(header, count), vec![9; 4]].concat();
    for (name, data, size, is_cut) in [
        ("wide", frame(&WIDE, 80), MIB, true),
        ("wide and short", frame(&WIDE, 3), 3 * BLOCK, false),
        ("wide, just the limit", frame(&WIDE, 8), MIB, false),
        ("single", frame(&single(80 * BLOCK), 80), MIB, true),
        (
            "single and short",
            frame(&single(2 * BLOCK), 2),
            2 * BLOCK,
            false,
        ),
        ("checked", ended(&CHECKED, 80), MIB, true),
        ("a wrong checksum", ended(&CHECKED, 3), 3 * BLOCK, false),
        ("a checksum cut off", frame(&CHECKED, 3), 3 * BLOCK, true),
    ] {
        let body = decoded("zstd", &data, Some(0)).unwrap();
        assert!(body.data == plain(size), "{name}: {}", body.data.len());
        assert_eq!(
            (body.truncated, body.encoding.as_str()),
            (is_cut, ""),
            "{name}"
        );
    }
}

#[test]
fn a_zstd_body_of_several_frames_gives_the_first() {
    let data = [frame(&WIDE, 2), frame(&WIDE, 2)].concat();
    let body = decoded("zstd", &data, None).unwrap();
    assert!(body.data == plain(2 * BLOCK) && !body.truncated);
}

#[test]
fn a_zstd_body_cut_short_gives_what_came() {
    let mut data = [&MAGIC[..], &WIDE].concat();
    data.extend(block(0, 5, b"hello", false));
    data.extend(block(0, 100, &[b'x'; 40], true));
    let body = decoded("zstd", &data, None).unwrap();
    let given = (body.data.as_slice(), body.truncated, body.encoding.as_str());
    assert_eq!(given, (&b"hello"[..], true, ""));

    let body = decoded("zstd", &data[..8], None).unwrap();
    assert_eq!(
        (body.data.as_slice(), body.encoding.as_str()),
        (&data[..8], "zstd")
    );
}

/// The start of a stored block of `length` bytes behind `bits` of `before`.
fn stored(before: u32, bits: u32, nibbles: u32, length: usize) -> u32 {
    let length = length as u32 - 1;
    before | ((nibbles - 4) << 1 | length << 3 | 1 << (3 + 4 * nibbles)) << bits
}

/// A window of 4 MiB.
const WINDOW: (u32, u32) = (0b1011, 4);

#[test]
fn a_brotli_body_is_decoded_only_where_its_window_fits() {
    let (window, bits) = WINDOW;
    let wide = [
        &stored(window, bits, 6, 5 * MIB).to_le_bytes()[..],
        b"hello",
    ]
    .concat();
    let window = 4 * MIB as u64;
    for left in [Some(0), Some(window)] {
        assert!(decoded("br", &wide, left).is_err(), "{left:?}");
    }
    for left in [Some(window + (16 << 10)), None] {
        let body = decoded("br", &wide, left).unwrap();
        assert_eq!(
            (body.data.as_slice(), body.truncated),
            (&b"hello"[..], true)
        );
    }

    let short = [&[0xa0, 0x00, 0x10][..], b"brotli body", &[0x03]].concat();
    let body = decoded("br", &short, Some(8 << 10)).unwrap();
    assert_eq!(
        (body.data.as_slice(), body.truncated),
        (&b"brotli body"[..], false)
    );
}

#[test]
fn a_brotli_window_that_grows_counts_twice_until_it_has() {
    let (window, bits) = WINDOW;
    let first = stored(window, bits, 4, 32 << 10).to_le_bytes();
    let then = stored(0, 0, 6, 5 * MIB).to_le_bytes();
    let body = [&first[..3], &[b'a'; 32 << 10], &then, b"hello"].concat();
    let window = 4 * MIB as u64;
    assert!(decoded("br", &body, Some(window + (16 << 10))).is_err());
    let read = decoded("br", &body, Some(window + (64 << 10))).unwrap();
    assert_eq!((read.data.len(), read.truncated), ((32 << 10) + 5, true));
}
