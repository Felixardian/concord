use std::future::poll_fn;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::super::v6_frame::{self, Mode};
use super::*;
use crate::testing::{
    Gate, assert_flush_frees, assert_shutdown_resumes, pattern, poll_write, read_with, refused,
    trickle,
};

const PSK: &[u8] = b"snell-v6-test-psk-0123456789";
const CLASSIC: [Scheme; 3] = [Scheme::Chacha, Scheme::Aes, Scheme::V4];
const V6: [&str; 3] = ["default", "unshaped", "unsafe-raw"];

fn classic(scheme: Scheme) -> (Sealer, Opener) {
    (Sealer::new(scheme, PSK), Opener::new(scheme, PSK))
}

fn v6(mode: &str) -> (v6_frame::Sealer, v6_frame::Opener) {
    let mode = Mode::new(std::str::from_utf8(PSK).unwrap(), mode).unwrap();
    (
        v6_frame::Sealer::new(mode.clone(), PSK).unwrap(),
        v6_frame::Opener::new(mode, PSK),
    )
}

/// Every byte of the frames arrives alone, the padding of a first v4 or a shaped v6 one included.
fn a_frame_is_ready_with_its_last_byte<E: Encode, D: Decode>((mut sealer, mut opener): (E, D)) {
    let data = pattern(MAX_CHUNK);
    let mut input = BytesMut::new();
    for len in [300, 1, MAX_CHUNK] {
        let mut wire = Vec::new();
        sealer.seal_chunk(&mut wire, &data[..len]).unwrap();
        let (last, most) = wire.split_last().unwrap();
        for byte in most {
            input.extend_from_slice(&[*byte]);
            assert_eq!(opener.frame(&mut input).unwrap(), None);
        }
        input.extend_from_slice(&[*last]);
        assert_eq!(opener.frame(&mut input).unwrap(), Some(len));
        assert_eq!(opener.frame(&mut input).unwrap(), Some(len));
        let mut plain = vec![0; len];
        opener.open_body(&mut input, &mut plain).unwrap();
        assert!(plain == data[..len]);
        assert!(input.is_empty() && opener.at_chunk_boundary());
    }
    let mut wire = Vec::new();
    sealer.seal_zero(&mut wire).unwrap();
    input.extend_from_slice(&wire);
    assert_eq!(opener.frame(&mut input).unwrap(), Some(0));
    assert!(input.is_empty());
}

#[test]
fn a_partial_frame_waits_and_a_whole_one_opens() {
    for scheme in CLASSIC {
        a_frame_is_ready_with_its_last_byte(classic(scheme));
    }
    for mode in V6 {
        a_frame_is_ready_with_its_last_byte(v6(mode));
    }
}

async fn reads_with_any_buffer<E: Encode, D: Decode>(codecs: impl Fn() -> (E, D)) {
    let data = pattern(MAX_CHUNK);
    let (mut sealer, _) = codecs();
    let mut wire = Vec::new();
    let mut expected: Vec<u8> = Vec::new();
    sealer.seal_chunk(&mut wire, b"\0first").unwrap();
    expected.extend(b"first");
    for len in [1, 700, MAX_CHUNK, MAX_CHUNK - 1, 5000, MAX_CHUNK, 2] {
        sealer.seal_chunk(&mut wire, &data[..len]).unwrap();
        expected.extend(&data[..len]);
    }
    sealer.seal_zero(&mut wire).unwrap();
    for sizes in [&[32 * 1024][..], &[7000], &[32 * 1024, MAX_CHUNK, 700, 9]] {
        let (near, far) = tokio::io::duplex(1301);
        trickle(far, wire.clone());
        let (sealer, opener) = codecs();
        let mut stream = SnellStream::with_codecs(near, sealer, opener);
        assert!(read_with(&mut stream, sizes).await.unwrap() == expected);
        assert_eq!(stream.incoming.frames.input.capacity(), 0);
        if sizes.len() == 1 && sizes[0] > MAX_CHUNK {
            assert!(stream.incoming.frames.plain.capacity() < 700);
        }
    }
}

#[tokio::test]
async fn frames_reach_large_and_small_buffers_in_order() {
    for scheme in CLASSIC {
        reads_with_any_buffer(|| classic(scheme)).await;
    }
    for mode in V6 {
        reads_with_any_buffer(|| v6(mode)).await;
    }
}

async fn an_altered_frame_is_refused<E: Encode, D: Decode>(codecs: impl Fn() -> (E, D)) {
    for (size, touched) in [(4096, 900), (100, 0)] {
        let (mut sealer, opener) = codecs();
        let mut wire = Vec::new();
        sealer.seal_chunk(&mut wire, b"\0").unwrap();
        sealer.seal_chunk(&mut wire, &pattern(900)).unwrap();
        *wire.last_mut().unwrap() ^= 1;
        let (near, far) = tokio::io::duplex(1301);
        trickle(far, wire);
        let mut stream = SnellStream::with_codecs(near, sealer, opener);
        let refused = refused(&mut stream, size).await;
        assert_eq!(refused.filled, 0, "{}", refused.error);
        assert_eq!(refused.touched, touched);
    }
}

#[tokio::test]
async fn an_altered_frame_is_opened_in_the_callers_memory_and_never_reported() {
    for scheme in CLASSIC {
        an_altered_frame_is_refused(|| classic(scheme)).await;
    }
    for mode in ["default", "unshaped"] {
        an_altered_frame_is_refused(|| v6(mode)).await;
    }
}

async fn waits<R: AsyncRead + Unpin>(stream: &mut R) {
    poll_fn(|cx| {
        let mut memory = [0; 64];
        let read = Pin::new(&mut *stream).poll_read(cx, &mut ReadBuf::new(&mut memory));
        assert!(read.is_pending());
        Poll::Ready(())
    })
    .await;
}

#[tokio::test]
async fn an_idle_stream_holds_no_read_buffer_and_half_a_frame_keeps_it() {
    let (mut sealer, opener) = classic(Scheme::Aes);
    let (near, mut far) = tokio::io::duplex(64 * 1024);
    let mut stream = SnellStream::with_codecs(near, Sealer::new(Scheme::Aes, PSK), opener);
    let mut wire = Vec::new();
    sealer.seal_chunk(&mut wire, b"\0hello").unwrap();
    far.write_all(&wire).await.unwrap();
    let mut got = [0; 5];
    stream.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"hello");
    waits(&mut stream).await;
    assert_eq!(stream.incoming.frames.input.capacity(), 0);
    assert_eq!(stream.incoming.frames.plain.capacity(), 0);

    wire.clear();
    sealer.seal_chunk(&mut wire, b"again").unwrap();
    let (half, rest) = wire.split_at(25);
    far.write_all(half).await.unwrap();
    waits(&mut stream).await;
    assert!(!stream.incoming.frames.input.is_empty());
    far.write_all(rest).await.unwrap();
    stream.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"again");
}

#[test]
fn an_idle_stream_holds_no_write_buffer_and_loses_no_sealed_byte() {
    for scheme in CLASSIC {
        let (sealer, mut opener) = classic(scheme);
        let gate = Gate::new();
        let mut stream = SnellStream::with_codecs(gate.clone(), sealer, classic(scheme).1);
        let data = pattern(5000);
        for flushed in [true, false] {
            gate.set(100, true);
            let written = poll_write(&mut stream, &data);
            assert!(matches!(written, Poll::Ready(Ok(5000))));
            if flushed {
                assert_flush_frees(&gate, &mut stream, data.len());
            } else {
                assert_shutdown_resumes(&gate, &mut stream, data.len());
            }
        }
        let mut input = BytesMut::from(&gate.written()[..]);
        let mut got = Vec::new();
        while let Some(len) = opener.frame(&mut input).unwrap().filter(|len| *len > 0) {
            let mut plain = vec![0; len];
            opener.open_body(&mut input, &mut plain).unwrap();
            got.extend(plain);
        }
        assert!(got == [&data[..], &data].concat(), "{scheme:?}");
        assert!(input.is_empty());
    }
}
