use std::io::IoSlice;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use concord_common::Stream;
use concord_common::stream_buffer::{BufferRequirements, ReadBufferOptions, StreamBuffer};
use tokio::io::{AsyncRead, ReadBuf};

use super::acceptance::established;
use super::zero_window::from_peer;
use super::*;
use crate::buffer::ChunkPool;
use crate::stream::{ConnId, Notifier, Shared};
use crate::wire::FLAG_ACK;

/// What a writer takes at once (0 is no limit) and the headroom it needs on either side.
type Writer = (usize, usize, usize);

const TLS: Writer = (0, 0, 0);
const GRPC: Writer = (0, 16, 0);
const SHADOWSOCKS: Writer = (16_383, 18, 16);
const SNELL: Writer = (16_383, 23, 16);
const VMESS: Writer = (15_000, 2, 16);
const VMESS_LENGTH: Writer = (15_000, 18, 16);
const VMESS_PADDING: Writer = (15_000, 2, 80);
const VMESS_BOTH: Writer = (15_000, 18, 80);
const VMESS_NONE: Writer = (15_000, 2, 0);

fn options((mtu, front, rear): Writer) -> ReadBufferOptions {
    let writer = BufferRequirements {
        mtu,
        front,
        rear,
        ..Default::default()
    };
    ReadBufferOptions::for_copy(Default::default(), writer).unwrap()
}

fn bytes(from: usize, len: usize) -> Vec<u8> {
    (from..from + len).map(|at| (at % 251) as u8).collect()
}

struct Conn {
    shared: Arc<Shared>,
    stream: NetStream,
    received: usize,
    read: usize,
}

impl Conn {
    fn new() -> Self {
        let id = ConnId {
            index: 0,
            generation: 0,
        };
        let pool = Arc::new(ChunkPool::default());
        let shared = Arc::new(Shared::new(id, Arc::new(Notifier::default()), pool, 0));
        let (local, remote) = addrs();
        Conn {
            stream: NetStream::new(shared.clone(), local, remote),
            shared,
            received: 0,
            read: 0,
        }
    }

    /// A connection whose last read, for `writer`, found nothing.
    fn waiting(writer: Writer) -> Self {
        let mut conn = Conn::new();
        assert!(conn.take(writer).is_none());
        conn
    }

    fn receive(&mut self, len: usize) {
        let data = bytes(self.received, len);
        self.shared.lock().recv.push(&self.shared.pool, &data);
        self.received += len;
    }

    /// Where each chunk of the queue starts.
    fn chunks(&self) -> Vec<*const u8> {
        let state = self.shared.lock();
        let mut slices = [IoSlice::new(&[]); 160];
        let count = state.recv.front_slices(&mut slices);
        slices[..count].iter().map(|slice| slice.as_ptr()).collect()
    }

    /// The next bytes as `writer` gets them, checked against what was received.
    fn take(&mut self, writer: Writer) -> Option<StreamBuffer> {
        let options = options(writer);
        let cx = &mut Context::from_waker(Waker::noop());
        let Poll::Ready(buffer) = self.stream.poll_read_buffer(cx, options) else {
            assert_eq!(self.read, self.received, "a read waits with bytes queued");
            return None;
        };
        let buffer = buffer.unwrap();
        assert!(!buffer.is_empty() && buffer.len() <= options.limit());
        assert!(options.fits(&buffer));
        self.check(buffer.as_slice());
        Some(buffer)
    }

    fn copy(&mut self, len: usize) {
        let mut storage = vec![0; len];
        let mut buf = ReadBuf::new(&mut storage);
        let cx = &mut Context::from_waker(Waker::noop());
        if Pin::new(&mut self.stream)
            .poll_read(cx, &mut buf)
            .is_ready()
        {
            self.check(buf.filled());
        }
    }

    fn check(&mut self, got: &[u8]) {
        assert!(got == bytes(self.read, got.len()), "at byte {}", self.read);
        self.read += got.len();
    }
}

#[test]
fn a_writer_gets_the_chunk_the_segments_were_put_in() {
    for writer in [TLS, GRPC, SHADOWSOCKS, VMESS_BOTH] {
        let mut conn = Conn::waiting(writer);
        for _ in 0..3 {
            conn.receive(1400);
            conn.receive(9000);
            let chunks = conn.chunks();
            let buffer = conn.take(writer).unwrap();
            assert_eq!(buffer.len(), 10_400);
            assert_eq!(chunks, [buffer.as_slice().as_ptr()], "{writer:?}");
        }
        assert!(conn.take(writer).is_none());
    }
    let mut conn = Conn::waiting(TLS);
    conn.receive(100_000);
    let taken: Vec<_> = std::iter::from_fn(|| conn.take(TLS)).collect();
    assert_eq!(taken.len(), 4);
}

#[test]
fn a_full_window_needs_no_more_chunks_than_the_reference() {
    let windows = [64 << 10, 256 << 10, 4 << 20];
    let most_held = |writer| {
        windows.map(|window| {
            let mut conn = Conn::waiting(writer);
            conn.receive(window);
            let mut most = conn.chunks().len();
            for _ in 0..400 {
                let len = conn.take(writer).unwrap().len();
                conn.receive(len);
                most = most.max(conn.chunks().len());
            }
            most
        })
    };
    assert_eq!(most_held(TLS), [2, 8, 128]);
    for writer in [
        SHADOWSOCKS,
        SNELL,
        VMESS,
        VMESS_LENGTH,
        VMESS_PADDING,
        VMESS_BOTH,
    ] {
        assert_eq!(most_held(writer), [3, 9, 129], "{writer:?}");
    }
}

#[test]
fn a_backlog_reaches_the_writer_in_as_few_writes_as_a_copy_would_need() {
    const QUEUED: usize = 4 << 20;
    let writes = |writer| {
        let mut conn = Conn::waiting(writer);
        conn.receive(QUEUED);
        std::iter::from_fn(|| conn.take(writer)).count()
    };
    for writer in [
        SHADOWSOCKS,
        SNELL,
        VMESS,
        VMESS_LENGTH,
        VMESS_PADDING,
        VMESS_BOTH,
        VMESS_NONE,
    ] {
        assert_eq!(writes(writer), QUEUED.div_ceil(writer.0), "{writer:?}");
    }
}

#[test]
fn copied_and_owned_reads_take_turns_on_one_queue() {
    for writer in [TLS, GRPC, SHADOWSOCKS, VMESS_BOTH] {
        let mut conn = Conn::waiting(writer);
        for round in 0..300 {
            let segment = [1, 1400, 40_000, 9000, 65_000, 17_000, 2][round % 7];
            if conn.received - conn.read + segment <= 256 << 10 {
                conn.receive(segment);
            }
            conn.copy([1, 20_000, 700, 50_000, 3][round % 5]);
            conn.take(writer);
        }
        while conn.take(writer).is_some() {}
        assert_eq!(conn.read, conn.received);
    }
}

#[test]
fn queued_bytes_survive_a_writer_that_changes_its_headroom() {
    for (before, after) in [
        (TLS, VMESS_BOTH),
        (VMESS_BOTH, TLS),
        (GRPC, SHADOWSOCKS),
        (SHADOWSOCKS, GRPC),
    ] {
        let mut conn = Conn::waiting(before);
        conn.receive(100_000);
        conn.take(before).unwrap();
        conn.take(after).unwrap();
        conn.receive(50_000);
        conn.take(before).unwrap();
        while conn.take(after).is_some() {}
        assert_eq!(conn.read, 150_000);

        conn.receive(9000);
        let chunks = conn.chunks();
        let buffer = conn.take(after).unwrap();
        assert_eq!(chunks, [buffer.as_slice().as_ptr()], "{before:?} {after:?}");
    }
}

#[test]
fn a_drained_queue_has_the_writers_headroom_for_the_next_segment() {
    let mut conn = Conn::new();
    conn.receive(9000);
    conn.take(SHADOWSOCKS).unwrap();
    conn.receive(9000);
    let chunks = conn.chunks();
    let buffer = conn.take(SHADOWSOCKS).unwrap();
    assert_eq!(chunks, [buffer.as_slice().as_ptr()]);
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn segments_that_waited_for_a_gap_are_handed_over_in_order() {
    const SEGMENT: usize = 1460;
    for writer in [TLS, SHADOWSOCKS] {
        let mut stack = TcpStack::new(StackConfig::default());
        let mut out = Wire::default();
        let (stream, start, peer) = established(&mut stack, &mut out);
        let mut conn = Conn {
            stream,
            ..Conn::new()
        };
        assert!(conn.take(writer).is_none());
        let (local, remote) = addrs();
        for index in (1..40).chain([0]) {
            let at = index * SEGMENT;
            let header = TcpHeader {
                src: remote,
                dst: local,
                seq: peer + at as u32,
                ack: start,
                flags: FLAG_ACK,
                window: 65_535,
            };
            from_peer(&mut stack, &mut out, header, &bytes(at, SEGMENT));
        }
        conn.received = 40 * SEGMENT;
        while conn.take(writer).is_some() {}
    }
}
