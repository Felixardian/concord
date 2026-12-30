use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use concord_common::Stream;
use concord_common::sync::lock;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::alloc::freed;

struct State {
    room: usize,
    flushes: bool,
    broken: bool,
    written: Vec<u8>,
}

/// A transport that never has anything to read, takes as many bytes as its test allows and
/// finishes a flush only when its test lets it.
#[derive(Clone)]
pub(crate) struct Gate(Arc<Mutex<State>>);

impl Gate {
    pub(crate) fn new() -> Gate {
        Gate(Arc::new(Mutex::new(State {
            room: usize::MAX,
            flushes: true,
            broken: false,
            // Roomy enough that a write during a measurement does not allocate here.
            written: Vec::with_capacity(1 << 20),
        })))
    }

    pub(crate) fn set(&self, room: usize, flushes: bool) {
        let mut state = lock(&self.0);
        state.room = room;
        state.flushes = flushes;
    }

    pub(crate) fn fail(&self) {
        lock(&self.0).broken = true;
    }

    pub(crate) fn written(&self) -> Vec<u8> {
        let mut state = lock(&self.0);
        let written = state.written.clone();
        state.written.clear();
        written
    }
}

impl AsyncRead for Gate {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncWrite for Gate {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut state = lock(&self.0);
        let (taken, _) = data.split_at(data.len().min(state.room));
        if taken.is_empty() && !data.is_empty() {
            if state.broken {
                return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
            }
            return Poll::Pending;
        }
        state.room -= taken.len();
        state.written.extend_from_slice(taken);
        Poll::Ready(Ok(taken.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if lock(&self.0).flushes {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl Stream for Gate {
    concord_common::stream_policy!(default: all);
}

pub(crate) fn poll_write<W: AsyncWrite + Unpin>(
    stream: &mut W,
    data: &[u8],
) -> Poll<io::Result<usize>> {
    Pin::new(stream).poll_write(&mut Context::from_waker(Waker::noop()), data)
}

pub(crate) fn poll_flush<W: AsyncWrite + Unpin>(stream: &mut W) -> Poll<io::Result<()>> {
    Pin::new(stream).poll_flush(&mut Context::from_waker(Waker::noop()))
}

fn poll_shutdown<W: AsyncWrite + Unpin>(stream: &mut W) -> Poll<io::Result<()>> {
    Pin::new(stream).poll_shutdown(&mut Context::from_waker(Waker::noop()))
}

/// `stream` owes `gate` bytes. It keeps its buffer of `held` bytes while they wait and while the
/// flush below does, and frees it with the flush that ends.
pub(crate) fn assert_flush_frees<W: AsyncWrite + Unpin>(gate: &Gate, stream: &mut W, held: usize) {
    let held = held.cast_signed();
    for (room, flushes) in [(100, true), (usize::MAX, false)] {
        gate.set(room, flushes);
        let (flushed, bytes) = freed(|| poll_flush(stream));
        assert!(flushed.is_pending());
        assert!(bytes < held, "an unfinished flush freed {bytes}");
    }
    gate.set(usize::MAX, true);
    let (flushed, bytes) = freed(|| poll_flush(stream));
    assert!(matches!(flushed, Poll::Ready(Ok(()))), "{flushed:?}");
    assert!(bytes >= held, "a flush freed only {bytes} of {held}");
}

pub(crate) fn assert_shutdown_resumes<W: AsyncWrite + Unpin>(
    gate: &Gate,
    stream: &mut W,
    held: usize,
) {
    gate.set(100, true);
    let (shut, bytes) = freed(|| poll_shutdown(stream));
    assert!(shut.is_pending());
    assert!(
        bytes < held.cast_signed(),
        "a waiting shutdown freed {bytes}"
    );
    gate.set(usize::MAX, true);
    let shut = poll_shutdown(stream);
    assert!(matches!(shut, Poll::Ready(Ok(()))), "{shut:?}");
}

/// Polls a read that has to wait, and tells how many bytes that freed.
pub(crate) fn wait_for_read<R: AsyncRead + Unpin>(stream: &mut R) -> isize {
    let mut memory = [0; 64];
    let mut out = ReadBuf::new(&mut memory);
    let (read, bytes) =
        freed(|| Pin::new(stream).poll_read(&mut Context::from_waker(Waker::noop()), &mut out));
    assert!(read.is_pending(), "{read:?}");
    bytes
}
