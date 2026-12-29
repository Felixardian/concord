use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};

use concord_common::stream_buffer::{ReadBufferOptions, StreamBuffer};
use concord_common::sync::lock;
use concord_common::{BoxRead, BoxWrite, Stream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// One accepted write: where its bytes lay, how many were offered and how many were taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Write {
    pub at: usize,
    pub offered: usize,
    pub taken: usize,
}

#[derive(Default)]
pub(crate) struct Wire {
    /// How much each coming write takes, 0 for `Pending`; writes take everything once it is empty.
    pub turns: VecDeque<usize>,
    pub writes: Vec<Write>,
    pub written: Vec<u8>,
    pub write_err: Option<io::ErrorKind>,
    pub input: VecDeque<u8>,
    /// Leaves every flush `Pending`.
    pub flush_waits: bool,
}

/// A stream whose test decides what each write takes and sees the address it came from.
#[derive(Clone, Default)]
pub(crate) struct WireGate(Arc<Mutex<Wire>>);

impl WireGate {
    pub fn lock(&self) -> MutexGuard<'_, Wire> {
        lock(&self.0)
    }

    pub fn turns(&self, turns: &[usize]) {
        self.lock().turns = turns.iter().copied().collect();
    }
}

impl AsyncRead for WireGate {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut wire = self.lock();
        if wire.input.is_empty() {
            return Poll::Pending;
        }
        let take = wire.input.len().min(buf.remaining());
        let bytes: Vec<u8> = wire.input.drain(..take).collect();
        buf.put_slice(&bytes);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for WireGate {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut wire = self.lock();
        let taken = match wire.turns.pop_front() {
            Some(0) => return Poll::Pending,
            Some(turn) => turn.min(data.len()),
            None => match wire.write_err {
                Some(kind) => return Poll::Ready(Err(kind.into())),
                None => data.len(),
            },
        };
        wire.writes.push(Write {
            at: data.as_ptr() as usize,
            offered: data.len(),
            taken,
        });
        wire.written.extend_from_slice(&data[..taken]);
        Poll::Ready(Ok(taken))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.lock().flush_waits {
            return Poll::Pending;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl Stream for WireGate {
    concord_common::stream_policy!(own: into_split;
        default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer, tcp,
            peer_addr, needs_handshake, direct, into_tcp, write_closed);

    fn into_split(self: Box<Self>) -> (BoxRead, BoxWrite) {
        (self.clone(), self)
    }
}

pub(crate) fn payload(len: usize) -> Vec<u8> {
    (0..len).map(|n| (n * 31 % 251) as u8).collect()
}

/// `data` in the buffer a relay would have read it into for `stream`, and its address there.
pub(crate) fn relay_buffer<S: Stream + ?Sized>(stream: &S, data: &[u8]) -> (StreamBuffer, usize) {
    let mut buffer = ReadBufferOptions::for_copy(Default::default(), stream.write_requirements())
        .unwrap()
        .take();
    buffer.spare_mut()[..data.len()].copy_from_slice(data);
    buffer.advance(data.len()).unwrap();
    let at = buffer.as_slice().as_ptr() as usize;
    (buffer, at)
}

pub(crate) fn write_buffer<S: Stream + ?Sized>(
    stream: &mut S,
    buffer: &mut StreamBuffer,
) -> Poll<io::Result<usize>> {
    stream.poll_write_buffer(&mut Context::from_waker(Waker::noop()), buffer)
}

pub(crate) fn write<S: AsyncWrite + Unpin + ?Sized>(
    stream: &mut S,
    data: &[u8],
) -> Poll<io::Result<usize>> {
    Pin::new(stream).poll_write(&mut Context::from_waker(Waker::noop()), data)
}

pub(crate) fn flush<S: AsyncWrite + Unpin + ?Sized>(stream: &mut S) -> Poll<io::Result<()>> {
    Pin::new(stream).poll_flush(&mut Context::from_waker(Waker::noop()))
}

pub(crate) fn shutdown<S: AsyncWrite + Unpin + ?Sized>(stream: &mut S) -> Poll<io::Result<()>> {
    Pin::new(stream).poll_shutdown(&mut Context::from_waker(Waker::noop()))
}
