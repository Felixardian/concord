use std::collections::VecDeque;
use std::io;
use std::sync::Mutex;
use std::task::{Context, Poll};

use futures_util::task::AtomicWaker;
use tokio::io::ReadBuf;

use concord_common::stream_buffer::{ReadBufferOptions, StreamBuffer};
use concord_common::sync::lock;

#[derive(Default)]
struct State {
    chunks: VecDeque<StreamBuffer>,
    fin: bool,
    error: Option<(io::ErrorKind, String)>,
    read_closed: bool,
}

/// Data a session task has received for one stream, until the stream reads it.
#[derive(Default)]
pub(super) struct Inbox {
    state: Mutex<State>,
    waker: AtomicWaker,
}

impl Inbox {
    /// Returns false once the read side has ended.
    pub fn push(&self, data: impl Into<StreamBuffer>) -> bool {
        let mut state = lock(&self.state);
        if state.fin || state.read_closed || state.error.is_some() {
            return false;
        }
        state.chunks.push_back(data.into());
        drop(state);
        self.waker.wake();
        true
    }

    pub fn fin(&self) {
        lock(&self.state).fin = true;
        self.waker.wake();
    }

    pub fn finned(&self) -> bool {
        lock(&self.state).fin
    }

    pub fn fail(&self, kind: io::ErrorKind, message: &str) {
        lock(&self.state).error = Some((kind, message.to_owned()));
        self.waker.wake();
    }

    /// The session is gone: a stream whose end had come still reads to it.
    pub fn abandon(&self, message: &str) {
        if !self.finned() {
            self.fail(io::ErrorKind::BrokenPipe, message);
        }
    }

    /// Drops what is buffered and returns how many bytes that was.
    pub fn close_read(&self) -> usize {
        let mut state = lock(&self.state);
        state.read_closed = true;
        let dropped = state.chunks.iter().map(StreamBuffer::len).sum();
        state.chunks.clear();
        drop(state);
        self.waker.wake();
        dropped
    }

    /// `Ready(Ok(0))` is the end of the stream.
    pub fn poll_read(
        &self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<usize>> {
        self.poll_front(cx, |front| {
            let take = front.len().min(buf.remaining());
            buf.put_slice(front.as_slice().get(..take).unwrap_or_default());
            front.consume(take)?;
            Ok(take)
        })
    }

    pub fn poll_take(
        &self,
        cx: &mut Context<'_>,
        options: ReadBufferOptions,
    ) -> Poll<io::Result<StreamBuffer>> {
        self.poll_front(cx, |front| options.hand_over(front))
    }

    /// The default is the end of the stream.
    fn poll_front<T: Default>(
        &self,
        cx: &mut Context<'_>,
        take: impl FnOnce(&mut StreamBuffer) -> io::Result<T>,
    ) -> Poll<io::Result<T>> {
        self.waker.register(cx.waker());
        let mut state = lock(&self.state);
        if let Some(front) = state.chunks.front_mut() {
            let taken = take(front)?;
            if front.is_empty() {
                state.chunks.pop_front();
            }
            return Poll::Ready(Ok(taken));
        }
        if let Some((kind, message)) = &state.error {
            return Poll::Ready(Err(io::Error::new(*kind, message.clone())));
        }
        if state.fin || state.read_closed {
            return Poll::Ready(Ok(T::default()));
        }
        Poll::Pending
    }
}
