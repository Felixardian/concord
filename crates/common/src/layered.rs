use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use crate::stream_buffer::{self, BufferRequirements, ReadBufferOptions, StreamBuffer};
use crate::{BoxRead, BoxStream, BoxWrite, IoSide, OwnedTcp, Stream};

/// What a layer keeps for reading from the stream under it.
pub trait ReadLayer: Send + Unpin + 'static {
    fn poll_read<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        io: &mut R,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>>;

    /// True once this layer holds nothing back and every later read is the stream's own, so a
    /// caller may read past it.
    fn finished(&self) -> bool {
        false
    }
}

/// What a layer keeps for writing to the stream under it.
pub trait WriteLayer: Send + Unpin + 'static {
    fn poll_write<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        io: &mut W,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>>;

    fn poll_flush<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        io: &mut W,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>>;

    fn poll_shutdown<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        io: &mut W,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>>;

    /// True while a write would reach the stream under it unchanged, so an owned buffer may
    /// go straight down instead of being copied through `poll_write`.
    fn passes_owned(&self) -> bool {
        false
    }

    /// `None` copies the next write through `poll_write`.
    fn in_place(&self) -> Option<InPlace> {
        None
    }

    fn poll_queued<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        _io: &mut W,
        _cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    /// Fills `head`, the [`InPlace::head`] bytes before `payload`. Called once for each frame,
    /// in the order they are sent.
    fn put_head(&mut self, _head: &mut [u8], _payload: &[u8]) {}
}

#[derive(Clone, Copy)]
pub struct InPlace {
    pub head: usize,
    pub max_payload: usize,
}

/// A caller's buffer whose payload a layer has accepted and sends frame by frame. The head of
/// each frame after the first overwrites the end of the one already sent.
#[derive(Default)]
struct OwnedFrames {
    buffer: StreamBuffer,
    frame: usize,
    last: bool,
}

type WriteOwned<W> = fn(&mut W, &mut Context<'_>, &mut StreamBuffer) -> Poll<io::Result<usize>>;

impl OwnedFrames {
    /// `write_last` sends a frame that is all the buffer holds, so it may pass the buffer on.
    fn poll_drain<L: WriteLayer, W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        layer: &mut L,
        io: &mut W,
        cx: &mut Context<'_>,
        write_last: WriteOwned<W>,
    ) -> Poll<io::Result<()>> {
        while self.frame > 0 || !self.buffer.is_empty() {
            if self.frame == 0 {
                self.next_frame(layer)?;
            }
            let written = if self.last {
                ready!(write_last(io, cx, &mut self.buffer))?
            } else {
                let frame = self.buffer.as_slice().get(..self.frame);
                let written = ready!(Pin::new(&mut *io).poll_write(cx, frame.unwrap_or_default()))?;
                self.buffer.consume(written)?;
                written
            };
            if written == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            let left = self.frame.checked_sub(written);
            self.frame = left.ok_or(io::ErrorKind::InvalidData)?;
        }
        self.buffer = StreamBuffer::default();
        Poll::Ready(Ok(()))
    }

    fn next_frame<L: WriteLayer>(&mut self, layer: &mut L) -> io::Result<()> {
        let frames = layer.in_place().filter(|_| !self.last);
        let InPlace { head, max_payload } = frames.ok_or(io::ErrorKind::InvalidData)?;
        let payload = self.buffer.len().min(max_payload);
        self.last = payload == self.buffer.len();
        self.buffer.prepend(head)?;
        self.frame = head + payload;
        let (head, rest) = self
            .buffer
            .as_mut_slice()
            .split_at_mut_checked(head)
            .ok_or(io::ErrorKind::InvalidData)?;
        layer.put_head(head, rest.get(..payload).unwrap_or_default());
        Ok(())
    }
}

/// A layer whose two directions share nothing but the stream under it, so a split hands
/// each half its own state over the inner stream's own halves.
pub struct Layered<S, R, W> {
    io: S,
    read: R,
    write: W,
    owned: OwnedFrames,
}

impl<S: Stream, R: ReadLayer, W: WriteLayer> Layered<S, R, W> {
    pub fn new(io: S, read: R, write: W) -> Self {
        Layered {
            io,
            read,
            write,
            owned: OwnedFrames::default(),
        }
    }

    fn poll_owned(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.owned
            .poll_drain(&mut self.write, &mut self.io, cx, |io, cx, buffer| {
                io.poll_write_buffer(cx, buffer)
            })
    }
}

impl<S: Stream, R: ReadLayer, W: WriteLayer> AsyncRead for Layered<S, R, W> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.read.poll_read(&mut this.io, cx, buf)
    }
}

impl<S: Stream, R: ReadLayer, W: WriteLayer> AsyncWrite for Layered<S, R, W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_owned(cx))?;
        this.write.poll_write(&mut this.io, cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_owned(cx))?;
        this.write.poll_flush(&mut this.io, cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_owned(cx))?;
        this.write.poll_shutdown(&mut this.io, cx)
    }
}

impl<S: Stream, R: ReadLayer, W: WriteLayer> Stream for Layered<S, R, W> {
    crate::stream_policy!(io;
        forward: peer_addr, write_closed;
        own: into_split, write_requirements, poll_read_buffer, poll_write_buffer;
        default: read_requirements, tcp, needs_handshake, direct, into_tcp);

    fn poll_read_buffer(
        &mut self,
        cx: &mut Context<'_>,
        options: ReadBufferOptions,
    ) -> Poll<io::Result<StreamBuffer>> {
        if self.read.finished() {
            return self.io.poll_read_buffer(cx, options);
        }
        stream_buffer::poll_read_buffer(self, cx, options)
    }

    fn write_requirements(&self) -> BufferRequirements {
        if self.write.passes_owned() {
            self.io.write_requirements()
        } else if let Some(InPlace { head, .. }) = self.write.in_place() {
            // The stream under it cuts and copies as it would below a layer that copies.
            BufferRequirements::frame_head(head + self.io.write_requirements().extra)
        } else {
            BufferRequirements::default()
        }
    }

    fn poll_write_buffer(
        &mut self,
        cx: &mut Context<'_>,
        buffer: &mut StreamBuffer,
    ) -> Poll<io::Result<usize>> {
        if self.write.passes_owned() {
            return self.io.poll_write_buffer(cx, buffer);
        }
        let requirements = self.write_requirements();
        if self.write.in_place().is_none()
            || buffer.is_empty()
            || buffer.headroom() < requirements.front
        {
            return stream_buffer::poll_write_buffer(self, cx, buffer);
        }
        ready!(self.poll_owned(cx))?;
        ready!(self.write.poll_queued(&mut self.io, cx))?;
        let length = buffer.len();
        self.owned = OwnedFrames {
            buffer: buffer.take_owned(),
            ..OwnedFrames::default()
        };
        let _ = self.poll_owned(cx)?;
        Poll::Ready(Ok(length))
    }

    fn into_split(self: Box<Self>) -> (BoxRead, BoxWrite) {
        let Layered {
            io,
            read,
            write,
            owned,
        } = *self;
        let (io_read, io_write) = Box::new(io).into_split();
        (
            Box::new(ReadPart {
                io: io_read,
                layer: read,
            }),
            Box::new(WritePart {
                io: io_write,
                layer: write,
                owned,
            }),
        )
    }
}

struct ReadPart<R> {
    io: BoxRead,
    layer: R,
}

impl<R: ReadLayer> AsyncRead for ReadPart<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.layer.poll_read(&mut this.io, cx, buf)
    }
}

struct WritePart<W> {
    io: BoxWrite,
    layer: W,
    owned: OwnedFrames,
}

impl<W: WriteLayer> WritePart<W> {
    fn poll_owned(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.owned.poll_drain(
            &mut self.layer,
            &mut self.io,
            cx,
            stream_buffer::poll_write_buffer,
        )
    }
}

impl<W: WriteLayer> AsyncWrite for WritePart<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_owned(cx))?;
        this.layer.poll_write(&mut this.io, cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_owned(cx))?;
        this.layer.poll_flush(&mut this.io, cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_owned(cx))?;
        this.layer.poll_shutdown(&mut this.io, cx)
    }
}

/// A stream whose layer only reads, such as a response head ahead of the payload: writes and
/// the owned-write path reach the stream under it unchanged.
pub struct HeadRead<S, R> {
    io: S,
    read: R,
}

impl<S, R> HeadRead<S, R> {
    pub fn new(io: S, read: R) -> Self {
        HeadRead { io, read }
    }

    pub fn get_mut(&mut self) -> &mut S {
        &mut self.io
    }
}

impl<S: AsyncRead + Unpin, R: ReadLayer> AsyncRead for HeadRead<S, R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.read.poll_read(&mut this.io, cx, buf)
    }
}

impl<S: AsyncWrite + Unpin, R: Unpin> AsyncWrite for HeadRead<S, R> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

impl<S: Stream, R: ReadLayer> Stream for HeadRead<S, R> {
    crate::stream_policy!(io;
        forward: write_requirements, poll_write_buffer, peer_addr, write_closed;
        default: read_requirements, poll_read_buffer, needs_handshake, direct;
        own: tcp, into_tcp, into_split);

    fn tcp(&self, side: IoSide) -> Option<&TcpStream> {
        let open = side == IoSide::Write || self.read.finished();
        open.then(|| self.io.tcp(side)).flatten()
    }

    fn into_tcp(self: Box<Self>) -> Result<OwnedTcp, BoxStream> {
        if self.read.finished() {
            return Box::new(self.io).into_tcp();
        }
        Err(self)
    }

    fn into_split(self: Box<Self>) -> (BoxRead, BoxWrite) {
        let HeadRead { io, read } = *self;
        let (io_read, io_write) = Box::new(io).into_split();
        (
            Box::new(ReadPart {
                io: io_read,
                layer: read,
            }),
            io_write,
        )
    }
}

/// Writes `out[*off..]` to `io`; clears both once all of it went out.
pub fn poll_drain<W: AsyncWrite + Unpin + ?Sized>(
    io: &mut W,
    cx: &mut Context<'_>,
    out: &mut Vec<u8>,
    off: &mut usize,
) -> Poll<io::Result<()>> {
    while let Some(pending) = out.get(*off..).filter(|pending| !pending.is_empty()) {
        let n = std::task::ready!(Pin::new(&mut *io).poll_write(cx, pending))?;
        if n == 0 {
            return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
        }
        *off += n;
    }
    out.clear();
    *off = 0;
    Poll::Ready(Ok(()))
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    struct Upper;

    impl ReadLayer for Upper {
        fn poll_read<R: AsyncRead + Unpin + ?Sized>(
            &mut self,
            io: &mut R,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let start = buf.filled().len();
            std::task::ready!(Pin::new(io).poll_read(cx, buf))?;
            buf.filled_mut()
                .get_mut(start..)
                .unwrap_or_default()
                .make_ascii_uppercase();
            Poll::Ready(Ok(()))
        }
    }

    #[derive(Default)]
    struct Framed {
        out: Vec<u8>,
        off: usize,
    }

    impl WriteLayer for Framed {
        fn poll_write<W: AsyncWrite + Unpin + ?Sized>(
            &mut self,
            io: &mut W,
            cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            std::task::ready!(poll_drain(io, cx, &mut self.out, &mut self.off))?;
            self.out.push(u8::try_from(data.len()).unwrap_or(u8::MAX));
            self.out.extend_from_slice(data);
            let _ = poll_drain(io, cx, &mut self.out, &mut self.off)?;
            Poll::Ready(Ok(data.len()))
        }

        fn poll_flush<W: AsyncWrite + Unpin + ?Sized>(
            &mut self,
            io: &mut W,
            cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            std::task::ready!(poll_drain(io, cx, &mut self.out, &mut self.off))?;
            Pin::new(io).poll_flush(cx)
        }

        fn poll_shutdown<W: AsyncWrite + Unpin + ?Sized>(
            &mut self,
            io: &mut W,
            cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            std::task::ready!(poll_drain(io, cx, &mut self.out, &mut self.off))?;
            Pin::new(io).poll_shutdown(cx)
        }
    }

    /// Counts how writes arrive: as owned buffers or as copied slices.
    #[derive(Default)]
    struct Probe {
        mtu: usize,
        front: usize,
        extra: usize,
        pending: bool,
        owned: Vec<Vec<u8>>,
        sliced: Vec<u8>,
    }

    impl AsyncRead for Probe {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Probe {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.get_mut().sliced.extend_from_slice(data);
            Poll::Ready(Ok(data.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Stream for Probe {
        fn write_requirements(&self) -> BufferRequirements {
            BufferRequirements {
                mtu: self.mtu,
                front: self.front,
                rear: 0,
                extra: self.extra,
            }
        }

        fn poll_write_buffer(
            &mut self,
            _: &mut Context<'_>,
            buffer: &mut StreamBuffer,
        ) -> Poll<io::Result<usize>> {
            if self.pending {
                return Poll::Pending;
            }
            let n = buffer.len();
            self.owned.push(buffer.take_owned().as_slice().to_vec());
            Poll::Ready(Ok(n))
        }
    }

    #[derive(Default)]
    struct Gate {
        open: bool,
        frame: Option<InPlace>,
    }

    impl WriteLayer for Gate {
        fn poll_write<W: AsyncWrite + Unpin + ?Sized>(
            &mut self,
            io: &mut W,
            cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(io).poll_write(cx, data)
        }

        fn poll_flush<W: AsyncWrite + Unpin + ?Sized>(
            &mut self,
            io: &mut W,
            cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(io).poll_flush(cx)
        }

        fn poll_shutdown<W: AsyncWrite + Unpin + ?Sized>(
            &mut self,
            io: &mut W,
            cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(io).poll_shutdown(cx)
        }

        fn passes_owned(&self) -> bool {
            self.open
        }

        fn in_place(&self) -> Option<InPlace> {
            self.frame
        }
    }

    fn filled(front: usize, data: &[u8]) -> StreamBuffer {
        let writer = BufferRequirements {
            front,
            ..BufferRequirements::default()
        };
        let mut buffer = stream_buffer::ReadBufferOptions::for_copy(Default::default(), writer)
            .unwrap()
            .take();
        buffer.spare_mut()[..data.len()].copy_from_slice(data);
        buffer.advance(data.len()).unwrap();
        buffer
    }

    fn write_owned<S: Stream>(
        stream: &mut S,
        buffer: &mut StreamBuffer,
    ) -> Poll<io::Result<usize>> {
        let mut cx = Context::from_waker(std::task::Waker::noop());
        stream.poll_write_buffer(&mut cx, buffer)
    }

    #[test]
    fn a_head_reader_hands_owned_writes_and_their_room_to_the_stream_under_it() {
        let mut stream = HeadRead::new(
            Probe {
                front: 5,
                ..Probe::default()
            },
            Upper,
        );
        assert_eq!(stream.write_requirements().front, 5);
        let mut buffer = filled(5, b"abc");
        assert!(matches!(
            write_owned(&mut stream, &mut buffer),
            Poll::Ready(Ok(3))
        ));
        assert_eq!(stream.get_mut().owned, [b"abc".to_vec()]);
        assert!(stream.get_mut().sliced.is_empty());
    }

    #[test]
    fn a_pending_owned_write_keeps_the_buffer() {
        let mut stream = HeadRead::new(
            Probe {
                pending: true,
                ..Probe::default()
            },
            Upper,
        );
        let mut buffer = filled(0, b"abc");
        assert!(write_owned(&mut stream, &mut buffer).is_pending());
        assert_eq!(buffer.as_slice(), b"abc");
        let mut layered = Layered::new(
            Probe {
                pending: true,
                ..Probe::default()
            },
            Upper,
            Gate {
                open: true,
                ..Gate::default()
            },
        );
        assert!(write_owned(&mut layered, &mut buffer).is_pending());
        assert_eq!(buffer.as_slice(), b"abc");
    }

    #[test]
    fn a_layer_passes_owned_writes_only_while_it_says_so() {
        let mut layered = Layered::new(
            Probe {
                front: 5,
                ..Probe::default()
            },
            Upper,
            Gate::default(),
        );
        assert_eq!(layered.write_requirements().front, 0);
        let mut buffer = filled(5, b"abc");
        assert!(matches!(
            write_owned(&mut layered, &mut buffer),
            Poll::Ready(Ok(3))
        ));
        assert_eq!(layered.io.sliced, b"abc");
        assert!(layered.io.owned.is_empty());

        layered.write.open = true;
        assert_eq!(layered.write_requirements().front, 5);
        let mut buffer = filled(5, b"def");
        assert!(matches!(
            write_owned(&mut layered, &mut buffer),
            Poll::Ready(Ok(3))
        ));
        assert_eq!(layered.io.owned, [b"def".to_vec()]);
    }

    #[test]
    fn a_frame_head_leaves_the_read_whole_over_a_stream_that_cuts_its_writes() {
        let under = Probe {
            mtu: 4096,
            front: 18 + 14,
            extra: 14,
            ..Probe::default()
        };
        let gate = Gate {
            frame: Some(InPlace {
                head: 9,
                max_payload: 16384,
            }),
            ..Gate::default()
        };
        let layered = Layered::new(under, Upper, gate);
        let mut buffer = stream_buffer::ReadBufferOptions::for_copy(
            Default::default(),
            layered.write_requirements(),
        )
        .unwrap()
        .take();
        assert_eq!(buffer.spare_mut().len(), stream_buffer::COPY_BUFFER_SIZE);
        assert_eq!(buffer.headroom(), 9 + 14);
    }

    #[tokio::test]
    async fn the_halves_keep_their_own_layer_state() {
        let (near, far) = tokio::io::duplex(64);
        let layered: crate::BoxStream = Box::new(Layered::new(near, Upper, Framed::default()));
        let (mut read, mut write) = layered.into_split();
        let (mut far_read, mut far_write) = tokio::io::split(far);
        write.write_all(b"ab").await.unwrap();
        write.shutdown().await.unwrap();
        let mut sent = Vec::new();
        far_read.read_to_end(&mut sent).await.unwrap();
        assert_eq!(sent, [2, b'a', b'b']);
        far_write.write_all(b"xy").await.unwrap();
        far_write.shutdown().await.unwrap();
        let mut got = Vec::new();
        read.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"XY");
    }
}
