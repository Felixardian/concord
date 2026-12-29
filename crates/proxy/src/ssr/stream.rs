use std::io::{self, IoSlice};
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::{Buf, BytesMut};
use concord_common::Stream;
use concord_common::layered::{Layered, ReadLayer, WriteLayer};
use concord_transport::Outgoing;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub(super) const READ_CHUNK: usize = 32 * 1024;

pub(super) trait Encode: Send + Unpin + 'static {
    fn encode(&mut self, out: &mut Vec<u8>, data: &[u8]) -> io::Result<()>;

    /// The records `data` goes out in, if the next write only adds heads.
    fn records<'a>(&self, _data: &'a [u8]) -> Option<Vec<Record<'a>>> {
        None
    }
}

pub(super) type Record<'a> = ([u8; 5], &'a [u8]);

/// Takes what it can use off `input` and leaves the start of an unfinished frame in it.
pub(super) trait Decode: Send + Unpin + 'static {
    fn decode(&mut self, input: &mut BytesMut, decoded: &mut BytesMut) -> io::Result<()>;
}

pub(super) struct Encoding<E> {
    codec: E,
    out: Outgoing,
}

pub(super) struct Decoding<D> {
    codec: D,
    input: BytesMut,
    decoded: BytesMut,
}

pub(super) type Codec<S, E, D> = Layered<S, Decoding<D>, Encoding<E>>;

pub(super) fn codec<S: Stream, E: Encode, D: Decode>(
    io: S,
    encode: E,
    decode: D,
) -> Codec<S, E, D> {
    codec_after(io, encode, decode, BytesMut::new())
}

/// As [`codec`], where the stream has already given `input`.
pub(super) fn codec_after<S: Stream, E: Encode, D: Decode>(
    io: S,
    encode: E,
    decode: D,
    input: BytesMut,
) -> Codec<S, E, D> {
    let decoding = Decoding {
        codec: decode,
        input,
        decoded: BytesMut::new(),
    };
    let encoding = Encoding {
        codec: encode,
        out: Outgoing::new(),
    };
    Layered::new(io, decoding, encoding)
}

impl<D: Decode> ReadLayer for Decoding<D> {
    fn poll_read<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        io: &mut R,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if self.decoded.is_empty() {
                self.codec.decode(&mut self.input, &mut self.decoded)?;
            }
            if !self.decoded.is_empty() {
                let take = self.decoded.len().min(buf.remaining());
                buf.put_slice(self.decoded.get(..take).unwrap_or_default());
                self.decoded.advance(take);
                return Poll::Ready(Ok(()));
            }
            let mut chunk = [0u8; READ_CHUNK];
            let mut read = ReadBuf::new(&mut chunk);
            ready!(Pin::new(&mut *io).poll_read(cx, &mut read))?;
            if read.filled().is_empty() {
                return Poll::Ready(Ok(()));
            }
            self.input.extend_from_slice(read.filled());
        }
    }
}

impl<E> Encoding<E> {
    fn poll_write_records<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        io: &mut W,
        cx: &mut Context<'_>,
        records: &[Record<'_>],
    ) -> Poll<io::Result<()>> {
        let parts: Vec<IoSlice<'_>> = records
            .iter()
            .flat_map(|(head, body)| [IoSlice::new(head), IoSlice::new(body)])
            .collect();
        let mut sent = match ready!(Pin::new(&mut *io).poll_write_vectored(cx, &parts)) {
            Ok(0) => return Poll::Ready(Err(self.out.fail(io::ErrorKind::WriteZero.into()))),
            Ok(sent) => sent,
            Err(err) => return Poll::Ready(Err(self.out.fail(err))),
        };
        for part in &parts {
            let (_, left) = part.split_at(sent.min(part.len()));
            sent -= part.len() - left.len();
            self.out.queue_raw(left);
        }
        self.out.poll_drain_committed_chunked(io, cx, |left| left);
        Poll::Ready(Ok(()))
    }
}

impl<E: Encode> WriteLayer for Encoding<E> {
    fn poll_write<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        io: &mut W,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !data.is_empty() && io.is_write_vectored() {
            ready!(self.out.poll_drain(io, cx))?;
            if let Some(records) = self.codec.records(data) {
                ready!(self.poll_write_records(io, cx, &records))?;
                return Poll::Ready(Ok(data.len()));
            }
        }
        let codec = &mut self.codec;
        self.out
            .poll_write_record_try(io, cx, data, usize::MAX, |out, chunk| {
                codec.encode(out, chunk)
            })
    }

    fn poll_flush<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        io: &mut W,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.out.poll_flush(io, cx)
    }

    fn poll_shutdown<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        io: &mut W,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        ready!(self.out.poll_drain(io, cx))?;
        Pin::new(io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{Gate, assert_flush_frees, assert_shutdown_resumes, pattern, poll_write};

    struct Plain;

    impl Encode for Plain {
        fn encode(&mut self, out: &mut Vec<u8>, data: &[u8]) -> io::Result<()> {
            out.extend_from_slice(data);
            Ok(())
        }
    }

    impl Decode for Plain {
        fn decode(&mut self, input: &mut BytesMut, decoded: &mut BytesMut) -> io::Result<()> {
            decoded.unsplit(input.split());
            Ok(())
        }
    }

    #[test]
    fn an_idle_stream_holds_no_write_buffer_and_loses_nothing() {
        let gate = Gate::new();
        let mut stream = codec(gate.clone(), Plain, Plain);
        let data = pattern(4000);
        for flushed in [true, false] {
            gate.set(100, true);
            let written = poll_write(&mut stream, &data);
            assert!(matches!(written, Poll::Ready(Ok(4000))));
            if flushed {
                assert_flush_frees(&gate, &mut stream, data.len());
            } else {
                assert_shutdown_resumes(&gate, &mut stream, data.len());
            }
        }
        assert!(gate.written() == [&data[..], &data].concat());
    }
}
