use std::future::poll_fn;
use std::io;
use std::pin::Pin;

use bytes::BytesMut;
use concord_common::BoxRead;
use concord_common::stream_buffer::{ReadRoom, StreamBuffer};
use tokio_util::io::poll_read_buf;

use super::cipher::Opener;
use super::meta::{self, META_LEN, Meta, NONCE_LEN, TAG_LEN};
use super::padding;

#[derive(Debug)]
pub(crate) enum ReadError {
    /// The peer's bytes do not open under the session key.
    Crypto,
    Io(io::Error),
}

impl From<io::Error> for ReadError {
    fn from(err: io::Error) -> Self {
        ReadError::Io(err)
    }
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReadError::Crypto => f.write_str("decryption failed"),
            ReadError::Io(err) => err.fmt(f),
        }
    }
}

pub(crate) async fn fill(
    io: &mut BoxRead,
    buf: &mut BytesMut,
    len: usize,
    on_read: &(dyn Fn() + Sync),
) -> io::Result<()> {
    while buf.len() < len {
        let read = poll_fn(|cx| {
            let first = if buf.capacity() == 0 { 8 * 1024 } else { 0 };
            buf.reserve(first.max(len - buf.len()));
            let read = poll_read_buf(Pin::new(&mut *io), cx, buf);
            if read.is_pending() && buf.is_empty() {
                *buf = BytesMut::new();
            }
            read
        });
        if read.await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        on_read();
    }
    Ok(())
}

pub(crate) struct Reader {
    pub(crate) io: BoxRead,
    /// Read from `io` and not yet parsed.
    pub(crate) buf: BytesMut,
    opener: Opener,
}

pub(crate) struct Segment {
    pub(crate) meta: Meta,
    pub(crate) payload: StreamBuffer,
}

impl Reader {
    pub(super) fn new(io: BoxRead, key: &[u8; 32]) -> Reader {
        Self::resume(io, BytesMut::new(), Opener::new(key))
    }

    pub(crate) fn resume(io: BoxRead, buf: BytesMut, opener: Opener) -> Reader {
        Reader { io, buf, opener }
    }

    async fn take(&mut self, len: usize, on_read: &(dyn Fn() + Sync)) -> io::Result<BytesMut> {
        fill(&mut self.io, &mut self.buf, len, on_read).await?;
        Ok(self.buf.split_to(len))
    }

    pub(super) async fn segment(
        &mut self,
        room: &ReadRoom,
        on_read: &(dyn Fn() + Sync),
    ) -> Result<Segment, ReadError> {
        if !self.opener.started() {
            fill(
                &mut self.io,
                &mut self.buf,
                NONCE_LEN + META_LEN + TAG_LEN,
                on_read,
            )
            .await?;
            let nonce = self.buf.split_to(NONCE_LEN);
            self.opener.start(&nonce)?;
        }
        let sealed = self.take(META_LEN + TAG_LEN, on_read).await?;
        let plain = self.opener.open(&sealed).map_err(|_| ReadError::Crypto)?;
        let meta = Meta::decode(&plain)?;
        let payload = self.body(meta, room, on_read).await?;
        Ok(Segment { meta, payload })
    }

    pub(crate) async fn body(
        &mut self,
        meta: Meta,
        room: &ReadRoom,
        on_read: &(dyn Fn() + Sync),
    ) -> Result<StreamBuffer, ReadError> {
        let (prefix, len, suffix, low) = match meta {
            Meta::Session {
                payload_len,
                suffix_len,
                ..
            } => (0, payload_len, suffix_len, None),
            Meta::Data {
                kind,
                prefix_len,
                payload_len,
                suffix_len,
                low,
                ..
            } => (
                prefix_len,
                payload_len,
                suffix_len,
                meta::is_low_entropy(kind).then_some(low),
            ),
        };
        self.take(usize::from(prefix), on_read).await?;
        let payload = self.payload(usize::from(len), low, room, on_read).await?;
        self.take(usize::from(suffix), on_read).await?;
        Ok(payload)
    }

    async fn payload(
        &mut self,
        len: usize,
        low: Option<meta::LowEntropyMeta>,
        room: &ReadRoom,
        on_read: &(dyn Fn() + Sync),
    ) -> Result<StreamBuffer, ReadError> {
        if len == 0 {
            return Ok(StreamBuffer::default());
        }
        let wire = self.take(len + TAG_LEN, on_read).await?;
        let restored = low.map(|low| padding::restore_sealed(&wire, low));
        let restored = restored.transpose()?;
        let sealed = restored.as_deref().unwrap_or(&wire);
        let len = sealed.len().saturating_sub(TAG_LEN);
        let mut plain = room.take(len)?;
        self.opener
            .open_to(sealed, plain.spare_mut())
            .map_err(|_| ReadError::Crypto)?;
        plain.advance(len)?;
        Ok(plain)
    }
}
