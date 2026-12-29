//! Refuses a Noise record too short for its tag, on which `ts_control_noise` panics. Whoever sits
//! between the node and port 80 can send one.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use ts_control_noise::MessageType;

const TAG_BYTES: usize = 16;

pub(super) struct Records<S> {
    inner: S,
    header: Vec<u8>,
    /// Of the message under way.
    left: usize,
}

impl<S> Records<S> {
    pub(super) fn new(inner: S) -> Self {
        Self {
            inner,
            header: Vec::new(),
            left: 0,
        }
    }

    fn check(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        loop {
            let skipped = self.left.min(bytes.len());
            self.left -= skipped;
            bytes = bytes.get(skipped..).unwrap_or_default();
            let Some((&first, rest)) = bytes.split_first() else {
                return Ok(());
            };
            bytes = rest;
            self.header.push(first);
            if let [kind, high, low] = self.header[..] {
                self.header.clear();
                self.left = usize::from(u16::from_be_bytes([high, low]));
                if kind == MessageType::Record as u8 && self.left < TAG_BYTES {
                    let text = "the control server sent a record without a tag";
                    return Err(io::Error::new(io::ErrorKind::InvalidData, text));
                }
            }
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Records<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        ready!(Pin::new(&mut this.inner).poll_read(cx, buf))?;
        let checked = this.check(buf.filled().get(before..).unwrap_or_default());
        if checked.is_err() {
            buf.set_filled(before);
        }
        Poll::Ready(checked)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Records<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncReadExt as _;

    use super::*;

    async fn read(chunks: [&[u8]; 3]) -> io::Result<Vec<u8>> {
        let [first, second, third] = chunks;
        let mut whole = Vec::new();
        let mut records = Records::new(first.chain(second).chain(third));
        records.read_to_end(&mut whole).await.map(|_| whole)
    }

    fn message(kind: MessageType, len: u8) -> Vec<u8> {
        let mut message = vec![kind as u8, 0, len];
        message.resize(3 + usize::from(len), 7);
        message
    }

    #[tokio::test]
    async fn a_record_without_a_tag_ends_the_stream() {
        let good = message(MessageType::Record, 16);
        let whole = read([&good, &good, &[]]).await.unwrap();
        assert_eq!(whole, [&good[..], &good].concat());
        let short = message(MessageType::Record, 15);
        assert!(read([&good, &short, &[]]).await.is_err());
        // Its header in two reads.
        assert!(read([&good, &short[..1], &short[1..]]).await.is_err());
        let error = message(MessageType::Error, 4);
        assert!(read([&error, &good, &[]]).await.is_ok());
    }
}
