use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use concord_common::{Guarded, Stream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::super::{BoxRead, BoxWrite};

pub(crate) struct XhttpServerStream {
    reader: Guarded<BoxRead>,
    writer: Guarded<BoxWrite>,
}

impl XhttpServerStream {
    /// `on_drop` runs once both halves are gone.
    pub(crate) fn new(
        reader: BoxRead,
        writer: BoxWrite,
        on_drop: impl FnOnce() + Send + 'static,
    ) -> Self {
        let hook = Arc::new(scopeguard::guard((), move |()| on_drop()));
        XhttpServerStream {
            reader: Guarded::new(reader, Some(hook.clone())),
            writer: Guarded::new(writer, Some(hook)),
        }
    }
}

impl AsyncRead for XhttpServerStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().reader).poll_read(cx, buf)
    }
}

impl AsyncWrite for XhttpServerStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().writer).poll_write(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().writer).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().writer).poll_shutdown(cx)
    }
}

impl Stream for XhttpServerStream {
    concord_common::stream_policy!(own: into_split;
        default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer, tcp, peer_addr, needs_handshake, direct, into_tcp, write_closed);

    fn into_split(self: Box<Self>) -> (concord_common::BoxRead, concord_common::BoxWrite) {
        let XhttpServerStream { reader, writer } = *self;
        (Box::new(reader), Box::new(writer))
    }
}
