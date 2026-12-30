use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use concord_common::{BoxRead, BoxWrite, Stream};
use futures_util::future::BoxFuture;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::{H3Reader, H3Writer, Keep, Receive, RecvStream, SendStream, Transmit, h3_io_error};
use crate::ended::Ended;
use crate::h2io::ResponseCheck;

enum Incoming<R> {
    Response(BoxFuture<'static, io::Result<R>>),
    Body(Box<H3Reader<R>>),
    Failed,
    Ended,
}

/// The receiving side of a request stream, a client's reads held until the answer passes the check.
pub struct H3Response<R = RecvStream> {
    incoming: Incoming<R>,
    ended: Option<Arc<Ended>>,
    _keep: Keep,
}

impl H3Response {
    pub fn new(mut recv: RecvStream, check: ResponseCheck, keep: Keep) -> Self {
        let response = Box::pin(async move {
            let response = recv.recv_response().await.map_err(h3_io_error)?;
            check(&response.into_parts().0)?;
            Ok(recv)
        });
        H3Response {
            incoming: Incoming::Response(response),
            ended: None,
            _keep: keep,
        }
    }
}

impl<R: Receive> H3Response<R> {
    pub fn answered(recv: R, keep: Keep) -> Self {
        H3Response {
            incoming: Incoming::Body(Box::new(H3Reader::new(recv))),
            ended: None,
            _keep: keep,
        }
    }
}

impl<R: Receive> AsyncRead for H3Response<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(ended) = &this.ended
            && ended.poll_ended(cx)
        {
            if let Incoming::Body(reader) = &mut this.incoming {
                reader.stop_sending();
            }
            this.incoming = Incoming::Ended;
            return Poll::Ready(Ok(()));
        }
        loop {
            match &mut this.incoming {
                Incoming::Response(response) => match ready!(response.as_mut().poll(cx)) {
                    Ok(recv) => this.incoming = Incoming::Body(Box::new(H3Reader::new(recv))),
                    Err(err) => {
                        this.incoming = Incoming::Failed;
                        return Poll::Ready(Err(err));
                    }
                },
                Incoming::Body(reader) => return reader.poll_read(cx, buf).map_err(h3_io_error),
                Incoming::Failed => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
                Incoming::Ended => return Poll::Ready(Ok(())),
            }
        }
    }
}

pub struct H3Body<R = RecvStream, S: Transmit = SendStream> {
    read: H3Response<R>,
    write: H3Writer<S>,
}

impl<R: Receive, S: Transmit> H3Body<R, S> {
    pub fn new(read: H3Response<R>, write: H3Writer<S>) -> Self {
        H3Body { read, write }
    }
}

impl H3Body {
    /// Shutdown ends the whole stream rather than half of it, as Chromium cancels a stream:
    /// once every byte written is acknowledged, or after `crate::RESET_DRAIN`, RESET_STREAM
    /// H3_REQUEST_CANCELLED without a FIN, STOP_SENDING asks the server to drop its side, and
    /// reads end.
    pub fn without_half_close(self) -> Self {
        let ended = Arc::new(Ended::default());
        let mut read = self.read;
        read.ended = Some(ended.clone());
        H3Body {
            read,
            write: self.write.ending(ended),
        }
    }
}

impl<R: Receive, S: Transmit> AsyncRead for H3Body<R, S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().read).poll_read(cx, buf)
    }
}

impl<R: Receive, S: Transmit> AsyncWrite for H3Body<R, S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().write).poll_write(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().write).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().write).poll_shutdown(cx)
    }
}

impl<R: Receive, S: Transmit> Stream for H3Body<R, S> {
    concord_common::stream_policy!(own: into_split;
        default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer,
            tcp, peer_addr, needs_handshake, direct, into_tcp, write_closed);

    fn into_split(self: Box<Self>) -> (BoxRead, BoxWrite) {
        (Box::new(self.read), Box::new(self.write))
    }
}
