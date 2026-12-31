use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, ReadBuf};

/// One byte of a framed header; the end of the stream there is an unexpected one.
pub(crate) fn poll_byte<R: AsyncRead + Unpin + ?Sized>(
    io: &mut R,
    cx: &mut Context<'_>,
) -> Poll<io::Result<u8>> {
    let mut byte = [0u8; 1];
    let mut window = ReadBuf::new(&mut byte);
    ready!(Pin::new(io).poll_read(cx, &mut window))?;
    match window.filled().first() {
        Some(value) => Poll::Ready(Ok(*value)),
        None => Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into())),
    }
}

/// At most the `left` bytes of a frame; the end of the stream inside it is an unexpected one.
pub(crate) fn poll_within<R: AsyncRead + Unpin + ?Sized>(
    io: &mut R,
    cx: &mut Context<'_>,
    buf: &mut ReadBuf<'_>,
    left: &mut usize,
) -> Poll<io::Result<()>> {
    let take = (*left).min(buf.remaining());
    if take == 0 {
        return Poll::Ready(Ok(()));
    }
    let mut window = ReadBuf::new(buf.initialize_unfilled_to(take));
    ready!(Pin::new(io).poll_read(cx, &mut window))?;
    let got = window.filled().len();
    if got == 0 {
        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
    }
    buf.advance(got);
    *left -= got;
    Poll::Ready(Ok(()))
}

/// False is an end of stream before the first byte of `buf`; a later one is an error.
pub(crate) fn poll_fill<R: AsyncRead + Unpin + ?Sized>(
    io: &mut R,
    cx: &mut Context<'_>,
    buf: &mut [u8],
    have: &mut usize,
) -> Poll<io::Result<bool>> {
    while let Some(rest) = buf.get_mut(*have..).filter(|rest| !rest.is_empty()) {
        let mut window = ReadBuf::new(rest);
        ready!(Pin::new(&mut *io).poll_read(cx, &mut window))?;
        let got = window.filled().len();
        if got == 0 {
            return Poll::Ready(match *have {
                0 => Ok(false),
                _ => Err(io::ErrorKind::UnexpectedEof.into()),
            });
        }
        *have += got;
    }
    Poll::Ready(Ok(true))
}
