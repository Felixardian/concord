use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use concord_common::layered::{HeadRead, ReadLayer};
use tokio::io::{AsyncRead, ReadBuf};

/// Reads and drops a server's reply along with the first payload: `N` bytes, and as many more
/// as the check of those says. A server may hold the reply back until its target speaks, so
/// waiting for it would stall a client that speaks first.
pub(crate) enum ReplyHead<const N: usize> {
    Head {
        buf: [u8; N],
        have: usize,
        check: fn([u8; N]) -> io::Result<usize>,
    },
    Skip(usize),
    Done,
}

pub(crate) fn skip_reply<S, const N: usize>(
    inner: S,
    check: fn([u8; N]) -> io::Result<usize>,
) -> HeadRead<S, ReplyHead<N>> {
    let reply = ReplyHead::Head {
        buf: [0; N],
        have: 0,
        check,
    };
    HeadRead::new(inner, reply)
}

#[cfg(feature = "server")]
pub(crate) fn no_reply<S, const N: usize>(inner: S) -> HeadRead<S, ReplyHead<N>> {
    HeadRead::new(inner, ReplyHead::Done)
}

fn poll_some<R: AsyncRead + Unpin + ?Sized>(
    inner: &mut R,
    cx: &mut Context<'_>,
    out: &mut [u8],
) -> Poll<io::Result<usize>> {
    let mut read = ReadBuf::new(out);
    ready!(Pin::new(inner).poll_read(cx, &mut read))?;
    match read.filled().len() {
        0 => Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into())),
        count => Poll::Ready(Ok(count)),
    }
}

impl<const N: usize> ReadLayer for ReplyHead<N> {
    fn finished(&self) -> bool {
        matches!(self, ReplyHead::Done)
    }

    fn poll_read<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        inner: &mut R,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            let left = match self {
                ReplyHead::Done => return Pin::new(inner).poll_read(cx, out),
                ReplyHead::Head { buf, have, check } => {
                    let rest = buf.get_mut(*have..).unwrap_or_default();
                    *have += ready!(poll_some(inner, cx, rest))?;
                    if *have < N {
                        continue;
                    }
                    check(*buf)?
                }
                ReplyHead::Skip(left) => {
                    let mut scratch = [0; 256];
                    let take = (*left).min(scratch.len());
                    let skipped = scratch.get_mut(..take).unwrap_or_default();
                    *left - ready!(poll_some(inner, cx, skipped))?
                }
            };
            *self = match left {
                0 => ReplyHead::Done,
                left => ReplyHead::Skip(left),
            };
        }
    }
}
