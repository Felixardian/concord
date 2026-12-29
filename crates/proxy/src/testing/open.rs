use std::future::poll_fn;
use std::io;
use std::mem::MaybeUninit;
use std::pin::Pin;
use std::task::ready;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, DuplexStream, ReadBuf};

pub(crate) fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// Sends `wire` through a pipe too small for a full chunk, so that most reads end inside one.
pub(crate) fn trickle(mut far: DuplexStream, wire: Vec<u8>) {
    tokio::spawn(async move {
        far.write_all(&wire).await?;
        far.shutdown().await
    });
}

pub(crate) async fn read_with<R>(reader: &mut R, sizes: &[usize]) -> io::Result<Vec<u8>>
where
    R: AsyncRead + Unpin,
{
    let mut got = Vec::new();
    for &size in sizes.iter().cycle() {
        let mut buf = vec![0; size];
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        got.extend(buf.drain(..n));
    }
    Ok(got)
}

pub(crate) struct Refused {
    pub(crate) error: io::Error,
    pub(crate) filled: usize,
    /// Bytes of the caller's memory that were written to, which only a chunk opened there does.
    pub(crate) touched: usize,
}

pub(crate) async fn refused<R: AsyncRead + Unpin>(reader: &mut R, size: usize) -> Refused {
    poll_fn(|cx| {
        let mut memory = vec![MaybeUninit::uninit(); size];
        let mut buf = ReadBuf::uninit(&mut memory);
        let read = ready!(Pin::new(&mut *reader).poll_read(cx, &mut buf));
        Refused {
            error: read.expect_err("the chunk was altered"),
            filled: buf.filled().len(),
            touched: buf.initialized().len(),
        }
        .into()
    })
    .await
}
