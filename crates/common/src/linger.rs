//! Closing a connection while the peer may still be sending.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::io::{
    AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, Empty, ReadBuf, empty, sink,
};
use tokio::sync::oneshot;

use crate::resets::Ticket;
use crate::{BoxRead, BoxStream, BoxWrite, Stream, Tasks};

const LINGER_TIME: Duration = Duration::from_millis(500);
const LINGER_BYTES: u64 = 256 << 10;
/// How long what a dropped stream or session still has to send may take, and its peer to close.
pub const DRAIN_TIMEOUT: Duration = Duration::from_secs(30);

/// `io`, read on once dropped after a shutdown until the peer closes, [`DRAIN_TIMEOUT`] or a reset;
/// as it is without a `ticket`. A socket closed over unread data loses what the peer has not read.
pub fn until_closed(io: BoxStream, tasks: &Tasks, ticket: Option<Ticket>) -> BoxStream {
    let Some(ticket) = ticket else {
        return io;
    };
    let (shut, ended) = oneshot::channel();
    let rest: Rest<BoxStream> = |io| Box::new(std::mem::replace(io, Box::new(empty())));
    let reading = Reading(tasks.clone(), ticket, ended);
    Box::new(UntilClosed(io, Some(shut), Some((reading, rest))))
}

/// The whole stream or one half, with what tells that the write direction was shut down and what
/// reads on. The first dropped unused closes at once: the peer may have part of a frame.
struct UntilClosed<T>(T, Option<oneshot::Sender<()>>, Option<(Reading, Rest<T>)>);

struct Reading(Tasks, Ticket, oneshot::Receiver<()>);

type Rest<T> = fn(&mut T) -> BoxRead;

impl<T: AsyncRead + Unpin> AsyncRead for UntilClosed<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for UntilClosed<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().0).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().0).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.0.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(Pin::new(&mut this.0).poll_shutdown(cx))?;
        let _ = this.1.take().map(|shut| shut.send(()));
        Poll::Ready(Ok(()))
    }
}

impl<T> Drop for UntilClosed<T> {
    fn drop(&mut self) {
        let Some((Reading(tasks, ticket, mut ended), rest)) = self.2.take() else {
            return;
        };
        let mut io = rest(&mut self.0);
        tasks.spawn(async move {
            let closed = async { tokio::io::copy(&mut io, &mut sink()).await };
            tokio::select! {
                () = ticket.reset() => {}
                Err(_) = &mut ended => {}
                _ = tokio::time::timeout(DRAIN_TIMEOUT, closed) => {}
            }
        });
    }
}

impl Stream for UntilClosed<BoxStream> {
    crate::stream_policy!(0;
        forward: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer, tcp, peer_addr, needs_handshake, direct, write_closed;
        own: into_split;
        default: into_tcp);

    fn into_split(mut self: Box<Self>) -> (BoxRead, BoxWrite) {
        let (read, write) = std::mem::replace(&mut self.0, Box::new(empty())).into_split();
        let rest: Rest<BoxRead> = |io| std::mem::replace(io, Box::new(empty()));
        let reading = self.2.take().map(|(reading, _)| (reading, rest));
        let write = UntilClosed(write, self.1.take(), None);
        (Box::new(UntilClosed(read, None, reading)), Box::new(write))
    }
}

impl Stream for Empty {
    crate::stream_policy!(default: all);
}

/// Ends the write side of `io` and reads off what the peer still sends before the caller drops
/// it. Closing a socket with unread data resets the connection, and a Windows peer then loses a
/// reply it has received but not yet read (RFC 9112 section 9.6).
pub async fn linger<S: AsyncRead + AsyncWrite + Unpin + ?Sized>(io: &mut S) {
    let _ = tokio::time::timeout(LINGER_TIME, async {
        if io.shutdown().await.is_err() {
            return;
        }
        let mut rest = (&mut *io).take(LINGER_BYTES);
        let read = tokio::io::copy(&mut rest, &mut tokio::io::sink()).await;
        if matches!(read, Ok(LINGER_BYTES)) {
            // Closing now would reset at once; the peer keeps the rest of the time to read.
            std::future::pending::<()>().await;
        }
    })
    .await;
}

#[cfg(test)]
mod tests {
    use std::future::poll_fn;
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};

    use tokio::time::Instant;
    use tokio_util::sync::CancellationToken;

    use super::*;
    use crate::resets::Resets;
    use crate::stream_buffer::{BufferRequirements, ReadBufferOptions, StreamBuffer};
    use crate::sync::lock;

    #[tokio::test(start_paused = true)]
    async fn the_peer_reads_the_end_and_can_still_send_until_it_closes() {
        let (mut near, mut far) = tokio::io::duplex(1024);
        let start = Instant::now();
        let peer = async {
            let mut reply = Vec::new();
            far.read_to_end(&mut reply).await.unwrap();
            far.write_all(&[7; 4096]).await.unwrap();
            drop(far);
        };
        tokio::join!(linger(&mut near), peer);
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_peer_is_waited_for_no_longer_than_the_limit() {
        let (mut near, _far) = tokio::io::duplex(1024);
        let start = Instant::now();
        linger(&mut near).await;
        assert_eq!(start.elapsed(), LINGER_TIME);
    }

    #[tokio::test(start_paused = true)]
    async fn a_flooding_peer_is_read_up_to_the_allowance_and_then_waited_out() {
        const CHUNK: usize = 1024;
        let (mut near, mut far) = tokio::io::duplex(CHUNK);
        let start = Instant::now();
        let mut sent = 0;
        tokio::select! {
            () = linger(&mut near) => {}
            () = async {
                loop {
                    far.write_all(&[7; CHUNK]).await.unwrap();
                    sent += CHUNK;
                }
            } => {}
        }
        assert_eq!(start.elapsed(), LINGER_TIME);
        // The allowance, plus what fills the pipe once reading stops.
        assert_eq!(sent as u64, LINGER_BYTES + CHUNK as u64);
    }

    fn owned(resets: &Resets) -> (BoxStream, tokio::io::DuplexStream, CancellationToken) {
        let (near, far) = tokio::io::duplex(1024);
        let stop = CancellationToken::new();
        let tasks = Tasks::current(Default::default(), stop.clone());
        let near = until_closed(Box::new(near), &tasks, Some(resets.ticket()));
        (near, far, stop)
    }

    /// How long the peer can still write once both halves are dropped.
    async fn read_for(near: BoxStream, mut far: tokio::io::DuplexStream) -> Duration {
        let start = Instant::now();
        let (read, mut write) = near.into_split();
        write.shutdown().await.unwrap();
        drop((read, write));
        while far.write_all(&[7; 4096]).await.is_ok() {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        start.elapsed()
    }

    #[tokio::test(start_paused = true)]
    async fn a_peer_that_never_closes_is_read_for_the_drain_time() {
        let (near, far, _stop) = owned(&Resets::default());
        let read = read_for(near, far).await;
        assert!(read >= DRAIN_TIMEOUT && read <= DRAIN_TIMEOUT + Duration::from_secs(1));
    }

    #[tokio::test(start_paused = true)]
    async fn a_reset_or_a_stop_ends_the_reading_at_once() {
        for stops in [false, true] {
            let resets = Resets::default();
            let (near, far, stop) = owned(&resets);
            let end = async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                if stops { stop.cancel() } else { resets.bump() }
            };
            let (read, ()) = tokio::join!(read_for(near, far), end);
            assert!(read < Duration::from_secs(7), "{stops} {read:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_write_direction_never_shut_down_closes_at_once() {
        for split in [false, true] {
            for read_first in [false, true] {
                let (mut near, mut far, _stop) = owned(&Resets::default());
                near.write_all(b"part").await.unwrap();
                let start = Instant::now();
                if split {
                    let (read, write) = near.into_split();
                    if read_first {
                        drop(read);
                        drop(write);
                    } else {
                        drop(write);
                        drop(read);
                    }
                } else {
                    drop(near);
                }
                let mut taken = Vec::new();
                far.read_to_end(&mut taken).await.unwrap();
                assert_eq!(taken, b"part");
                assert!(far.write_all(b"late").await.is_err());
                assert_eq!(start.elapsed(), Duration::ZERO, "{split} {read_first}");
            }
        }
    }

    /// Answers every `Stream` method in a way the defaults do not.
    #[derive(Default)]
    struct Owning(Arc<Mutex<Vec<&'static str>>>);

    impl AsyncRead for Owning {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            panic!("a copying read");
        }
    }

    impl AsyncWrite for Owning {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            panic!("a copying write");
        }

        fn poll_write_vectored(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            bufs: &[io::IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            lock(&self.0).push("vectored");
            Poll::Ready(Ok(bufs.iter().map(|buf| buf.len()).sum()))
        }

        fn is_write_vectored(&self) -> bool {
            true
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    const ROOM: BufferRequirements = BufferRequirements {
        mtu: 1400,
        front: 21,
        rear: 17,
        extra: 5,
    };

    impl Stream for Owning {
        crate::stream_policy!(
            own: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer, peer_addr, needs_handshake;
            default: tcp, direct, into_split, into_tcp, write_closed);

        fn read_requirements(&self) -> BufferRequirements {
            ROOM
        }

        fn write_requirements(&self) -> BufferRequirements {
            ROOM
        }

        fn poll_read_buffer(
            &mut self,
            _cx: &mut Context<'_>,
            _options: ReadBufferOptions,
        ) -> Poll<io::Result<StreamBuffer>> {
            lock(&self.0).push("owned read");
            Poll::Ready(Ok(StreamBuffer::default()))
        }

        fn poll_write_buffer(
            &mut self,
            _cx: &mut Context<'_>,
            _buffer: &mut StreamBuffer,
        ) -> Poll<io::Result<usize>> {
            lock(&self.0).push("owned write");
            Poll::Ready(Ok(0))
        }

        fn peer_addr(&self) -> Option<SocketAddr> {
            Some(([192, 0, 2, 1], 443).into())
        }

        fn needs_handshake(&self) -> bool {
            true
        }
    }

    #[tokio::test]
    async fn every_capability_of_the_stream_beneath_is_passed_on() {
        let (tasks, resets) = (
            Tasks::current(Default::default(), Default::default()),
            Resets::default(),
        );
        let beneath = Owning::default();
        let calls = beneath.0.clone();
        let mut near = until_closed(Box::new(beneath), &tasks, Some(resets.ticket()));
        assert_eq!(near.read_requirements(), ROOM);
        assert_eq!(near.write_requirements(), ROOM);
        assert_eq!(near.peer_addr(), Some(([192, 0, 2, 1], 443).into()));
        assert!(near.needs_handshake() && near.is_write_vectored());
        let options = ReadBufferOptions::for_copy(ROOM, ROOM).unwrap();
        poll_fn(|cx| near.poll_read_buffer(cx, options))
            .await
            .unwrap();
        let mut buffer = StreamBuffer::default();
        poll_fn(|cx| near.poll_write_buffer(cx, &mut buffer))
            .await
            .unwrap();
        let parts = [io::IoSlice::new(b"head"), io::IoSlice::new(b"body")];
        assert_eq!(near.write_vectored(&parts).await.unwrap(), 8);
        let (_read, mut write) = near.into_split();
        assert!(write.is_write_vectored());
        assert_eq!(write.write_vectored(&parts).await.unwrap(), 8);
        assert_eq!(
            *lock(&calls),
            ["owned read", "owned write", "vectored", "vectored"]
        );

        let (tcp, _far) = concord_test_support::tcp_pair().await;
        let near = until_closed(Box::new(tcp), &tasks, Some(resets.ticket()));
        assert!(near.tcp(crate::IoSide::Read).is_some());
    }

    /// The answer comes before the close and stays unread, or comes after it.
    #[tokio::test]
    async fn an_unread_or_late_answer_costs_the_peer_nothing() {
        const SENT: usize = 256 << 10;
        for late in [false, true] {
            let (near, mut far) = concord_test_support::tcp_pair().await;
            let tasks = Tasks::current(Default::default(), Default::default());
            let mut near = until_closed(Box::new(near), &tasks, Some(Resets::default().ticket()));
            if !late {
                far.write_all(b"answer").await.unwrap();
            }
            near.write_all(&vec![7; 64 << 10]).await.unwrap();
            let (read, mut write) = near.into_split();
            drop(read);
            let sent = async move {
                write.write_all(&vec![7; SENT - (64 << 10)]).await.unwrap();
                write.shutdown().await.unwrap();
            };
            let taken = async {
                let mut taken = vec![0; 1024];
                far.read_exact(&mut taken).await.unwrap();
                tokio::time::sleep(Duration::from_millis(50)).await;
                far.write_all(b"answer").await.unwrap();
                tokio::time::sleep(Duration::from_millis(50)).await;
                far.read_to_end(&mut taken).await.map(|_| taken.len())
            };
            let ((), taken) = tokio::join!(sent, taken);
            assert_eq!(taken.unwrap(), SENT, "late {late}");
        }
    }
}
