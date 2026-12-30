use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};
use std::time::Duration;

use concord_common::linger::DRAIN_TIMEOUT;
use concord_common::resets::Resets;
use futures_util::task::AtomicWaker;
use tokio::io::AsyncWrite;
use tokio::sync::Notify;

use super::config::{Draw, Range};
use super::request::RequestFactory;
use super::transport::Lease;

#[derive(Default)]
struct State {
    buf: Vec<u8>,
    failure: Option<Arc<io::Error>>,
    closed: bool,
    posting: bool,
}

struct Shared {
    state: Mutex<State>,
    data: Notify,
    close: Notify,
    space: AtomicWaker,
    max_bytes: usize,
}

pub(super) struct Launcher {
    pub factory: Arc<RequestFactory>,
    pub transport: Lease,
    pub scope: crate::DialScope,
    pub session: String,
    pub interval: Range,
    pub resets: Arc<Resets>,
    pub tasks: concord_common::Tasks,
}

fn lock(shared: &Shared) -> MutexGuard<'_, State> {
    concord_common::sync::lock(&shared.state)
}

/// The uplink of `packet-up`: bytes pile up for at least the minimum interval and
/// leave as numbered POSTs of at most `max_bytes`.
///
/// The upload task starts lazily on the first non-empty write, matching mihomo's
/// `DialPacketUp` / `PacketUpWriter.Write` (`transport/xhttp/client.go:596-608, 67-69`),
/// and `poll_shutdown` cancels any pending interval wait to flush buffered bytes
/// immediately, matching `PacketUpWriter.Close` (`transport/xhttp/client.go:89-101, 143-156`).
pub(crate) struct PacketUp {
    shared: Arc<Shared>,
    launcher: Option<Launcher>,
}

impl PacketUp {
    pub fn start(launcher: Launcher, max_bytes: usize) -> PacketUp {
        let shared = Arc::new(Shared {
            state: Mutex::new(State::default()),
            data: Notify::new(),
            close: Notify::new(),
            space: AtomicWaker::new(),
            max_bytes,
        });
        PacketUp {
            shared,
            launcher: Some(launcher),
        }
    }
}

impl Shared {
    async fn closed(&self) {
        let closing = self.close.notified();
        if !lock(self).closed {
            closing.await;
        }
    }
}

/// Once closed, it has [`DRAIN_TIMEOUT`] in all, the POST under way included, or until a reset.
async fn run_upload(shared: Arc<Shared>, up: Launcher) {
    let resets = up.resets.clone();
    let overdue = async {
        shared.closed().await;
        let ticket = resets.ticket();
        tokio::select! {
            () = ticket.reset() => io::ErrorKind::ConnectionAborted,
            () = tokio::time::sleep(DRAIN_TIMEOUT) => io::ErrorKind::TimedOut,
        }
    };
    let uploaded = tokio::select! {
        uploaded = upload_loop(&shared, up) => uploaded,
        kind = overdue => Err(kind.into()),
    };
    if let Err(failure) = uploaded {
        let mut state = lock(&shared);
        state.failure = Some(Arc::new(failure));
        state.buf.clear();
        drop(state);
        shared.space.wake();
    }
}

async fn upload_loop(shared: &Shared, up: Launcher) -> io::Result<()> {
    let mut seq: u64 = 0;
    loop {
        let closing = loop {
            let notified = shared.data.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let state = lock(shared);
                if !state.buf.is_empty() {
                    break state.closed;
                }
                if state.closed {
                    return Ok(());
                }
            }
            notified.await;
        };
        if !closing {
            let wait = Duration::from_millis(up.interval.rand() as u64);
            if !wait.is_zero() {
                let _ = tokio::time::timeout(wait, shared.closed()).await;
            }
        }
        let payload = {
            let mut state = lock(shared);
            state.posting = true;
            std::mem::take(&mut state.buf)
        };
        shared.space.wake();
        let (request, body) = up.factory.packet_request(&up.session, seq, payload)?;
        let status = up.transport.fixed(&request, body, &up.scope).await?;
        if status != 200 {
            return Err(io::Error::other(format!(
                "xhttp packet-up bad status: {status}"
            )));
        }
        seq += 1;
        lock(shared).posting = false;
        shared.space.wake();
    }
}

impl AsyncWrite for PacketUp {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let shared = &this.shared;
        let mut state = lock(shared);
        if let Some(failure) = &state.failure {
            return Poll::Ready(Err(concord_common::shared(failure)));
        }
        if state.closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let room = shared.max_bytes.saturating_sub(state.buf.len());
        if room == 0 {
            shared.space.register(cx.waker());
            return Poll::Pending;
        }
        let take = data.len().min(room);
        let Some(chunk) = data.get(..take).filter(|chunk| !chunk.is_empty()) else {
            return Poll::Ready(Ok(0));
        };
        state.buf.extend_from_slice(chunk);
        drop(state);
        if let Some(launcher) = this.launcher.take() {
            let tasks = launcher.tasks.clone();
            tasks.spawn(run_upload(shared.clone(), launcher));
        } else {
            shared.data.notify_one();
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let state = lock(&self.shared);
        if let Some(failure) = &state.failure {
            return Poll::Ready(Err(concord_common::shared(failure)));
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let shared = &this.shared;
        let mut state = lock(shared);
        if let Some(failure) = &state.failure {
            return Poll::Ready(Err(concord_common::shared(failure)));
        }
        state.closed = true;
        if state.buf.is_empty() && !state.posting {
            drop(state);
            this.launcher = None;
            return Poll::Ready(Ok(()));
        }
        shared.space.register(cx.waker());
        drop(state);
        shared.data.notify_one();
        shared.close.notify_waiters();
        Poll::Pending
    }
}

impl Drop for PacketUp {
    fn drop(&mut self) {
        lock(&self.shared).closed = true;
        self.shared.data.notify_one();
        self.shared.close.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use concord_common::{BoxStream, Tasks};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
    use tokio::time::Instant;
    use tokio_util::task::TaskTracker;

    use super::*;
    use crate::DialFn;
    use crate::xhttp::browser::Browser;
    use crate::xhttp::config::{Settings, XhttpClientOptions, XhttpOptions, XhttpSide};
    use crate::xhttp::transport::Transport;

    fn test_packet_up(interval_ms: usize) -> PacketUp {
        dialing(
            interval_ms,
            Arc::new(|| Box::pin(async { Err(io::Error::other("unused")) })),
        )
    }

    fn dialing(interval_ms: usize, dial: DialFn) -> PacketUp {
        let tasks = Tasks::current(Default::default(), Default::default());
        uploading(interval_ms, dial, false, Arc::default(), tasks)
    }

    fn uploading(
        interval_ms: usize,
        dial: DialFn,
        http1: bool,
        resets: Arc<Resets>,
        tasks: Tasks,
    ) -> PacketUp {
        let opts = XhttpOptions {
            side: XhttpSide {
                host: "cdn.example.com".into(),
                path: "/xh".into(),
                ..XhttpSide::default()
            },
            request: XhttpClientOptions {
                mode: "packet-up".into(),
                ..XhttpClientOptions::default()
            },
            ..XhttpOptions::default()
        };
        let settings = Settings::resolve(&opts).unwrap();
        let factory = Arc::new(RequestFactory::new(opts, settings, Browser::new()));
        let transport =
            Transport::within(http1, dial, None, tasks.clone(), None, 0, resets.clone());
        let launcher = Launcher {
            factory,
            transport: Lease::owned(transport),
            scope: crate::DialScope::default(),
            session: "session-1".into(),
            interval: Range::new(interval_ms, interval_ms),
            resets,
            tasks,
        };
        PacketUp::start(launcher, 1024)
    }

    #[tokio::test]
    async fn uploader_does_not_start_until_first_non_empty_write() {
        let mut idle = test_packet_up(30);
        assert!(idle.launcher.is_some());
        assert_eq!(idle.write(&[]).await.unwrap(), 0);
        assert!(idle.launcher.is_some());
        idle.shutdown().await.unwrap();
        assert!(idle.launcher.is_none());

        let mut active = test_packet_up(5_000);
        assert!(active.launcher.is_some());
        assert_eq!(active.write(b"hi").await.unwrap(), 2);
        assert!(active.launcher.is_none());
    }

    fn rejected() -> io::Error {
        concord_common::CoreError::Rejected("REJECT".into()).into()
    }

    #[tokio::test]
    async fn an_upload_concord_rejected_stays_its_own_on_every_later_call() {
        let direct: DialFn = Arc::new(|| Box::pin(async { Err(rejected()) }));
        let nested: DialFn = Arc::new(|| {
            Box::pin(async { Err(concord_common::error::context(rejected(), "upload")) })
        });
        for dial in [direct, nested] {
            let mut up = dialing(1, dial);
            assert_eq!(up.write(b"hi").await.unwrap(), 2);
            let first = tokio::time::timeout(Duration::from_secs(5), up.shutdown())
                .await
                .expect("packet-up shutdown timed out")
                .unwrap_err();
            let again = up.flush().await.unwrap_err();
            for err in [first, again] {
                assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused, "{err}");
                assert!(!concord_common::is_refused(&err), "{err}");
            }
        }
    }
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Server {
        /// Never answers a POST.
        Silent,
        /// Answers each at once and never ends the answer.
        Endless,
        /// Answers the first in full after 20 s and no other.
        Slow,
    }

    const SLOW: Duration = Duration::from_secs(20);

    async fn serve_h1(mut conn: DuplexStream, server: Server) {
        let mut buf = [0u8; 4096];
        let mut answered = false;
        while matches!(conn.read(&mut buf).await, Ok(n) if n > 0) {
            let answer: &[u8] = match server {
                Server::Endless => b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n",
                Server::Slow if !answered => {
                    tokio::time::sleep(SLOW).await;
                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
                }
                _ => continue,
            };
            answered = true;
            let _ = conn.write_all(answer).await;
        }
    }

    async fn serve_h2(conn: DuplexStream, server: Server) {
        let mut conn = h2::server::handshake(conn).await.unwrap();
        let mut held = Vec::new();
        while let Some(Ok((_, mut respond))) = conn.accept().await {
            let first = held.is_empty();
            let ok = http::Response::new(());
            held.push(match server {
                Server::Endless => {
                    let body: h2::SendStream<Bytes> = respond.send_response(ok, false).unwrap();
                    Box::new((respond, body)) as Box<dyn Send>
                }
                Server::Slow if first => {
                    tokio::spawn(async move {
                        tokio::time::sleep(SLOW).await;
                        respond.send_response(ok, true).unwrap();
                    });
                    Box::new(())
                }
                _ => Box::new(respond),
            });
        }
    }

    /// A stream with two POSTs' worth written, and what ends once its upload has let go.
    async fn stuck(http1: bool, server: Server, resets: Arc<Resets>) -> (PacketUp, TaskTracker) {
        let dial: DialFn = Arc::new(move || {
            Box::pin(async move {
                let (near, far) = duplex(1 << 16);
                if http1 {
                    tokio::spawn(serve_h1(far, server));
                } else {
                    tokio::spawn(serve_h2(far, server));
                }
                Ok(Box::new(near) as BoxStream)
            })
        });
        let tracker = TaskTracker::new();
        let tasks = Tasks::current(tracker.clone(), Default::default());
        let mut up = uploading(1, dial, http1, resets, tasks);
        up.write_all(&[1; 1024]).await.unwrap();
        up.write_all(&[2; 1024]).await.unwrap();
        tracker.close();
        (up, tracker)
    }

    const CASES: [(bool, Server); 6] = [
        (true, Server::Silent),
        (true, Server::Endless),
        (true, Server::Slow),
        (false, Server::Silent),
        (false, Server::Endless),
        (false, Server::Slow),
    ];

    fn about(waited: Duration, expected: Duration) -> bool {
        waited >= expected && waited < expected + Duration::from_secs(1)
    }

    #[tokio::test(start_paused = true)]
    async fn a_closed_upload_lets_go_of_a_post_that_never_ends() {
        for (http1, server) in CASES {
            let (up, uploading) = stuck(http1, server, Arc::default()).await;
            let closed = Instant::now();
            drop(up);
            tokio::time::timeout(DRAIN_TIMEOUT * 4, uploading.wait())
                .await
                .unwrap_or_else(|_| panic!("{server:?}, http1 {http1}: never let go"));
            let waited = closed.elapsed();
            assert!(
                about(waited, DRAIN_TIMEOUT),
                "{server:?}, http1 {http1}: {waited:?}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_shutdown_ends_when_the_upload_gives_up() {
        for (http1, server) in CASES {
            let (mut up, _uploading) = stuck(http1, server, Arc::default()).await;
            let closed = Instant::now();
            let ended = tokio::time::timeout(DRAIN_TIMEOUT * 4, up.shutdown()).await;
            let err = ended.expect("the shutdown never ended").unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
            assert!(about(closed.elapsed(), DRAIN_TIMEOUT));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_reset_ends_only_the_upload_of_a_closed_stream() {
        for (http1, server) in CASES {
            let resets = Arc::<Resets>::default();
            let (up, uploading) = stuck(http1, server, resets.clone()).await;
            resets.bump();
            let open = tokio::time::timeout(DRAIN_TIMEOUT * 4, uploading.wait()).await;
            assert!(
                open.is_err(),
                "{server:?}, http1 {http1}: an open stream was cut"
            );

            let closed = Instant::now();
            drop(up);
            tokio::time::sleep(Duration::from_secs(5)).await;
            assert!(!uploading.is_empty(), "{server:?}, http1 {http1}");
            resets.bump();
            uploading.wait().await;
            assert!(about(closed.elapsed(), Duration::from_secs(5)));
        }
    }
}
