mod browser;
mod config;
mod h1;
mod h3;
mod packet_up;
mod padding;
mod request;
pub(crate) mod server;
mod transport;

use std::any::Any;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll, ready};

use concord_common::idle::hold_all;
use concord_common::resets::Resets;
use concord_common::stream_buffer::{self, BufferRequirements, StreamBuffer};
use concord_common::{BoxStream, Guarded, IdleConnections, Stream, Tasks};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio_util::task::AbortOnDropHandle;

use config::{Draw, Mode, SessionIds, Settings, effective_mode, session_id_generator};
pub use config::{XhttpClientOptions, XhttpOptions, XhttpReuse, XhttpSide};
use h1::Chunked;
use packet_up::{Launcher, PacketUp};
use request::RequestFactory;
pub use server::XhttpServer;
use transport::{Lease, Maker, Pending, ReuseManager, Transport};

use crate::DialFn;
use crate::h2io::H2Writer;
use crate::http1::invalid;
pub use h3::QuicDialFn;

#[derive(Clone)]
pub enum XhttpDial {
    Tcp(DialFn),
    Quic(QuicDialFn),
}

pub(crate) type BoxRead = Box<dyn AsyncRead + Send + Unpin>;
pub(crate) type BoxWrite = Box<dyn AsyncWrite + Send + Unpin>;

/// `download-settings`: a second server for the download half, with its own
/// request shape and connections.
#[derive(Clone)]
pub struct XhttpDownload {
    pub side: XhttpSide,
    pub dial: XhttpDial,
}

struct Side {
    factory: Arc<RequestFactory>,
    make: Maker,
    manager: Option<ReuseManager>,
}

impl Side {
    async fn download(
        &self,
        lease: &Lease,
        session: &str,
        scope: &crate::DialScope,
    ) -> io::Result<Pending> {
        let req = self.factory.stream_request("GET", session, false);
        lease.start_download(&req, scope).await
    }

    fn lease(&self, scope: &crate::DialScope) -> Lease {
        self.lease_streams(1, scope)
    }

    fn lease_streams(&self, need: usize, scope: &crate::DialScope) -> Lease {
        if scope.is_barred() {
            return Lease::owned((self.make)());
        }
        match &self.manager {
            Some(manager) => manager.lease(need),
            None => Lease::owned((self.make)()),
        }
    }
}

/// The client of one `xhttp` node. Each `dial` is one logical connection made of
/// HTTP requests, over its own HTTP/1.1 or HTTP/2 connection unless reuse
/// settings share them.
pub struct XhttpClient {
    mode: Mode,
    settings: Settings,
    ids: SessionIds,
    up: Side,
    down: Option<Side>,
    resets: Arc<Resets>,
    tasks: Tasks,
}

fn side(
    opts: XhttpOptions,
    settings: Settings,
    browser: &browser::Browser,
    dial: XhttpDial,
    tasks: &Tasks,
    windows: Option<concord_common::H2WindowLimit>,
    resets: &Arc<Resets>,
) -> io::Result<Side> {
    let XhttpSide {
        http1,
        stream_window,
        ..
    } = opts.side;
    let keep_alive = transport::keep_alive(opts.side.reuse.as_ref());
    let (tasks, resets) = (tasks.clone(), resets.clone());
    let make: Maker = match dial {
        XhttpDial::Tcp(dial) => Arc::new(move || {
            let (dial, tasks, resets) = (dial.clone(), tasks.clone(), resets.clone());
            Transport::within(
                http1,
                dial,
                keep_alive,
                tasks,
                windows,
                stream_window,
                resets,
            )
        }),
        XhttpDial::Quic(dial) => Arc::new(move || Transport::h3(dial.clone(), tasks.clone())),
    };
    let manager = opts
        .side
        .reuse
        .as_ref()
        .map(|reuse| ReuseManager::new(reuse, make.clone()))
        .transpose()?;
    Ok(Side {
        factory: Arc::new(RequestFactory::new(opts, settings, browser.clone())),
        make,
        manager,
    })
}

impl XhttpClient {
    pub fn with_windows(
        opts: XhttpOptions,
        dial: XhttpDial,
        download: Option<XhttpDownload>,
        tasks: Tasks,
        windows: Option<concord_common::H2WindowLimit>,
    ) -> io::Result<Arc<XhttpClient>> {
        let mode = effective_mode(&opts, download.is_some())?;
        if mode == Mode::StreamOne && download.is_some() {
            return Err(invalid(
                r#"xhttp mode "stream-one" cannot be used with download-settings"#,
            ));
        }
        let settings = Settings::resolve(&opts)?;
        let ids = session_id_generator(&opts)?;
        let browser = browser::Browser::new();
        let resets = Arc::default();
        let build = |opts, dial| {
            side(
                opts,
                settings.clone(),
                &browser,
                dial,
                &tasks,
                windows,
                &resets,
            )
        };
        let down = download
            .map(|download| {
                let opts = XhttpOptions {
                    side: download.side,
                    ..opts.clone()
                };
                build(opts, download.dial)
            })
            .transpose()?;
        let up = build(opts, dial)?;
        Ok(Arc::new(XhttpClient {
            mode,
            settings,
            ids,
            up,
            down,
            resets,
            tasks,
        }))
    }

    pub async fn dial(&self, scope: &crate::DialScope) -> io::Result<BoxStream> {
        match self.mode {
            Mode::StreamOne => self.dial_stream_one(scope).await,
            Mode::StreamUp => self.dial_stream_up(scope).await,
            Mode::PacketUp => self.dial_packet_up(scope).await,
        }
    }

    pub fn reset_sessions(&self) {
        self.resets.bump();
        if let Some(manager) = &self.up.manager {
            manager.reset();
        }
        if let Some(manager) = self.down.as_ref().and_then(|d| d.manager.as_ref()) {
            manager.reset();
        }
    }

    fn pools(&self) -> impl Iterator<Item = &dyn IdleConnections> {
        let sides = std::iter::once(&self.up).chain(&self.down);
        sides.filter_map(|side| Some(side.manager.as_ref()?.idle()))
    }

    async fn dial_stream_one(&self, scope: &crate::DialScope) -> io::Result<BoxStream> {
        let lease = self.up.lease(scope);
        let req = self
            .up
            .factory
            .stream_request(self.up.factory.uplink_method(), "", true);
        let (writer, pending) = lease.stream(&req, scope).await?;
        Ok(Box::new(XhttpConn::new(
            writer,
            checked(pending, "stream-one", |status| (200..300).contains(&status)),
            vec![Box::new(lease)],
        )))
    }

    /// The download request's answer, its lease, and the upload's own lease where the two
    /// directions do not share one connection.
    async fn open_session(
        &self,
        session: &str,
        scope: &crate::DialScope,
    ) -> io::Result<(Pending, Lease, Option<Lease>)> {
        Ok(match &self.down {
            Some(down) => {
                let lease = down.lease_streams(1, scope);
                let pending = down.download(&lease, session, scope).await?;
                (pending, lease, Some(self.up.lease(scope)))
            }
            None => {
                let lease = self.up.lease_streams(2, scope);
                let pending = self.up.download(&lease, session, scope).await?;
                (pending, lease, None)
            }
        })
    }

    async fn dial_stream_up(&self, scope: &crate::DialScope) -> io::Result<BoxStream> {
        let session = self.ids.generate();
        let (download, down_lease, up_lease) = self.open_session(&session, scope).await?;
        let req = self
            .up
            .factory
            .stream_request(self.up.factory.uplink_method(), &session, true);
        let upload = up_lease.as_ref().unwrap_or(&down_lease);
        let (writer, response) = upload.stream(&req, scope).await?;
        let failure = Arc::new(OnceLock::new());
        let watch = failure.clone();
        let task = self.tasks.spawn(async move {
            let outcome = match response.await {
                Ok((status, mut body)) => {
                    if (200..300).contains(&status) {
                        let mut sink = [0u8; 1024];
                        while matches!(body.read(&mut sink).await, Ok(n) if n > 0) {}
                        None
                    } else {
                        Some(io::Error::other(format!(
                            "xhttp stream-up upload bad status: {status}"
                        )))
                    }
                }
                Err(err) => Some(err),
            };
            if let Some(err) = outcome {
                let _ = watch.set(Arc::new(err));
            }
        });
        let mut keep: Vec<Box<dyn Send>> =
            vec![Box::new(AbortOnDropHandle::new(task)), Box::new(down_lease)];
        keep.extend(up_lease.map(|lease| Box::new(lease) as Box<dyn Send>));
        let mut conn = XhttpConn::new(
            writer,
            checked(download, "stream-up download", |status| status == 200),
            keep,
        );
        conn.write.failure = Some(failure);
        Ok(Box::new(conn))
    }

    async fn dial_packet_up(&self, scope: &crate::DialScope) -> io::Result<BoxStream> {
        let session = self.ids.generate();
        let (download, down_lease, up_lease) = self.open_session(&session, scope).await?;
        let mut upload = scope.clone();
        if let Some(env) = &mut upload.env {
            Arc::make_mut(env).resolver = env.session_resolver().clone();
        }
        let launcher = Launcher {
            factory: self.up.factory.clone(),
            transport: up_lease.unwrap_or_else(|| down_lease.companion()),
            scope: upload,
            session,
            interval: self.settings.sc_min_posts_interval_ms,
            resets: self.resets.clone(),
            tasks: self.tasks.clone(),
        };
        let writer = PacketUp::start(launcher, self.settings.sc_max_each_post_bytes.rand());
        Ok(Box::new(XhttpConn::new(
            Upload::Other(Box::new(writer)),
            checked(download, "packet-up download", |status| status == 200),
            vec![Box::new(down_lease)],
        )))
    }
}

impl IdleConnections for XhttpClient {
    fn keep(&self, keep: bool) {
        self.pools().for_each(|pool| pool.keep(keep));
    }

    fn hold(&self) -> Option<Arc<dyn Any + Send + Sync>> {
        hold_all(self.pools())
    }
}

fn checked(pending: Pending, what: &'static str, ok: fn(u16) -> bool) -> Pending {
    Box::pin(async move {
        let (status, body) = pending.await?;
        if !ok(status) {
            return Err(io::Error::other(format!(
                "xhttp {what} bad status: {status}"
            )));
        }
        Ok((status, body))
    })
}

/// The body of an upload request.
pub(crate) enum Upload {
    H1(Chunked<concord_common::BoxWrite>),
    H2(H2Writer),
    Other(BoxWrite),
}

impl Upload {
    fn writer(&mut self) -> Pin<&mut (dyn AsyncWrite + Send + Unpin)> {
        let writer: &mut (dyn AsyncWrite + Send + Unpin) = match self {
            Upload::H1(writer) => writer,
            Upload::H2(writer) => writer,
            Upload::Other(writer) => writer,
        };
        Pin::new(writer)
    }
}

impl AsyncWrite for Upload {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().writer().poll_write(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().writer().poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().writer().poll_shutdown(cx)
    }
}

enum Incoming {
    Waiting(Pending),
    Body(BoxRead),
    Failed(Arc<io::Error>),
}

struct XhttpWrite {
    writer: Upload,
    /// Why a stream-up upload was refused, which its next write reports.
    failure: Option<Arc<OnceLock<Arc<io::Error>>>>,
}

impl XhttpWrite {
    fn check(&self) -> io::Result<()> {
        match self.failure.as_ref().and_then(|failure| failure.get()) {
            Some(failure) => Err(concord_common::shared(failure)),
            None => Ok(()),
        }
    }
}

struct XhttpRead {
    incoming: Incoming,
}

/// One xhttp connection: writes go to the uplink requests, reads wait for the
/// download response headers and then stream its body.
struct XhttpConn {
    write: XhttpWrite,
    read: XhttpRead,
    /// The connection leases, which last until both halves are gone.
    keep: Vec<Box<dyn Send>>,
}

impl XhttpConn {
    fn new(writer: Upload, pending: Pending, keep: Vec<Box<dyn Send>>) -> XhttpConn {
        XhttpConn {
            write: XhttpWrite {
                writer,
                failure: None,
            },
            read: XhttpRead {
                incoming: Incoming::Waiting(pending),
            },
            keep,
        }
    }
}

impl AsyncRead for XhttpRead {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            match &mut this.incoming {
                Incoming::Waiting(pending) => match ready!(pending.as_mut().poll(cx)) {
                    Ok((_, body)) => this.incoming = Incoming::Body(body),
                    Err(err) => this.incoming = Incoming::Failed(Arc::new(err)),
                },
                Incoming::Body(body) => return Pin::new(body).poll_read(cx, buf),
                Incoming::Failed(failure) => {
                    return Poll::Ready(Err(concord_common::shared(failure)));
                }
            }
        }
    }
}

impl AsyncWrite for XhttpWrite {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.check()?;
        Pin::new(&mut self.get_mut().writer).poll_write(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().writer).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().writer).poll_shutdown(cx)
    }
}

impl AsyncRead for XhttpConn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().read).poll_read(cx, buf)
    }
}

impl AsyncWrite for XhttpConn {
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

impl Stream for XhttpConn {
    concord_common::stream_policy!(own: into_split, write_requirements, poll_write_buffer;
        default: read_requirements, poll_read_buffer, tcp, peer_addr, needs_handshake, direct, into_tcp, write_closed);

    fn write_requirements(&self) -> BufferRequirements {
        match &self.write.writer {
            Upload::H1(_) => Chunked::<concord_common::BoxWrite>::requirements(),
            Upload::H2(_) | Upload::Other(_) => BufferRequirements::default(),
        }
    }

    fn poll_write_buffer(
        &mut self,
        cx: &mut Context<'_>,
        buffer: &mut StreamBuffer,
    ) -> Poll<io::Result<usize>> {
        self.write.check()?;
        match &mut self.write.writer {
            Upload::H1(writer) => writer.poll_write_owned(cx, buffer),
            Upload::H2(writer) => writer.poll_owned_data(cx, buffer),
            Upload::Other(writer) => stream_buffer::poll_write_buffer(writer, cx, buffer),
        }
    }

    fn into_split(self: Box<Self>) -> (concord_common::BoxRead, concord_common::BoxWrite) {
        let XhttpConn { write, read, keep } = *self;
        let keep = Arc::new(Mutex::new(keep));
        (
            Box::new(Guarded::new(read, Some(keep.clone()))),
            Box::new(Guarded::new(write, Some(keep))),
        )
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use tokio::io::{AsyncWriteExt, duplex};

    use super::*;
    use crate::h2io::tests::{Tracked, TrackedIo, filled};

    struct Flag(Arc<AtomicBool>);

    impl Drop for Flag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn split_halves_run_independently_and_share_the_lease() {
        let (up_near, mut up_far) = duplex(1 << 16);
        let (mut down_far, down_near) = duplex(1 << 16);
        let released = Arc::new(AtomicBool::new(false));
        let pending: Pending = Box::pin(async move { Ok((200, Box::new(down_near) as BoxRead)) });
        let conn: BoxStream = Box::new(XhttpConn::new(
            Upload::Other(Box::new(up_near)),
            pending,
            vec![Box::new(Flag(released.clone()))],
        ));
        let (mut read, mut write) = conn.into_split();
        let writer = tokio::spawn(async move {
            write.write_all(b"up").await.unwrap();
            write.shutdown().await.unwrap();
            write
        });
        let mut sent = Vec::new();
        up_far.read_to_end(&mut sent).await.unwrap();
        assert_eq!(sent, b"up");
        down_far.write_all(b"down").await.unwrap();
        down_far.shutdown().await.unwrap();
        let mut got = Vec::new();
        read.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"down");
        drop(writer.await.unwrap());
        assert!(!released.load(Ordering::SeqCst));
        drop(read);
        assert!(released.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn packet_up_reuse_opens_another_connection_so_uploads_never_stall() {
        use std::sync::atomic::AtomicUsize;

        use bytes::Bytes;

        let connections = Arc::new(AtomicUsize::new(0));
        let (posted_tx, mut posted_rx) = tokio::sync::mpsc::unbounded_channel();
        let dial: DialFn = {
            let connections = connections.clone();
            Arc::new(move || {
                let connections = connections.clone();
                let posted_tx = posted_tx.clone();
                Box::pin(async move {
                    let (near, far) = duplex(1 << 20);
                    connections.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(async move {
                        let Ok(mut conn) = h2::server::Builder::new()
                            .max_concurrent_streams(2)
                            .handshake::<_, Bytes>(far)
                            .await
                        else {
                            return;
                        };
                        while let Some(Ok((request, mut respond))) = conn.accept().await {
                            let posted_tx = posted_tx.clone();
                            tokio::spawn(async move {
                                let is_get = request.method() == http::Method::GET;
                                let mut body = request.into_body();
                                if is_get {
                                    let Ok(mut send) = respond.send_response(
                                        http::Response::builder().status(200).body(()).unwrap(),
                                        false,
                                    ) else {
                                        return;
                                    };
                                    let _ = send.send_data(Bytes::from_static(b"d"), false);
                                    std::future::pending::<()>().await;
                                }
                                let mut got = Vec::new();
                                while let Some(Ok(chunk)) = body.data().await {
                                    got.extend_from_slice(&chunk);
                                    let _ = body.flow_control().release_capacity(chunk.len());
                                }
                                let _ = posted_tx.send(got);
                                let _ = respond.send_response(
                                    http::Response::builder().status(200).body(()).unwrap(),
                                    true,
                                );
                            });
                        }
                    });
                    Ok(Box::new(near) as BoxStream)
                })
            })
        };
        let opts = XhttpOptions {
            side: XhttpSide {
                host: "example.com".into(),
                path: "/xh".into(),
                reuse: Some(XhttpReuse::default()),
                ..XhttpSide::default()
            },
            request: XhttpClientOptions {
                mode: "packet-up".into(),
                ..XhttpClientOptions::default()
            },
            ..XhttpOptions::default()
        };
        let client = XhttpClient::with_windows(
            opts,
            XhttpDial::Tcp(dial),
            None,
            Tasks::current(Default::default(), Default::default()),
            None,
        )
        .unwrap();

        let mut conn1 = client.dial(&Default::default()).await.unwrap();
        let mut mark = [0u8; 1];
        conn1.read_exact(&mut mark).await.unwrap();
        assert_eq!(&mark, b"d");

        let mut conn2 = client.dial(&Default::default()).await.unwrap();
        conn2.read_exact(&mut mark).await.unwrap();
        assert_eq!(&mark, b"d");
        assert_eq!(connections.load(Ordering::SeqCst), 2);

        tokio::time::timeout(Duration::from_secs(2), async {
            conn1.write_all(b"hello").await.unwrap();
            conn1.shutdown().await.unwrap();
            assert_eq!(posted_rx.recv().await.as_deref(), Some(b"hello".as_slice()));
        })
        .await
        .expect("packet-up upload stalled behind another lease's GET");

        drop((conn1, conn2));
    }

    /// A client over HTTP/2 whose peer answers an upload with `status` and hands on its body.
    fn upload_client(
        mode: &str,
        status: u16,
    ) -> (
        Arc<XhttpClient>,
        Arc<Tracked>,
        tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
    ) {
        let tracked = Arc::new(Tracked::default());
        let (posted_tx, posted_rx) = tokio::sync::mpsc::unbounded_channel();
        let io = tracked.clone();
        let dial: DialFn = Arc::new(move || {
            let (near, far) = duplex(1 << 16);
            let near = TrackedIo::new(near, io.clone());
            let posted_tx = posted_tx.clone();
            tokio::spawn(async move {
                let mut conn = h2::server::handshake(far).await.unwrap();
                while let Some(Ok((request, mut respond))) = conn.accept().await {
                    let posted_tx = posted_tx.clone();
                    tokio::spawn(async move {
                        let upload = request.method() == http::Method::POST;
                        let answer = http::Response::builder()
                            .status(if upload { status } else { 200 })
                            .body(())
                            .unwrap();
                        let _send = respond.send_response(answer, false).unwrap();
                        let mut body = request.into_body();
                        let mut got = Vec::new();
                        while let Some(Ok(data)) = body.data().await {
                            got.extend_from_slice(&data);
                            let _ = body.flow_control().release_capacity(data.len());
                        }
                        if upload {
                            let _ = posted_tx.send(got);
                        }
                        std::future::pending::<()>().await;
                    });
                }
            });
            Box::pin(async move { Ok(Box::new(near) as BoxStream) })
        });
        let opts = XhttpOptions {
            side: XhttpSide {
                host: "example.com".into(),
                path: "/xh".into(),
                ..XhttpSide::default()
            },
            request: XhttpClientOptions {
                mode: mode.into(),
                ..XhttpClientOptions::default()
            },
            ..XhttpOptions::default()
        };
        let tasks = Tasks::current(Default::default(), Default::default());
        let client =
            XhttpClient::with_windows(opts, XhttpDial::Tcp(dial), None, tasks, None).unwrap();
        (client, tracked, posted_rx)
    }

    #[tokio::test]
    async fn an_upload_over_http2_sends_an_owned_buffer_without_copying_it() {
        for mode in ["stream-one", "stream-up"] {
            let (client, tracked, mut posted) = upload_client(mode, 200);
            let mut conn = client.dial(&Default::default()).await.unwrap();
            let payload: Vec<u8> = (0..8192).map(|n| (n % 251) as u8).collect();
            let mut buffer = filled(&payload);
            tracked.watch(buffer.as_slice());
            let upload = async {
                while !buffer.is_empty() {
                    std::future::poll_fn(|cx| conn.poll_write_buffer(cx, &mut buffer))
                        .await
                        .unwrap();
                }
                conn.shutdown().await.unwrap();
                posted.recv().await.unwrap()
            };
            let got = tokio::time::timeout(Duration::from_secs(10), upload)
                .await
                .expect("the upload did not arrive");
            assert_eq!(got, payload, "{mode}");
            // The codec may put the first KiB in the frame head's buffer.
            let direct = tracked.direct_bytes();
            assert!(direct >= payload.len() - 1024, "{mode} copied: {direct}");
        }
    }

    #[tokio::test]
    async fn an_owned_write_reports_why_a_stream_up_upload_was_refused() {
        let (client, _, _posted) = upload_client("stream-up", 403);
        let mut conn = client.dial(&Default::default()).await.unwrap();
        let mut buffer = StreamBuffer::default();
        let refused = async {
            loop {
                buffer = filled(b"data");
                let write = std::future::poll_fn(|cx| conn.poll_write_buffer(cx, &mut buffer));
                if let Err(err) = write.await {
                    break err;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        let err = tokio::time::timeout(Duration::from_secs(10), refused)
            .await
            .expect("the refused upload took every write");
        assert!(err.to_string().contains("bad status: 403"), "{err}");
        assert_eq!(buffer.as_slice(), b"data");
    }
}
