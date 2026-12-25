use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use concord_common::{BoxStream, CoreError, H2WindowLimit, Tasks};
use concord_quic::QuicConn;
use concord_transport::h2io::{
    H2Conn, ResponseCheck, StreamGuard, client_builder_within, h2_io_error, reserve_stream,
    spawn_handshake,
};
use concord_transport::h3io::{H3Body, H3Conn, H3Response, H3Writer, h3_io_error};
use concord_transport::session_pool::Pooled;
use http::{Request, StatusCode};
use tokio::sync::Notify;
use tokio::time::{Instant, timeout};

const ANSWER_TIMEOUT: Duration = Duration::from_secs(30);
const PING_INTERVAL: Duration = Duration::from_secs(30);
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const HEALTH_INTERVAL: Duration = Duration::from_secs(7);
const MAX_FIELD_SECTION: u64 = 10 << 20;

enum Carrier {
    H2(H2Conn),
    H3(Box<H3Conn>),
}

/// One HTTP/2 or HTTP/3 connection to the server.
pub(super) struct Session {
    carrier: Carrier,
    streams: Arc<AtomicUsize>,
    /// Told of each 200, which puts the next health check off.
    answered: Arc<Notify>,
    /// Told of each stream that ends, which starts the idle time over.
    released: Arc<Notify>,
    tasks: Tasks,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.wake_tending();
    }
}

/// What a stream holds until it is dropped.
struct Lease {
    session: Arc<Session>,
    _counted: StreamGuard,
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.session.released.notify_one();
    }
}

fn judge(status: StatusCode) -> io::Result<()> {
    match status {
        StatusCode::OK => Ok(()),
        StatusCode::PROXY_AUTHENTICATION_REQUIRED => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "trusttunnel server refused the credentials (407)",
        )),
        other => {
            Err(CoreError::TargetRefused(format!("trusttunnel CONNECT failed: {other}")).into())
        }
    }
}

impl Session {
    pub(super) async fn over_h2(
        io: BoxStream,
        windows: Option<H2WindowLimit>,
        tasks: &Tasks,
        streams: Arc<AtomicUsize>,
    ) -> io::Result<Session> {
        let builder = client_builder_within(windows);
        let conn = spawn_handshake(&builder, io, tasks, Some(PING_INTERVAL)).await?;
        Ok(Session::new(Carrier::H2(conn), tasks, streams))
    }

    pub(super) async fn over_h3(
        quic: QuicConn,
        tasks: &Tasks,
        streams: Arc<AtomicUsize>,
    ) -> io::Result<Session> {
        let made = ::h3::client::builder()
            .send_grease(false)
            .max_field_section_size(MAX_FIELD_SECTION)
            .build(h3_quinn::Connection::new(quic.conn.clone()))
            .await
            .map_err(h3_io_error)?;
        let h3 = H3Conn::spawn(quic.conn.clone(), made, quic, tasks);
        Ok(Session::new(Carrier::H3(Box::new(h3)), tasks, streams))
    }

    fn new(carrier: Carrier, tasks: &Tasks, streams: Arc<AtomicUsize>) -> Session {
        Session {
            carrier,
            streams,
            answered: Arc::default(),
            released: Arc::default(),
            tasks: tasks.clone(),
        }
    }

    /// Whether the connection takes another stream.
    pub(super) fn usable(&self) -> bool {
        match &self.carrier {
            Carrier::H2(h2) => {
                !h2.activity().reset_unanswered() && h2.has_room(self.streams().saturating_add(1))
            }
            Carrier::H3(h3) => h3.takes_streams(),
        }
    }

    /// Opens a stream and returns it before the server has answered, as mihomo does; an answer
    /// other than 200 fails its reads.
    pub(super) async fn open(
        self: Arc<Self>,
        request: Request<()>,
        counted: StreamGuard,
    ) -> io::Result<BoxStream> {
        let answered = self.answered.clone();
        let check: ResponseCheck = Box::new(move |head| {
            judge(head.status)?;
            answered.notify_one();
            Ok(())
        });
        match &self.carrier {
            Carrier::H2(h2) => {
                let requests = h2.requests()?.ready().await.map_err(h2_io_error)?;
                let deadline = Instant::now() + ANSWER_TIMEOUT;
                let body = h2.open(requests, request, deadline, check, &self.tasks)?;
                Ok(Box::new(body.holding(Lease {
                    session: self,
                    _counted: counted,
                })))
            }
            Carrier::H3(h3) => {
                let (send, recv) = h3.send(request).await.map_err(h3_io_error)?.split();
                let keep = Arc::new(Lease {
                    session: self,
                    _counted: counted,
                });
                let writer = H3Writer::new(send, keep.clone());
                let reader = H3Response::new(recv, check, keep);
                Ok(Box::new(H3Body::new(reader, writer)))
            }
        }
    }

    async fn check(&self, request: Request<()>) -> io::Result<()> {
        let status = match &self.carrier {
            Carrier::H2(h2) => {
                let mut requests = h2.requests()?.ready().await.map_err(h2_io_error)?;
                let (response, _) = requests.send_request(request, true).map_err(h2_io_error)?;
                response.await.map_err(h2_io_error)?.status()
            }
            Carrier::H3(h3) => {
                let mut stream = h3.send(request).await.map_err(h3_io_error)?;
                stream.finish().await.map_err(h3_io_error)?;
                stream.recv_response().await.map_err(h3_io_error)?.status()
            }
        };
        judge(status)
    }

    /// Starts what looks after the connection while anything holds it: the health check, whose
    /// outcome mihomo ignores (`client.go:132`), or else what closes an HTTP/2 connection that has
    /// had no stream for a while (`client.go:112`). QUIC has an idle timeout of its own.
    pub(super) fn tend(self: &Arc<Self>, health: Option<Request<()>>) {
        let session = Arc::downgrade(self);
        let open = move || session.upgrade().filter(|session| !session.is_closed());
        if let Some(request) = health {
            let answered = self.answered.clone();
            self.tasks.spawn(async move {
                loop {
                    let due = timeout(HEALTH_INTERVAL, answered.notified()).await.is_err();
                    let Some(session) = open() else { return };
                    if due {
                        let _ = timeout(HEALTH_INTERVAL, session.check(request.clone())).await;
                    }
                }
            });
        } else if matches!(self.carrier, Carrier::H2(_)) {
            let released = self.released.clone();
            self.tasks.spawn(async move {
                loop {
                    let idle = timeout(IDLE_TIMEOUT, released.notified()).await.is_err();
                    let Some(session) = open() else { return };
                    if idle && session.streams() == 0 {
                        session.close();
                        return;
                    }
                }
            });
        }
    }

    /// Lets the task [`Self::tend`] started see that the connection is gone.
    fn wake_tending(&self) {
        self.answered.notify_one();
        self.released.notify_one();
    }
}

impl Pooled for Session {
    fn reserve(&self) -> StreamGuard {
        reserve_stream(&self.streams)
    }

    fn streams(&self) -> usize {
        self.streams.load(Ordering::Relaxed)
    }

    fn is_closed(&self) -> bool {
        match &self.carrier {
            Carrier::H2(h2) => h2.is_closed(),
            Carrier::H3(h3) => h3.is_closed(),
        }
    }

    fn close(&self) {
        match &self.carrier {
            Carrier::H2(h2) => h2.close(),
            Carrier::H3(h3) => h3.close(),
        }
        self.wake_tending();
    }
}
