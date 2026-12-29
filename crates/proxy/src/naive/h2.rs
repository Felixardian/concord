use std::io;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use concord_common::linger::until_closed;
use concord_common::resets::Ticket;
use concord_common::{BoxStream, DialCx, Tasks};
use concord_transport::h2io::{
    H2Body, H2Conn, Incoming, ResponseCheck, checked_handshake, h2_io_error,
};
use h2::client::ResponseFuture;
use http::Request;

use super::conn::{Conn, unprocessed};
use crate::node::Link;

const HEADER_TABLE: u32 = 64 * 1024;
const MAX_HEADER_LIST: u32 = 256 * 1024;
const STREAM_WINDOW: u32 = 64 * 1024 * 1024;
const SESSION_WINDOW: u32 = 128 * 1024 * 1024;
/// HTTP/2's largest flow-control window, 2^31 - 1 (RFC 9113 §6.9.1).
const MAX_WINDOW: u32 = (1 << 31) - 1;

/// Receive windows: naiveproxy's by default; a configured window sizes the session and half
/// of it each stream, as cronet-go's `SetHTTP2Options`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Windows {
    stream: u32,
    session: u32,
}

impl Windows {
    pub(super) fn new(configured: u64) -> Windows {
        if configured == 0 {
            return Windows {
                stream: STREAM_WINDOW,
                session: SESSION_WINDOW,
            };
        }
        let session = u32::try_from(configured)
            .unwrap_or(u32::MAX)
            .min(MAX_WINDOW);
        Windows {
            stream: (session / 2).max(1),
            session,
        }
    }

    pub(super) fn within(self, limit: Option<concord_common::H2WindowLimit>) -> Windows {
        match limit {
            Some(limit) => Windows {
                stream: self.stream.min(limit.stream()),
                session: self.session.min(limit.connection()),
            },
            None => self,
        }
    }
}

/// The weight octet of naiveproxy's CONNECT: weight 147, Chromium's for SPDY priority 3.
const CONNECT_WEIGHT: u8 = 146;

/// Chromium's SETTINGS, which h2 sends in ascending id order as Chromium does, and its HPACK
/// indexing.
fn builder(windows: Windows) -> h2::client::Builder {
    let mut builder = h2::client::Builder::new();
    builder
        .index_pseudo_headers(false)
        .header_table_size(HEADER_TABLE)
        .enable_push(false)
        .initial_window_size(windows.stream)
        .max_header_list_size(MAX_HEADER_LIST)
        .initial_connection_window_size(windows.session);
    builder
}

pub(super) struct Session {
    conn: H2Conn,
    tunnels: Arc<Mutex<Vec<u32>>>,
}

/// A CONNECT sent, its answer not yet read.
pub(super) struct Opened {
    response: ResponseFuture,
    send: h2::SendStream<Bytes>,
    tunnel: (Tunnel, Arc<Conn>),
}

/// A tunnel stream new ones depend on until it is dropped.
struct Tunnel {
    id: u32,
    tunnels: Arc<Mutex<Vec<u32>>>,
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        concord_common::sync::lock(&self.tunnels).retain(|&id| id != self.id);
    }
}

/// A stream the server never processed may go again.
fn refused(err: h2::Error) -> io::Error {
    let again = err.is_go_away() || err.reason() == Some(h2::Reason::REFUSED_STREAM);
    let err = h2_io_error(err);
    if again { unprocessed(err) } else { err }
}

impl Session {
    pub(super) async fn connect_tls(
        link: &Link,
        cx: &DialCx<'_>,
    ) -> io::Result<concord_tls::TlsConn> {
        let tls = link.open_tls_whole(cx).await?;
        if tls.negotiated_alpn() != Some(b"h2") {
            return Err(io::Error::other("naive server did not negotiate h2"));
        }
        Ok(tls)
    }

    pub(super) async fn connect(
        link: &Link,
        windows: Windows,
        tasks: &Tasks,
        cx: &DialCx<'_>,
        ticket: Option<Ticket>,
    ) -> io::Result<Session> {
        let tls = Self::connect_tls(link, cx).await?;
        let io = until_closed(Box::new(tls), tasks, ticket);
        Ok(Session {
            conn: checked_handshake(&builder(windows), io, tasks).await?,
            tunnels: Arc::default(),
        })
    }

    /// A GOAWAY already read takes the connection out of use before a stream is asked of it, as
    /// Chromium's `MakeUnavailable` on receipt (`spdy_session.cc:2982`).
    pub(super) fn usable(&self) -> bool {
        self.conn.takes_streams()
    }

    pub(super) fn close(&self) {
        self.conn.close();
    }

    /// The CONNECT depends exclusively on the newest tunnel still open, or on the root, as
    /// Chromium's `Http2PriorityDependencies` places a stream among those of its priority.
    pub(super) async fn open(
        &self,
        mut request: Request<()>,
        conn: Arc<Conn>,
    ) -> io::Result<Opened> {
        self.conn.activity().before_stream();
        let requests = self.conn.requests()?;
        let mut requests = requests.ready().await.map_err(refused)?;
        let mut tunnels = concord_common::sync::lock(&self.tunnels);
        request.extensions_mut().insert(h2::ext::StreamPriority {
            dependency: tunnels.last().copied().unwrap_or(0),
            weight: CONNECT_WEIGHT,
            exclusive: true,
        });
        let (response, send) = requests.send_request(request, false).map_err(refused)?;
        let id = u32::from(send.stream_id());
        tunnels.push(id);
        drop(tunnels);
        Ok(Opened {
            response,
            send,
            tunnel: (
                Tunnel {
                    id,
                    tunnels: self.tunnels.clone(),
                },
                conn,
            ),
        })
    }
}

impl Opened {
    pub(super) fn early(self, check: ResponseCheck) -> BoxStream {
        let tunnel = self.tunnel;
        Box::new(
            H2Body::new(self.send, Incoming::Response(self.response))
                .with_response_check(check)
                .without_half_close()
                .holding(tunnel),
        )
    }

    pub(super) async fn answered(
        self,
        check: impl FnOnce(&http::response::Parts) -> io::Result<()>,
    ) -> io::Result<BoxStream> {
        let tunnel = self.tunnel;
        let answer = self.response.await.map_err(refused)?;
        let (head, body) = answer.into_parts();
        check(&head)?;
        Ok(Box::new(
            H2Body::new(self.send, Incoming::Body(body))
                .without_half_close()
                .holding(tunnel),
        ))
    }
}
