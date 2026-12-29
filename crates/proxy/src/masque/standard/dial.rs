use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use concord_common::error::context;
use concord_common::sync::lock;
use concord_common::{Address, BoxStream, DialCx, H2WindowLimit, PeekedStream, Tasks};
use concord_config::congestion::{BbrProfile, Congestion};
use concord_config::proxy::{ConnectIpOpts, ConnectIpVersion, ProxyDef, TlsOpts};
use concord_quic::{MAX_IDLE, ObfsSpec, configure_datagrams, limit_windows, transport_config};
use concord_transport::HeadReader;
use concord_transport::h2io::{
    H2Body, H2Conn, Incoming, client_builder_within, h2_io_error, spawn_handshake,
};
use concord_transport::h3io::{H3Body, H3Conn, H3Response, H3Writer, Keep, h3_io_error};
use http::StatusCode;
use quinn::{IdleTimeout, VarInt};
use tokio::io::AsyncWriteExt;
use tokio::time::Instant;

use super::request::{Asked, refusal, upgraded};
use crate::connect_ip::link::Datagrams;
use crate::connect_ip::{PROTOCOL, QUIC_OVERHEAD};
use crate::ctx::{BuildCtx, BuildError};
use crate::link::simple_link;
use crate::node::{Egress, Link};
use crate::quic::{LinkTransport, QuicLink, controller_of, node_crypto};

const KEEP_ALIVE: Duration = Duration::from_secs(10);
const STREAM_WINDOW: u32 = 6 << 20;
const CONN_WINDOW: u32 = 15 << 20;
const DATAGRAM_FRAME: u64 = 16_383;
const DATAGRAM_SEND_QUEUE: usize = 32;
const MAX_FIELD_SECTION: u64 = 10 << 20;
const H3_BROKEN_MIN: Duration = Duration::from_secs(5);
const H3_BROKEN_MAX: Duration = Duration::from_secs(5 * 60);

/// The versions a node may use, all of them without a `network`.
pub(super) struct Dialer {
    asked: Asked,
    h3: Option<QuicLink>,
    h2: Option<Link>,
    h1: Option<Link>,
    h2_windows: Option<H2WindowLimit>,
    /// Outlasts the tunnels, so that one started anew does not wait for HTTP/3 to fail again.
    memory: Mutex<Memory>,
    tasks: Tasks,
}

/// The connections a tunnel's next session may go over.
#[derive(Default)]
pub(super) struct Held {
    h3: Option<H3>,
    h2: Option<H2Conn>,
}

/// What earlier attempts found out, until the network changes.
#[derive(Default)]
struct Memory {
    /// When HTTP/3 may be tried again, and how long it was put off for.
    h3_broken: Option<(Instant, Duration)>,
    /// The server's HTTP/3 takes no extended CONNECT.
    h3_refuses: bool,
    h1_only: bool,
}

struct H3 {
    conn: Arc<H3Conn>,
    datagrams: bool,
}

/// An accepted request. Without `datagrams` its packets go as capsules.
pub(super) struct Opened {
    pub(super) stream: BoxStream,
    pub(super) datagrams: Option<Datagrams>,
}

enum Failure {
    /// No request got out, so another version may do.
    Unavailable(io::Error),
    Unsupported(io::Error),
    Request(io::Error),
}

impl Memory {
    fn tries_h3(&self) -> bool {
        let due = |(until, _): (Instant, Duration)| Instant::now() >= until;
        !self.h3_refuses && self.h3_broken.is_none_or(due)
    }

    fn put_h3_off(&mut self) {
        let wait = self
            .h3_broken
            .map_or(H3_BROKEN_MIN, |(_, last)| (last * 2).min(H3_BROKEN_MAX));
        self.h3_broken = Some((Instant::now() + wait, wait));
    }
}

fn transport(mtu: usize, ctx: &BuildCtx) -> quinn::TransportConfig {
    let packet = mtu + QUIC_OVERHEAD;
    let first = u16::try_from(packet).map_or(1452, |packet| packet.clamp(1200, 1452));
    let mut transport = transport_config();
    limit_windows(&mut transport, ctx.quic_windows);
    let limit = ctx.quic_windows;
    let stream = limit.map_or(STREAM_WINDOW, |limit| STREAM_WINDOW.min(limit.stream.get()));
    let whole = limit.map_or(CONN_WINDOW, |limit| CONN_WINDOW.min(limit.connection.get()));
    transport
        .initial_mtu(first)
        .keep_alive_interval(Some(KEEP_ALIVE))
        .max_idle_timeout(IdleTimeout::try_from(MAX_IDLE).ok())
        .stream_receive_window(VarInt::from_u32(stream))
        .receive_window(VarInt::from_u32(whole))
        .datagram_send_buffer_size(DATAGRAM_SEND_QUEUE * packet)
        .congestion_controller_factory(controller_of(
            Congestion::NewReno,
            BbrProfile::Standard,
            0,
            u64::from(first),
        ));
    configure_datagrams(&mut transport, DATAGRAM_FRAME);
    transport
}

impl Dialer {
    pub(super) fn new(
        def: &ProxyDef,
        opts: &ConnectIpOpts,
        egress: Egress,
        mtu: usize,
        ctx: &BuildCtx,
    ) -> Result<Self, BuildError> {
        let uses = |version| opts.network.is_none_or(|only| only == version);
        let tls = |alpn: &[&str]| TlsOpts {
            alpn: alpn.iter().map(|&name| name.to_owned()).collect(),
            ..opts.tls.clone()
        };
        let over_tcp = |version, alpn: &[&str]| {
            uses(version)
                .then(|| simple_link(def, &opts.server, opts.port, &tls(alpn), ctx))
                .transpose()
        };
        let h3 = if uses(ConnectIpVersion::H3) {
            let (name, crypto) = node_crypto(&tls(&[]), &opts.server, "h3", ctx)?;
            Some(QuicLink {
                egress,
                server: Address::new(&opts.server, opts.port),
                server_name: Some(name),
                crypto,
                transport: LinkTransport::Fixed(Arc::new(transport(mtu, ctx))),
                obfs: ObfsSpec::None,
                hop: None,
                tasks: ctx.tasks.clone(),
            })
        } else {
            None
        };
        Ok(Dialer {
            asked: Asked::new(opts)?,
            h3,
            h2: over_tcp(ConnectIpVersion::H2, &["h2", "http/1.1"])?,
            h1: over_tcp(ConnectIpVersion::H1, &["http/1.1"])?,
            h2_windows: ctx.h2_windows,
            memory: Mutex::default(),
            tasks: ctx.tasks.clone(),
        })
    }

    pub(super) fn forget(&self) {
        *lock(&self.memory) = Memory::default();
    }

    /// Opens a tunnel over the version sing-box would (`transport/http/tunnel_client.go:47-88`).
    pub(super) async fn open(&self, cx: &DialCx<'_>, held: &mut Held) -> io::Result<Opened> {
        let tries_h3 = lock(&self.memory).tries_h3();
        if let Some(link) = &self.h3
            && tries_h3
        {
            let err = match self.over_h3(link, cx, held).await {
                Ok(opened) => {
                    lock(&self.memory).h3_broken = None;
                    return Ok(opened);
                }
                Err(Failure::Unavailable(err)) if self.h2.is_some() => {
                    lock(&self.memory).put_h3_off();
                    err
                }
                Err(Failure::Unsupported(err)) if self.h2.is_some() => {
                    lock(&self.memory).h3_refuses = true;
                    err
                }
                Err(
                    Failure::Unavailable(err) | Failure::Unsupported(err) | Failure::Request(err),
                ) => return Err(context(err, "masque over HTTP/3")),
            };
            tracing::debug!("masque falls back from HTTP/3: {err}");
        }
        let h1_only = lock(&self.memory).h1_only;
        let stream = match (&self.h2, &self.h1) {
            (Some(h2), _) if !h1_only => self.over_h2(h2, cx, held).await,
            (_, Some(h1)) => self.over_h1(h1, cx).await,
            _ => Err(io::ErrorKind::Unsupported.into()),
        };
        Ok(Opened {
            stream: stream.map_err(|err| context(err, "masque over TCP"))?,
            datagrams: None,
        })
    }

    async fn over_h3(
        &self,
        link: &QuicLink,
        cx: &DialCx<'_>,
        held: &mut Held,
    ) -> Result<Opened, Failure> {
        let live = held.h3.take().filter(|h3| h3.conn.takes_streams());
        let h3 = match live {
            Some(live) => live,
            None => self.connect_h3(link, cx).await?,
        };
        let h3 = held.h3.insert(h3);
        let request = self.asked.connect(h3::ext::Protocol::CONNECT_IP);
        let sent = h3.conn.send(request).await;
        let mut stream = sent.map_err(|err| Failure::Unavailable(h3_io_error(err)))?;
        let response = stream.recv_response().await;
        let status = response
            .map_err(|err| Failure::Request(h3_io_error(err)))?
            .status();
        if status != StatusCode::OK {
            return Err(Failure::Request(refusal(status)));
        }
        let (quic, id) = (h3.conn.conn.clone(), stream.id().into_inner());
        let datagrams = (h3.datagrams && quic.max_datagram_size().is_some())
            .then(|| Datagrams::new(quic, id))
            .transpose()
            .map_err(Failure::Request)?;
        let keep: Keep = h3.conn.clone();
        let (send, recv) = stream.split();
        let read = H3Response::answered(recv, keep.clone());
        Ok(Opened {
            stream: Box::new(H3Body::new(read, H3Writer::new(send, keep))),
            datagrams,
        })
    }

    async fn connect_h3(&self, link: &QuicLink, cx: &DialCx<'_>) -> Result<H3, Failure> {
        let quic = link.connect_any(cx).await.map_err(Failure::Unavailable)?;
        let (mut driver, requests) = h3::client::builder()
            .send_grease(false)
            .max_field_section_size(MAX_FIELD_SECTION)
            .enable_datagram(true)
            .build(h3_quinn::Connection::new(quic.conn.clone()))
            .await
            .map_err(|err| Failure::Unavailable(h3_io_error(err)))?;
        let datagrams = std::future::poll_fn(|cx| driver.poll_peer_datagrams(cx)).await;
        let datagrams = datagrams.map_err(|err| Failure::Unavailable(h3_io_error(err)))?;
        if driver.peer_extended_connect() != Some(true) {
            let refuses = "the server does not support HTTP/3 extended CONNECT";
            return Err(Failure::Unsupported(io::Error::other(refuses)));
        }
        let conn = H3Conn::spawn(quic.conn.clone(), (driver, requests), quic, &self.tasks);
        Ok(H3 {
            conn: Arc::new(conn),
            datagrams,
        })
    }

    async fn over_h2(
        &self,
        link: &Link,
        cx: &DialCx<'_>,
        held: &mut Held,
    ) -> io::Result<BoxStream> {
        let conn = match held.h2.take().filter(|conn| conn.has_room(1)) {
            Some(live) => live,
            None => {
                let tls = link.open_tls_whole(cx).await?;
                if tls.negotiated_alpn() != Some(b"h2") {
                    if self.h1.is_none() {
                        return Err(io::Error::other("the server does not support HTTP/2"));
                    }
                    lock(&self.memory).h1_only = true;
                    return self.upgrade(Box::new(tls)).await;
                }
                let builder = client_builder_within(self.h2_windows);
                spawn_handshake(&builder, Box::new(tls), &self.tasks, Some(KEEP_ALIVE)).await?
            }
        };
        let conn = held.h2.insert(conn);
        if !conn.extended_connect().await? {
            let Some(h1) = &self.h1 else {
                return Err(io::Error::other(
                    "the server does not support HTTP/2 extended CONNECT",
                ));
            };
            held.h2 = None;
            lock(&self.memory).h1_only = true;
            return self.over_h1(h1, cx).await;
        }
        let protocol = h2::ext::Protocol::from_static(PROTOCOL);
        let mut requests = conn.requests()?.ready().await.map_err(h2_io_error)?;
        let sent = requests.send_request(self.asked.connect(protocol), false);
        let (response, send) = sent.map_err(h2_io_error)?;
        let response = response.await.map_err(h2_io_error)?;
        if response.status() != StatusCode::OK {
            return Err(refusal(response.status()));
        }
        let incoming = Incoming::Body(response.into_body());
        Ok(Box::new(H2Body::new(send, incoming)))
    }

    async fn over_h1(&self, link: &Link, cx: &DialCx<'_>) -> io::Result<BoxStream> {
        self.upgrade(Box::new(link.open_tls_whole(cx).await?)).await
    }

    async fn upgrade(&self, mut stream: BoxStream) -> io::Result<BoxStream> {
        stream.write_all(&self.asked.upgrade()).await?;
        stream.flush().await?;
        let mut reader = HeadReader::default();
        upgraded(&reader.read_head(&mut stream).await?)?;
        let rest = reader.into_rest();
        if rest.is_empty() {
            return Ok(stream);
        }
        Ok(Box::new(PeekedStream::new(rest, stream)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn http3_that_keeps_failing_is_put_off_twice_as_long_up_to_five_minutes() {
        let mut memory = Memory::default();
        assert!(memory.tries_h3());
        for seconds in [5, 10, 20, 40, 80, 160, 300, 300] {
            memory.put_h3_off();
            let last = Duration::from_millis(1);
            tokio::time::advance(Duration::from_secs(seconds) - last).await;
            assert!(!memory.tries_h3(), "tried again before {seconds} s");
            tokio::time::advance(last).await;
            assert!(memory.tries_h3(), "not tried again after {seconds} s");
        }
    }
}
