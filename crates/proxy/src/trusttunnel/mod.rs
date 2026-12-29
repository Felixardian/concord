mod session;
pub(crate) mod wire;

use std::io;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use concord_common::dial::{POOL_DIALS, enter_dial};
use concord_common::linger::until_closed;
use concord_common::resets::Ticket;
use concord_common::{
    Address, BoxStream, CoreError, DialCx, H2WindowLimit, IdleConnections, Outbound, OutboundInfo,
    PacketSession, Tasks, Underlay,
};
use concord_config::proxy::{ProxyDef, TrustTunnelOpts};
use concord_quic::{ObfsSpec, Transport};
use concord_transport::DialScope;
use concord_transport::h2io::StreamGuard;
use concord_transport::session_pool::{PoolLimits, Pooled as _, SessionPool};
use http::Request;

use self::session::Session;
use self::wire::{FromServer, Requests, ToServer};
use crate::ctx::{BuildCtx, BuildError};
use crate::dgram::StreamSession;
use crate::link::simple_link;
use crate::node::{Egress, Link};
use crate::quic::{LinkTransport, QuicLink, controller, node_crypto};
use crate::util::bounded;

const DIAL_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const QUIC_IDLE: Duration = Duration::from_secs(74);
const STREAM_WINDOW: u64 = 6 * 1024 * 1024;
const CONN_WINDOW: u64 = 15 * 1024 * 1024;
/// The pool of a node that sets none of its three options (mihomo
/// `transport/trusttunnel/client.go:293-296`).
const DEFAULT_MAX_CONNECTIONS: usize = 8;
const DEFAULT_MIN_STREAMS: usize = 5;

enum Carrier {
    H2(Box<Link>, Option<H2WindowLimit>),
    H3(Box<QuicLink>),
}

struct Dialer {
    carrier: Carrier,
    tasks: Tasks,
    /// What a connection asks the server for while no other answer comes.
    health: Option<Request<()>>,
}

impl Dialer {
    fn egress(&self) -> &Egress {
        match &self.carrier {
            Carrier::H2(link, _) => &link.egress,
            Carrier::H3(link) => &link.egress,
        }
    }

    async fn connect(
        &self,
        cx: &DialCx<'_>,
        streams: Arc<AtomicUsize>,
        ticket: Option<Ticket>,
    ) -> io::Result<Arc<Session>> {
        let dialing = enter_dial(&POOL_DIALS, self.egress().name())?;
        let session = match &self.carrier {
            Carrier::H2(link, windows) => {
                let tls = POOL_DIALS.scope(dialing, link.open_tls_whole(cx)).await?;
                // mihomo's own server negotiates no protocol at all.
                if tls.negotiated_alpn().is_some_and(|alpn| alpn != b"h2") {
                    return Err(io::Error::other("trusttunnel server did not negotiate h2"));
                }
                let io = until_closed(Box::new(tls), &self.tasks, ticket);
                Session::over_h2(io, *windows, &self.tasks, streams).await?
            }
            Carrier::H3(link) => {
                let quic = POOL_DIALS.scope(dialing, link.connect_any(cx)).await?;
                Session::over_h3(quic, &self.tasks, streams).await?
            }
        };
        let session = Arc::new(session);
        session.tend(self.health.clone());
        Ok(session)
    }
}

struct TrustTunnel {
    info: OutboundInfo,
    dialer: Arc<Dialer>,
    requests: Requests,
    limits: PoolLimits,
    pool: Arc<Mutex<SessionPool<Session>>>,
}

impl TrustTunnel {
    async fn session(&self, cx: &DialCx<'_>) -> io::Result<(Arc<Session>, StreamGuard)> {
        if cx.barred().is_some() {
            let session = self.dialer.connect(cx, Arc::default(), None).await?;
            let counted = session.reserve();
            return Ok((session, counted));
        }
        let (dialer, scope) = (self.dialer.clone(), DialScope::from_cx(cx));
        let dial = move |streams, ticket| async move {
            dialer.connect(&scope.cx()?, streams, Some(ticket)).await
        };
        SessionPool::offer(&self.pool, self.limits, Session::usable, dial).await
    }

    /// A stream for `request`, asked for once more when the connection picked ended first.
    async fn open(&self, cx: &DialCx<'_>, request: Request<()>) -> io::Result<BoxStream> {
        bounded(cx.remaining(), async {
            let (session, counted) = self.session(cx).await?;
            if let Ok(stream) = session.open(request.clone(), counted).await {
                return Ok(stream);
            }
            let (session, counted) = self.session(cx).await?;
            session.open(request, counted).await
        })
        .await
    }
}

#[async_trait]
impl Outbound for TrustTunnel {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    fn underlay(&self) -> Underlay<'_> {
        self.dialer.egress().underlay()
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        self.open(cx, self.requests.tcp(dst)?).await
    }

    async fn associate(
        &self,
        cx: &DialCx<'_>,
        hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        if !self.info.udp {
            return Err(CoreError::UdpUnsupported(self.info.name.to_string()).into());
        }
        let stream = self.open(cx, self.requests.udp()?).await?;
        let (remote, tasks) = (hint.clone(), &self.dialer.tasks);
        let session = StreamSession::new(stream, ToServer, FromServer, remote, tasks);
        Ok(Arc::new(session))
    }

    fn reset_sessions(&self) {
        SessionPool::reset(&self.pool);
    }

    fn idle(&self) -> Option<&dyn IdleConnections> {
        Some(&*self.pool)
    }
}

fn quic_link(
    opts: &TrustTunnelOpts,
    egress: Egress,
    ctx: &BuildCtx,
) -> Result<QuicLink, BuildError> {
    let (server_name, crypto) = node_crypto(&opts.tls, &opts.server, "h3", ctx)?;
    let transport = Transport {
        stream_window: STREAM_WINDOW,
        conn_window: CONN_WINDOW,
        peer_bounded_send: true,
        idle: QUIC_IDLE,
        keep_alive: None,
        datagram_frame: 0,
        streams: None,
        mtu_discovery: true,
        congestion: Some(controller(
            opts.congestion_controller,
            opts.bbr_profile,
            opts.cwnd,
        )),
        limit: ctx.quic_windows,
    };
    Ok(QuicLink {
        egress,
        server: Address::new(&opts.server, opts.port),
        server_name: Some(server_name),
        crypto,
        transport: LinkTransport::Fixed(transport.build()),
        obfs: ObfsSpec::None,
        hop: None,
        tasks: ctx.tasks.clone(),
    })
}

fn limits(opts: &TrustTunnelOpts) -> PoolLimits {
    let mut limits = PoolLimits {
        max_connections: opts.max_connections as usize,
        min_streams: opts.min_streams as usize,
        max_streams: opts.max_streams as usize,
        dial_timeout: DIAL_TIMEOUT,
    };
    if (opts.max_connections, opts.min_streams, opts.max_streams) == (0, 0, 0) {
        limits.max_connections = DEFAULT_MAX_CONNECTIONS;
        limits.min_streams = DEFAULT_MIN_STREAMS;
    }
    limits
}

pub(crate) fn build(
    def: &ProxyDef,
    opts: &TrustTunnelOpts,
    ctx: &BuildCtx,
) -> Result<Arc<dyn Outbound>, BuildError> {
    Ok(Arc::new(node(def, opts, ctx)?))
}

fn node(def: &ProxyDef, opts: &TrustTunnelOpts, ctx: &BuildCtx) -> Result<TrustTunnel, BuildError> {
    let requests = Requests::new(&opts.username, &opts.password)?;
    let carrier = if opts.quic {
        let egress = Egress::new(&def.name, &def.common);
        Carrier::H3(Box::new(quic_link(opts, egress, ctx)?))
    } else {
        let link = simple_link(def, &opts.server, opts.port, &opts.tls, ctx)?;
        Carrier::H2(Box::new(link), ctx.h2_windows)
    };
    let health = opts.health_check.then(|| requests.check()).transpose();
    let dialer = Dialer {
        carrier,
        tasks: ctx.tasks.clone(),
        health: health.map_err(|err| BuildError::invalid(err.to_string()))?,
    };
    let (server, port, udp) = (&opts.server, opts.port, def.common.udp);
    Ok(TrustTunnel {
        info: dialer
            .egress()
            .info(def.kind.outbound_kind(), server, port, udp),
        dialer: Arc::new(dialer),
        requests,
        limits: limits(opts),
        pool: Arc::default(),
    })
}

#[cfg(test)]
mod tests;
