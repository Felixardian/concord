//! The CONNECT-IP server (RFC 9484), as sing-box's `protocol/masque/server.go` and
//! `transport/masque/server.go` have it.

mod pool;
mod port;
mod session;

use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use concord_common::serve::{
    HANDSHAKE_TIMEOUT, InboundCx, OnUdp, Peer, Protocol, ServeFuture, StreamService,
};
use concord_common::sync::lock;
use concord_common::{HostResolver, InboundKind, Initiator, IpVersion};
use concord_config::congestion::{BbrProfile, Congestion};
use concord_config::listener::{HttpVersions, MasqueServer};
use concord_quic::MAX_IDLE;
use concord_transport::connect::{ConnectLimits, Opening, Responder, asks_for, open};
use concord_transport::server::MAX_REQUEST_HEAD;
use gotatun::packet::Packet;
use http::header::{AUTHORIZATION, HeaderName, WWW_AUTHENTICATE};
use http::{HeaderMap, HeaderValue, Request, StatusCode, Version};
use ipnetwork::IpNetwork;
use tokio::net::TcpStream;
use tokio::sync::mpsc;

use self::pool::Pool;
pub use self::port::{TunnelClients, TunnelPort, TunnelStacks};
use super::connect::{self, BasicUsers, ConnectServer, Quic, Session, TcpFront};
use super::{ServerEnv, ServerError, TlsSetup, quic};
use crate::connect_ip::address::{Route, everywhere, ranges, within};
use crate::connect_ip::link::Streams;
use crate::connect_ip::template::{Scope, Target, Template};
use crate::connect_ip::{DEFAULT_MTU, PROTOCOL, QUIC_OVERHEAD};
use crate::quic::controller_of;

const IDLE: Duration = Duration::from_secs(60);
const BATCH: usize = 128;
/// Packets of all clients that wait for the stack.
const ARRIVING: usize = 4 * BATCH;
const SMALLEST_QUIC_PACKET: usize = 1200;
const LARGEST_QUIC_PACKET: usize = 1452;

const CAPSULE_PROTOCOL: HeaderName = HeaderName::from_static("capsule-protocol");
const PROXY_STATUS: HeaderName = HeaderName::from_static("proxy-status");
const CHALLENGE: HeaderValue =
    HeaderValue::from_static("Basic realm=\"Authorization Required\", charset=\"UTF-8\"");

struct Tunnels {
    /// `None` lets anyone in.
    users: Option<BasicUsers>,
    template: Template,
    routes: Vec<Route>,
    pools: Vec<Pool>,
    clients: Arc<TunnelClients>,
    mtu: usize,
    stacks: Arc<dyn TunnelStacks>,
    /// Leads to the stack while a session holds it: the stack ends with the last one.
    arriving: Mutex<Option<mpsc::WeakSender<Packet>>>,
    resolver: Option<Arc<dyn HostResolver>>,
}

impl Tunnels {
    fn new(server: &MasqueServer, mtu: usize, env: &ServerEnv<'_>) -> Result<Self, ServerError> {
        let Some(stacks) = env.tunnels else {
            return Err(ServerError::Invalid("no IP stack to serve it".into()));
        };
        let pool = |&own: &IpNetwork| {
            let none = || ServerError::Invalid(format!("address {own} leaves none for clients"));
            Pool::new(own).ok_or_else(none)
        };
        let mut advertised = server.address.clone();
        if server.advertise_routes.is_empty() {
            advertised.extend(everywhere());
        }
        advertised.extend(&server.advertise_routes);
        let own = server.address.iter().map(IpNetwork::ip).collect();
        Ok(Tunnels {
            users: (!server.users.is_empty()).then(|| BasicUsers::new(&server.users)),
            template: Template::parse(&server.path)?,
            routes: ranges(&advertised, 0),
            pools: server.address.iter().map(pool).collect::<Result<_, _>>()?,
            clients: Arc::new(TunnelClients::new(own)),
            mtu,
            stacks: stacks.clone(),
            arriving: Mutex::default(),
            resolver: env.resolver.cloned(),
        })
    }

    /// Where packets for the stack go, which starts for the first session.
    fn stack(&self, cx: &Arc<InboundCx>) -> mpsc::Sender<Packet> {
        let mut held = lock(&self.arriving);
        let running = held.as_ref().and_then(mpsc::WeakSender::upgrade);
        if let Some(arriving) = running.filter(|arriving| !arriving.is_closed()) {
            return arriving;
        }
        let (arriving, port) = TunnelPort::new(self.clients.clone(), self.mtu, ARRIVING);
        *held = Some(arriving.downgrade());
        self.stacks.run(port, cx.clone());
        arriving
    }

    async fn routes_for(&self, scope: Scope) -> Result<Vec<Route>, Refusal> {
        let mut routes = match scope.target {
            Target::Any => self.routes.clone(),
            Target::Prefix(prefix) => within(&self.routes, prefix),
            Target::Domain(name) => {
                let mut found = self.resolve(&name).await?;
                found.retain(|addr| self.routes.iter().any(|route| route.contains(*addr)));
                let found: Vec<_> = found.into_iter().map(IpNetwork::from).collect();
                ranges(&found, 0)
            }
        };
        for route in &mut routes {
            route.protocol = scope.protocol;
        }
        Ok(routes)
    }

    async fn resolve(&self, name: &str) -> Result<Vec<IpAddr>, Refusal> {
        let looked_up = match &self.resolver {
            Some(resolver) => {
                let asked = resolver.lookup(name, IpVersion::Dual, Initiator::Other);
                asked.await.ok()
            }
            None => None,
        };
        let failed = HeaderValue::from_static("concord; error=dns_error");
        let found = looked_up.ok_or(Refusal {
            status: StatusCode::BAD_GATEWAY,
            header: Some((PROXY_STATUS, failed)),
        })?;
        Ok(found.v4.into_iter().chain(found.v6).collect())
    }
}

struct Refusal {
    status: StatusCode,
    header: Option<(HeaderName, HeaderValue)>,
}

impl From<StatusCode> for Refusal {
    fn from(status: StatusCode) -> Self {
        let challenge = status == StatusCode::UNAUTHORIZED;
        let header = challenge.then_some((WWW_AUTHENTICATE, CHALLENGE));
        Refusal { status, header }
    }
}

/// The addresses of one session, taken back when it goes.
struct Lease {
    server: Arc<Tunnels>,
    addresses: Vec<IpAddr>,
}

impl Lease {
    fn take(server: &Arc<Tunnels>) -> Option<Self> {
        let addresses: Vec<_> = server.pools.iter().filter_map(Pool::take).collect();
        (!addresses.is_empty()).then(|| Lease {
            server: server.clone(),
            addresses,
        })
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        for &addr in &self.addresses {
            self.server.clients.remove(addr);
            let pool = self.server.pools.iter().find(|pool| pool.contains(addr));
            if let Some(pool) = pool {
                pool.give_back(addr);
            }
        }
    }
}

struct Admitted {
    user: Option<Arc<str>>,
    routes: Vec<Route>,
    lease: Lease,
}

impl Session<Tunnels> {
    async fn admit(&self, request: &Request<()>) -> Result<Admitted, Refusal> {
        let server = &self.server;
        if !asks_for(request, PROTOCOL) {
            return Err(StatusCode::NOT_FOUND.into());
        }
        let user = match &server.users {
            Some(users) => {
                let user = users.check(request.headers().get(AUTHORIZATION));
                user.ok_or(StatusCode::UNAUTHORIZED)?.clone()
            }
            None => None,
        };
        self.authed.mark();
        if request.version() == Version::HTTP_10 {
            return Err(StatusCode::BAD_REQUEST.into());
        }
        let (path, query) = (request.uri().path(), request.uri().query());
        let scope = server.template.matches(path, query);
        let scope = scope.ok_or(StatusCode::NOT_FOUND)?;
        let scope = scope.map_err(|_| StatusCode::BAD_REQUEST)?;
        let mut routes = server.routes_for(scope).await?;
        let lease = Lease::take(server).ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        routes.retain(|route| {
            let same = |addr: &IpAddr| addr.is_ipv4() == route.start.is_ipv4();
            lease.addresses.iter().any(same)
        });
        if routes.is_empty() {
            return Err(StatusCode::FORBIDDEN.into());
        }
        Ok(Admitted {
            user,
            routes,
            lease,
        })
    }
}

impl ConnectServer for Tunnels {
    const LIMITS: ConnectLimits = ConnectLimits {
        idle: IDLE,
        max_head: MAX_REQUEST_HEAD as u32,
        protocol: Some(PROTOCOL),
    };
    const QUIC_IDLE: Duration = MAX_IDLE;
    const AUTH_LIMIT: Option<Duration> = Some(HANDSHAKE_TIMEOUT);
    type Shared = Streams;

    async fn answer(session: Session<Self>, request: Request<()>, responder: Responder) {
        let admitted = match session.admit(&request).await {
            Ok(admitted) => admitted,
            Err(Refusal { status, header }) => {
                let (name, src) = (&session.cx.name, session.peer.src);
                tracing::debug!("listener {name}: refused a request from {src}: {status}");
                let _ = responder.refuse(status, header.into_iter().collect()).await;
                return;
            }
        };
        let headers = HeaderMap::from_iter([(CAPSULE_PROTOCOL, HeaderValue::from_static("?1"))]);
        if let Ok(tunnel) = responder.accept_tunnel(headers).await {
            session.open(admitted, tunnel);
        }
    }
}

pub(super) fn build(
    server: &MasqueServer,
    env: &mut ServerEnv<'_>,
) -> Result<Protocol, ServerError> {
    let mtu = match server.mtu {
        0 => DEFAULT_MTU,
        mtu => usize::from(u16::try_from(mtu).map_err(|_| {
            ServerError::Invalid(format!("mtu {mtu} is more than an IP packet can have"))
        })?),
    };
    let tunnels = Arc::new(Tunnels::new(server, mtu, env)?);
    let mut protocol = Protocol {
        kind: InboundKind::Masque,
        stream: None,
        udp: None,
    };
    let HttpVersions { h1, h2, h3 } = server.versions;
    if h1 || h2 {
        let offered = [(h2, &b"h2"[..]), (h1, b"http/1.1")];
        let alpn = offered.iter().filter(|(served, _)| *served);
        let alpn = alpn.map(|(_, name)| name.to_vec()).collect();
        protocol.stream = Some(Arc::new(Tcp {
            tunnels: tunnels.clone(),
            front: TcpFront::new(server.tls.as_ref(), alpn, env)?,
            versions: server.versions,
        }));
    }
    if h3 {
        let Some(tls) = &server.tls else {
            return Err(ServerError::Invalid("HTTP/3 needs a certificate".into()));
        };
        let kept = env.kept();
        let tls = TlsSetup::new(&tls.tls, &kept.self_signed, env)?;
        let packet = (mtu + QUIC_OVERHEAD).clamp(SMALLEST_QUIC_PACKET, LARGEST_QUIC_PACKET);
        let bbr = controller_of(Congestion::Bbr, BbrProfile::Standard, 0, packet as u64);
        let service = Quic::with_datagrams(tunnels, tls, bbr, packet as u16)?;
        protocol.udp = Some(OnUdp::Endpoint(quic::endpoint(service)));
    }
    Ok(protocol)
}

struct Tcp {
    tunnels: Arc<Tunnels>,
    front: TcpFront,
    versions: HttpVersions,
}

impl StreamService for Tcp {
    fn serve(self: Arc<Self>, stream: TcpStream, peer: Peer, cx: Arc<InboundCx>) -> ServeFuture {
        Box::pin(async move {
            let Some(stream) = self.front.accept(stream).await else {
                return;
            };
            let Ok(opening) = open(stream, Tunnels::LIMITS).await else {
                return;
            };
            let session = Session::new(&self.tunnels, peer, &cx);
            match opening {
                Opening::H2(stream) if self.versions.h2 => connect::h2(stream, session).await,
                Opening::H2(_) => {}
                Opening::H1(request, responder) if self.versions.h1 => {
                    Tunnels::answer(session, *request, responder).await;
                }
                Opening::H1(_, responder) => {
                    let status = StatusCode::HTTP_VERSION_NOT_SUPPORTED;
                    let _ = responder.refuse(status, HeaderMap::new()).await;
                }
            }
        })
    }
}

#[cfg(test)]
mod tests;
