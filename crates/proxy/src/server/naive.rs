//! The naive server: sing-box's `protocol/naive/inbound.go` on the wire, with the options of
//! mihomo's `listener/naive/server.go`.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use concord_common::addr::split_host_port;
use concord_common::serve::{InboundCx, OnUdp, Peer, Protocol, ServeFuture, StreamService};
use concord_common::{Address, BoxStream, InboundKind, basic};
use concord_config::listener::{NaiveServer, TcpTls};
use concord_quic::MAX_IDLE;
use concord_tls::server::TlsServer;
use concord_transport::connect::{ConnectLimits, Opening, Responder, open, serve_h2};
use http::header::PROXY_AUTHORIZATION;
use http::{HeaderMap, Method, Request, StatusCode};
use tokio::net::TcpStream;

use super::certs::CertificateWatches;
use super::connect::{ConnectServer, Quic, Session};
use super::mux::Mux;
use super::{ServerEnv, ServerError, TlsSetup, flows, quic};
use crate::naive::{Agreed, negotiate};
use crate::quic::controller;

const IDLE: Duration = Duration::from_secs(180);
const MAX_HEAD: u32 = 64 << 10;
const LIMITS: ConnectLimits = ConnectLimits {
    idle: IDLE,
    max_head: MAX_HEAD,
};
/// cronet-go names the target here when `:authority` cannot carry it.
const CONNECT_AUTHORITY: &str = "-connect-authority";

struct Users(HashMap<Arc<str>, String>);

impl Users {
    fn new(users: &[(String, String)]) -> Self {
        let user = |(name, password): &(String, String)| (Arc::from(&**name), password.clone());
        Users(users.iter().map(user).collect())
    }

    fn check(&self, headers: &HeaderMap) -> Option<Arc<str>> {
        let given = headers.get(PROXY_AUTHORIZATION)?.as_bytes();
        let plain = basic::decode(basic::token(given)?)?;
        let (name, password) = basic::split(&plain)?;
        let (name, expected) = self.0.get_key_value(std::str::from_utf8(name).ok()?)?;
        verify_slices_are_equal(expected.as_bytes(), password).ok()?;
        Some(name.clone())
    }
}

struct Tunnel {
    user: Arc<str>,
    dst: Address,
    agreed: Agreed,
}

impl ConnectServer for Users {
    const LIMITS: ConnectLimits = LIMITS;
    const QUIC_IDLE: Duration = MAX_IDLE;
    const AUTH_LIMIT: Option<Duration> = None;

    async fn answer(session: Session<Self>, request: Request<()>, responder: Responder) {
        let tunnel = match session.judge(&request) {
            Ok(tunnel) => tunnel,
            Err(status) => {
                let _ = responder.refuse(status, HeaderMap::new()).await;
                return;
            }
        };
        let Ok(headers) = tunnel.agreed.headers() else {
            return;
        };
        if let Ok(stream) = responder.accept(headers).await {
            session.forward(stream, tunnel);
        }
    }
}

impl Session<Users> {
    fn forward(&self, stream: BoxStream, tunnel: Tunnel) {
        let Tunnel { user, dst, agreed } = tunnel;
        let stream = agreed.padding.wrap_server(stream);
        let (peer, cx) = (self.peer, &self.cx);
        let inbound = cx.inbound(InboundKind::Naive, peer.local, Some(user));
        flows::tcp(stream, dst, inbound, peer, cx, &Mux::UotOnly);
    }

    fn judge(&self, request: &Request<()>) -> Result<Tunnel, StatusCode> {
        if request.method() != Method::CONNECT {
            return Err(StatusCode::BAD_REQUEST);
        }
        let headers = request.headers();
        let user = self.server.check(headers);
        let user = user.ok_or(StatusCode::PROXY_AUTHENTICATION_REQUIRED)?;
        self.authed.mark();
        Ok(Tunnel {
            user,
            agreed: negotiate(headers).ok_or(StatusCode::BAD_REQUEST)?,
            dst: target(request).ok_or(StatusCode::BAD_REQUEST)?,
        })
    }
}

fn target(request: &Request<()>) -> Option<Address> {
    let named = match request.headers().get(CONNECT_AUTHORITY) {
        Some(value) => value.to_str().ok()?,
        None => request.uri().authority()?.as_str(),
    };
    let (host, port) = split_host_port(named)?;
    let digits = named
        .rsplit(':')
        .next()?
        .bytes()
        .all(|b| b.is_ascii_digit());
    let odd = |c: char| c.is_whitespace() || c.is_control() || "/\\?#@".contains(c);
    (digits && !host.is_empty() && !host.contains(odd)).then(|| Address::new(host, port))
}

pub(super) fn build(
    server: &NaiveServer,
    env: &mut ServerEnv<'_>,
) -> Result<Protocol, ServerError> {
    let users = Arc::new(Users::new(&server.users));
    let stream = if server.networks.tcp {
        let tcp: Arc<dyn StreamService> = Arc::new(Tcp::new(server, users.clone(), env)?);
        Some(tcp)
    } else {
        None
    };
    let udp = if server.networks.udp {
        let Some(TcpTls { tls, .. }) = &server.tls else {
            return Err(ServerError::Invalid("naive: QUIC requires TLS".into()));
        };
        let kept = env.kept();
        let tls = TlsSetup::new(tls, &kept.self_signed, env)?;
        let controller = controller(&server.congestion, &server.bbr_profile, server.cwnd);
        let service = Quic::new(users, tls, controller)?;
        Some(OnUdp::Endpoint(quic::endpoint(service)))
    } else {
        None
    };
    Ok(Protocol {
        kind: InboundKind::Naive,
        stream,
        udp,
    })
}

struct Tcp {
    users: Arc<Users>,
    tls: Option<(TlsServer, CertificateWatches)>,
}

impl Tcp {
    fn new(
        server: &NaiveServer,
        users: Arc<Users>,
        env: &ServerEnv<'_>,
    ) -> Result<Self, ServerError> {
        let tls = match &server.tls {
            Some(tls) => {
                let setup = TlsSetup::new_tcp(tls, env)?;
                let alpn = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
                Some((TlsServer::new(&setup.options(alpn))?, setup.watches))
            }
            None => None,
        };
        Ok(Tcp { users, tls })
    }
}

impl StreamService for Tcp {
    fn serve(self: Arc<Self>, stream: TcpStream, peer: Peer, cx: Arc<InboundCx>) -> ServeFuture {
        Box::pin(async move {
            let stream: BoxStream = match &self.tls {
                Some((tls, _)) => match tls.accept(stream).await {
                    Ok(stream) => Box::new(stream),
                    Err(_) => return,
                },
                None => Box::new(stream),
            };
            let Ok(opening) = open(stream, MAX_HEAD).await else {
                return;
            };
            let session = Session::new(&self.users, peer, &cx);
            let stream = match opening {
                Opening::H2(stream) => stream,
                Opening::H1(request, responder) => {
                    return Users::answer(session, *request, responder).await;
                }
            };
            let tasks = cx.tasks.clone();
            cx.tasks.spawn(async move {
                let answer =
                    |request, responder| Users::answer(session.clone(), request, responder);
                serve_h2(stream, LIMITS, &tasks, answer).await;
            });
        })
    }
}

#[cfg(test)]
mod tests;
