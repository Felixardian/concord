//! The TrustTunnel server: mihomo's `transport/trusttunnel/service.go`, and the official
//! endpoint's wire where its clients need it.

mod udp;

use std::sync::Arc;
use std::time::Duration;

use concord_common::serve::{
    HANDSHAKE_TIMEOUT, InboundCx, OnUdp, Peer, Protocol, ServeFuture, StreamService,
};
use concord_common::{Address, InboundKind};
use concord_config::listener::TrustTunnelServer;
use concord_transport::connect::{ConnectLimits, Responder};
use concord_transport::server::MAX_REQUEST_HEAD;
use http::header::{PROXY_AUTHENTICATE, PROXY_AUTHORIZATION};
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use super::connect::{self, BasicUsers as Users, ConnectServer, Quic, Session, TcpFront};
use super::mux::Mux;
use super::{ServerEnv, ServerError, TlsSetup, flows, quic};
use crate::quic::controller;
use crate::trusttunnel::QUIC_IDLE;
use crate::trusttunnel::wire::server::ICMP_HOST;
use crate::trusttunnel::wire::{CHECK_HOST, UDP_HOST};

const IDLE: Duration = Duration::from_secs(30);
const CHALLENGE: HeaderValue = HeaderValue::from_static("Basic realm=Authorization Required");

enum Service {
    Check,
    Udp,
    Tcp(Address),
}

impl Session<Users> {
    fn judge(&self, request: &Request<()>) -> Result<(Option<Arc<str>>, Service), StatusCode> {
        let user = self
            .server
            .check(request.headers().get(PROXY_AUTHORIZATION));
        let user = user.ok_or(StatusCode::PROXY_AUTHENTICATION_REQUIRED)?;
        self.authed.mark();
        if request.method() != Method::CONNECT {
            return Err(StatusCode::METHOD_NOT_ALLOWED);
        }
        let target = request.uri().authority().ok_or(StatusCode::BAD_REQUEST)?;
        let service = match target.as_str() {
            CHECK_HOST => Service::Check,
            UDP_HOST => Service::Udp,
            ICMP_HOST => return Err(StatusCode::NOT_IMPLEMENTED),
            target => Service::Tcp(Address::parse(target).ok_or(StatusCode::BAD_REQUEST)?),
        };
        Ok((user.clone(), service))
    }
}

impl ConnectServer for Users {
    const LIMITS: ConnectLimits = ConnectLimits {
        idle: IDLE,
        max_head: MAX_REQUEST_HEAD as u32,
        protocol: None,
    };
    const QUIC_IDLE: Duration = QUIC_IDLE;
    const AUTH_LIMIT: Option<Duration> = Some(HANDSHAKE_TIMEOUT);
    type Shared = ();

    async fn answer(session: Session<Self>, request: Request<()>, responder: Responder) {
        let (user, service) = match session.judge(&request) {
            Ok(judged) => judged,
            Err(status) => {
                let mut headers = HeaderMap::new();
                if status == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
                    headers.insert(PROXY_AUTHENTICATE, CHALLENGE);
                }
                let _ = responder.refuse(status, headers).await;
                return;
            }
        };
        let Ok(mut stream) = responder.accept(HeaderMap::new()).await else {
            return;
        };
        let (peer, cx) = (session.peer, &session.cx);
        let inbound = cx.inbound(InboundKind::TrustTunnel, peer.local, user);
        match service {
            // The official client redials on a stream that is reset rather than ended.
            Service::Check => {
                let _ = stream.shutdown().await;
            }
            Service::Udp => {
                let served = udp::serve(stream, inbound.over_tcp(), peer, cx.clone());
                cx.tasks.spawn(served);
            }
            Service::Tcp(dst) => flows::tcp(stream, dst, inbound, peer, cx, &Mux::UotOnly),
        }
    }
}

pub(super) fn build(
    server: &TrustTunnelServer,
    env: &mut ServerEnv<'_>,
) -> Result<Protocol, ServerError> {
    let users = Arc::new(Users::new(&server.users));
    let mut protocol = Protocol {
        kind: InboundKind::TrustTunnel,
        stream: None,
        udp: None,
    };
    if server.networks.tcp {
        protocol.stream = Some(Arc::new(Tcp {
            users: users.clone(),
            front: TcpFront::new(Some(&server.tls), vec![b"h2".to_vec()], env)?,
        }));
    }
    if server.networks.udp {
        let kept = env.kept();
        let tls = TlsSetup::new(&server.tls.tls, &kept.self_signed, env)?;
        let controller = controller(server.congestion, server.bbr_profile, server.cwnd);
        let service = Quic::new(users, tls, controller)?;
        protocol.udp = Some(OnUdp::Endpoint(quic::endpoint(service)));
    }
    Ok(protocol)
}

struct Tcp {
    users: Arc<Users>,
    front: TcpFront,
}

impl StreamService for Tcp {
    fn serve(self: Arc<Self>, stream: TcpStream, peer: Peer, cx: Arc<InboundCx>) -> ServeFuture {
        Box::pin(async move {
            if let Some(stream) = self.front.accept(stream).await {
                connect::h2(stream, Session::new(&self.users, peer, &cx)).await;
            }
        })
    }
}

#[cfg(test)]
mod tests;
