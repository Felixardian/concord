//! The TrustTunnel server: mihomo's `transport/trusttunnel/service.go`, and the official
//! endpoint's wire where its clients need it.

mod udp;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use concord_common::serve::{
    HANDSHAKE_TIMEOUT, InboundCx, OnUdp, Peer, Protocol, ServeFuture, StreamService,
};
use concord_common::{Address, InboundKind, basic};
use concord_config::listener::TrustTunnelServer;
use concord_tls::server::TlsServer;
use concord_transport::connect::{ConnectLimits, Responder, serve_h2};
use concord_transport::server::MAX_REQUEST_HEAD;
use http::header::{PROXY_AUTHENTICATE, PROXY_AUTHORIZATION};
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use super::certs::CertificateWatches;
use super::connect::{ConnectServer, Quic, Session};
use super::mux::Mux;
use super::{ServerEnv, ServerError, TlsSetup, flows, quic, user};
use crate::quic::controller;
use crate::trusttunnel::QUIC_IDLE;
use crate::trusttunnel::wire::server::ICMP_HOST;
use crate::trusttunnel::wire::{CHECK_HOST, UDP_HOST};

const IDLE: Duration = Duration::from_secs(30);
const CHALLENGE: HeaderValue = HeaderValue::from_static("Basic realm=Authorization Required");

/// By the digest of its Basic token, so that a lookup tells nothing of how much of a guess fits.
struct Users(HashMap<[u8; 32], Option<Arc<str>>>);

impl Users {
    fn new(server: &TrustTunnelServer) -> Self {
        let entry = |(name, password): (&String, &String)| {
            let token = STANDARD.encode(format!("{name}:{password}"));
            (Sha256::digest(token).into(), user(name))
        };
        Users(server.users.iter().map(entry).collect())
    }

    fn check(&self, headers: &HeaderMap) -> Option<&Option<Arc<str>>> {
        let token = basic::token(headers.get(PROXY_AUTHORIZATION)?.as_bytes())?;
        self.0.get::<[u8; 32]>(&Sha256::digest(token).into())
    }
}

enum Service {
    Check,
    Udp,
    Tcp(Address),
}

impl Session<Users> {
    fn judge(&self, request: &Request<()>) -> Result<(Option<Arc<str>>, Service), StatusCode> {
        let user = self.server.check(request.headers());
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
    };
    const QUIC_IDLE: Duration = QUIC_IDLE;
    const AUTH_LIMIT: Option<Duration> = Some(HANDSHAKE_TIMEOUT);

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
    let users = Arc::new(Users::new(server));
    let mut protocol = Protocol {
        kind: InboundKind::TrustTunnel,
        stream: None,
        udp: None,
    };
    if server.networks.tcp {
        protocol.stream = Some(Arc::new(Tcp::new(server, users.clone(), env)?));
    }
    if server.networks.udp {
        let kept = env.kept();
        let tls = TlsSetup::new(&server.tls.tls, &kept.self_signed, env)?;
        let controller = controller(&server.congestion, &server.bbr_profile, server.cwnd);
        let service = Quic::new(users, tls, controller)?;
        protocol.udp = Some(OnUdp::Endpoint(quic::endpoint(service)));
    }
    Ok(protocol)
}

struct Tcp {
    users: Arc<Users>,
    tls: TlsServer,
    _cert_watches: CertificateWatches,
}

impl Tcp {
    fn new(
        server: &TrustTunnelServer,
        users: Arc<Users>,
        env: &ServerEnv<'_>,
    ) -> Result<Self, ServerError> {
        let setup = TlsSetup::new_tcp(&server.tls, env)?;
        Ok(Tcp {
            users,
            tls: TlsServer::new(&setup.options(vec![b"h2".to_vec()]))?,
            _cert_watches: setup.watches,
        })
    }
}

impl StreamService for Tcp {
    /// Lasts until the client authenticates: the listener bounds it, and with it the connection.
    fn serve(self: Arc<Self>, stream: TcpStream, peer: Peer, cx: Arc<InboundCx>) -> ServeFuture {
        Box::pin(async move {
            let Ok(stream) = self.tls.accept(stream).await else {
                return;
            };
            let session = Session::new(&self.users, peer, &cx);
            let authed = session.authed.clone();
            let stop = cx.tasks.child_token();
            let tasks = cx.tasks.with_stop(stop.clone());
            let stranger = stop.drop_guard();
            let requests = tasks.clone();
            let connection = tasks.spawn(async move {
                let answer =
                    |request, responder| Users::answer(session.clone(), request, responder);
                serve_h2(Box::new(stream), Users::LIMITS, &requests, answer).await;
            });
            tokio::select! {
                () = authed.wait() => {
                    stranger.disarm();
                }
                _ = connection => {}
            }
        })
    }
}

#[cfg(test)]
mod tests;
