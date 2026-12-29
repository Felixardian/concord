//! What the servers share that carry a flow per CONNECT request over HTTP/2 or HTTP/3.

use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use concord_common::serve::{InboundCx, Peer, ServeFuture};
use concord_common::{BoxStream, basic};
use concord_config::listener::TcpTls;
use concord_quic::{ObfsSpec, SERVER_STREAMS, configure_datagrams, transport_config};
use concord_tls::server::TlsServer;
use concord_transport::connect::{
    Authenticated, ConnectLimits, Responder, limit_transport, serve_h2, serve_h3,
};
use concord_transport::h3io::H3_NO_ERROR;
use http::{HeaderValue, Request};
use quinn::congestion::ControllerFactory;
use quinn::{AsyncUdpSocket, IdleTimeout, Incoming};
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use super::certs::{CertificateWatches, TlsSetup};
use super::quic::{self, BoundSocket, QuicServer};
use super::{ServerEnv, ServerError, user};

const DATAGRAM_FRAME: u64 = 16_383;
const DATAGRAM_SEND_QUEUE: usize = 32;

/// Users by the digest of their Basic token, so that a lookup tells nothing of how much of a
/// guess fits.
pub(super) struct BasicUsers(HashMap<[u8; 32], Option<Arc<str>>>);

impl BasicUsers {
    pub(super) fn new<'a>(users: impl IntoIterator<Item = (&'a String, &'a String)>) -> Self {
        let entry = |(name, password): (&String, &String)| {
            let token = STANDARD.encode(format!("{name}:{password}"));
            (Sha256::digest(token).into(), user(name))
        };
        BasicUsers(users.into_iter().map(entry).collect())
    }

    pub(super) fn check(&self, credentials: Option<&HeaderValue>) -> Option<&Option<Arc<str>>> {
        let token = basic::token(credentials?.as_bytes())?;
        self.0.get::<[u8; 32]>(&Sha256::digest(token).into())
    }
}

pub(super) struct TcpFront(Option<(TlsServer, CertificateWatches)>);

impl TcpFront {
    pub(super) fn new(
        tls: Option<&TcpTls>,
        alpn: Vec<Vec<u8>>,
        env: &ServerEnv<'_>,
    ) -> Result<Self, ServerError> {
        let Some(tls) = tls else {
            return Ok(TcpFront(None));
        };
        let setup = TlsSetup::new_tcp(tls, env)?;
        let server = TlsServer::new(&setup.options(alpn))?;
        Ok(TcpFront(Some((server, setup.watches))))
    }

    pub(super) async fn accept(&self, stream: TcpStream) -> Option<BoxStream> {
        match &self.0 {
            Some((tls, _)) => Some(Box::new(tls.accept(stream).await.ok()?)),
            None => Some(Box::new(stream)),
        }
    }
}

pub(super) trait ConnectServer: Sized + Send + Sync + 'static {
    const LIMITS: ConnectLimits;
    const QUIC_IDLE: Duration;
    /// How long a QUIC connection may go without a request that authenticates.
    const AUTH_LIMIT: Option<Duration>;
    type Shared: Clone + Default + Send + Sync;

    fn answer(
        session: Session<Self>,
        request: Request<()>,
        responder: Responder,
    ) -> impl Future<Output = ()> + Send;
}

/// One connection. Each of its requests authenticates for itself.
pub(super) struct Session<S: ConnectServer> {
    pub(super) server: Arc<S>,
    /// Raises the limits of a QUIC connection; HTTP/2's are the same for all.
    pub(super) authed: Authenticated,
    pub(super) shared: S::Shared,
    pub(super) peer: Peer,
    pub(super) cx: Arc<InboundCx>,
}

impl<S: ConnectServer> Clone for Session<S> {
    fn clone(&self) -> Self {
        Session {
            server: self.server.clone(),
            authed: self.authed.clone(),
            shared: self.shared.clone(),
            peer: self.peer,
            cx: self.cx.clone(),
        }
    }
}

impl<S: ConnectServer> Session<S> {
    pub(super) fn new(server: &Arc<S>, peer: Peer, cx: &Arc<InboundCx>) -> Self {
        Session {
            server: server.clone(),
            authed: Authenticated::default(),
            shared: S::Shared::default(),
            peer,
            cx: cx.clone(),
        }
    }
}

/// Serves an HTTP/2 connection until its client authenticates, and from there on its own: the
/// listener bounds the wait, and with it the connection of a stranger.
pub(super) async fn h2<S: ConnectServer>(stream: BoxStream, session: Session<S>) {
    let (authed, cx) = (session.authed.clone(), session.cx.clone());
    let stop = cx.tasks.child_token();
    let tasks = cx.tasks.with_stop(stop.clone());
    let stranger = stop.drop_guard();
    let requests = tasks.clone();
    let connection = tasks.spawn(async move {
        let answer = |request, responder| S::answer(session.clone(), request, responder);
        serve_h2(stream, S::LIMITS, &requests, answer).await;
    });
    tokio::select! {
        () = authed.wait() => {
            stranger.disarm();
        }
        _ = connection => {}
    }
}

pub(super) struct Quic<S> {
    server: Arc<S>,
    config: Arc<quinn::ServerConfig>,
    _cert_watches: CertificateWatches,
}

impl<S: ConnectServer> Quic<S> {
    pub(super) fn new(
        server: Arc<S>,
        tls: TlsSetup,
        controller: Arc<dyn ControllerFactory + Send + Sync>,
    ) -> Result<Self, ServerError> {
        Self::build(server, tls, controller, None)
    }

    pub(super) fn with_datagrams(
        server: Arc<S>,
        tls: TlsSetup,
        controller: Arc<dyn ControllerFactory + Send + Sync>,
        packet: u16,
    ) -> Result<Self, ServerError> {
        Self::build(server, tls, controller, Some(packet))
    }

    fn build(
        server: Arc<S>,
        tls: TlsSetup,
        controller: Arc<dyn ControllerFactory + Send + Sync>,
        datagrams: Option<u16>,
    ) -> Result<Self, ServerError> {
        let mut transport = transport_config();
        let streams = u32::try_from(SERVER_STREAMS).unwrap_or(u32::MAX);
        limit_transport(&mut transport, streams);
        configure_datagrams(&mut transport, datagrams.map_or(0, |_| DATAGRAM_FRAME));
        if let Some(packet) = datagrams {
            transport
                .initial_mtu(packet)
                .min_mtu(packet)
                .datagram_send_buffer_size(DATAGRAM_SEND_QUEUE * usize::from(packet));
        }
        transport.max_idle_timeout(IdleTimeout::try_from(S::QUIC_IDLE).ok());
        transport.congestion_controller_factory(controller);
        let crypto = quic::crypto(&tls, &[], false)?;
        let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        config.transport_config(Arc::new(transport));
        Ok(Quic {
            server,
            config: Arc::new(config),
            _cert_watches: tls.watches,
        })
    }
}

impl<S: ConnectServer> QuicServer for Quic<S> {
    type SocketState = ();

    fn obfs(&self) -> &ObfsSpec {
        &ObfsSpec::None
    }

    fn bind_socket(
        &self,
        raw: Arc<dyn AsyncUdpSocket>,
        _cx: &Arc<InboundCx>,
        _stop: CancellationToken,
    ) -> BoundSocket<()> {
        BoundSocket::plain(raw)
    }

    fn server_config(&self, _state: &()) -> quinn::ServerConfig {
        (*self.config).clone()
    }

    fn connection(
        self: Arc<Self>,
        incoming: Incoming,
        peer: Peer,
        cx: Arc<InboundCx>,
        _state: (),
    ) -> ServeFuture {
        Box::pin(async move {
            let Ok(connecting) = incoming.accept_with(self.config.clone()) else {
                return;
            };
            let connection = if S::LIMITS.protocol.is_some() {
                // An extended CONNECT waits for the SETTINGS, which need not wait for the client.
                connecting
                    .into_0rtt()
                    .ok()
                    .map(|(connection, _)| connection)
            } else {
                let connected = timeout(quic::HANDSHAKE_LIMIT, connecting).await;
                connected.ok().and_then(Result::ok)
            };
            let Some(connection) = connection else {
                return;
            };
            let session = Session::new(&self.server, peer, &cx);
            let authed = session.authed.clone();
            let answer = move |request, responder| S::answer(session.clone(), request, responder);
            let serving = serve_h3(connection.clone(), S::LIMITS, &authed, &cx.tasks, answer);
            let Some(limit) = S::AUTH_LIMIT else {
                return serving.await;
            };
            tokio::pin!(serving);
            let admitted = tokio::select! {
                () = &mut serving => return,
                admitted = timeout(limit, authed.wait()) => admitted.is_ok(),
            };
            if admitted {
                serving.await;
            } else {
                connection.close(H3_NO_ERROR, b"");
            }
        })
    }
}
