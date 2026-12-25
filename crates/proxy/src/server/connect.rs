//! What the servers share that carry a flow per CONNECT request over HTTP/2 or HTTP/3.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use concord_common::serve::{InboundCx, Peer, ServeFuture};
use concord_quic::{ObfsSpec, SERVER_STREAMS, configure_datagrams, transport_config};
use concord_transport::connect::{
    Authenticated, ConnectLimits, Responder, limit_transport, serve_h3,
};
use concord_transport::h3io::H3_NO_ERROR;
use http::Request;
use quinn::congestion::ControllerFactory;
use quinn::{AsyncUdpSocket, IdleTimeout, Incoming};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use super::ServerError;
use super::certs::{CertificateWatches, TlsSetup};
use super::quic::{self, BoundSocket, QuicServer};

pub(super) trait ConnectServer: Sized + Send + Sync + 'static {
    const LIMITS: ConnectLimits;
    const QUIC_IDLE: Duration;
    /// How long a QUIC connection may go without a request that authenticates.
    const AUTH_LIMIT: Option<Duration>;

    fn answer(
        session: Session<Self>,
        request: Request<()>,
        responder: Responder,
    ) -> impl Future<Output = ()> + Send;
}

/// One connection. Each of its requests authenticates for itself.
pub(super) struct Session<S> {
    pub(super) server: Arc<S>,
    /// Raises the limits of a QUIC connection; HTTP/2's are the same for all.
    pub(super) authed: Authenticated,
    pub(super) peer: Peer,
    pub(super) cx: Arc<InboundCx>,
}

impl<S> Clone for Session<S> {
    fn clone(&self) -> Self {
        Session {
            server: self.server.clone(),
            authed: self.authed.clone(),
            peer: self.peer,
            cx: self.cx.clone(),
        }
    }
}

impl<S> Session<S> {
    pub(super) fn new(server: &Arc<S>, peer: Peer, cx: &Arc<InboundCx>) -> Self {
        Session {
            server: server.clone(),
            authed: Authenticated::default(),
            peer,
            cx: cx.clone(),
        }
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
        let mut transport = transport_config();
        let streams = u32::try_from(SERVER_STREAMS).unwrap_or(u32::MAX);
        limit_transport(&mut transport, streams);
        configure_datagrams(&mut transport, 0);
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
            let Ok(Ok(connection)) = timeout(quic::HANDSHAKE_LIMIT, connecting).await else {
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
