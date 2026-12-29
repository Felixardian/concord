use std::io;
use std::sync::Arc;

use concord_common::{CoreError, DialCx, Tasks};
use concord_config::proxy::MasqueNetwork;
use concord_quic::{QuicConn, io_error};
use concord_transport::h3io::H3Conn;
use h3::error::StreamError;
use http::{Method, Request};

use super::config::Config;

pub(super) use concord_transport::h3io::{BidiStream as RequestStream, SendStream as Send};

pub(super) struct Client {
    pub(super) quic: QuicConn,
    h3: H3Conn,
    pub(super) tasks: Tasks,
}

impl Client {
    pub(super) async fn connect(config: &Config, cx: &DialCx<'_>) -> io::Result<Arc<Self>> {
        let mut endpoint = quinn::EndpointConfig::default();
        endpoint.cid_generator(|| Box::new(quinn_proto::RandomConnectionIdGenerator::new(20)));
        let quic = config.link.connect_endpoint(cx, endpoint).await?;
        let ip = config.network != MasqueNetwork::H3L4Proxy;
        let (mut driver, requests) = builder(ip)
            .build(h3_quinn::Connection::new(quic.conn.clone()))
            .await
            .map_err(io_error)?;
        // This owns the driver until peer validation finishes; only then may the task poll it.
        if ip {
            if !std::future::poll_fn(|cx| driver.poll_peer_datagrams(cx))
                .await
                .map_err(io_error)?
            {
                return Err(io::Error::other(
                    "MASQUE server did not enable HTTP datagrams",
                ));
            }
            if quic.conn.max_datagram_size().is_none() {
                return Err(io::Error::other(
                    "MASQUE server did not enable QUIC datagrams",
                ));
            }
        }
        let tasks = config.link.tasks.clone();
        let h3 = H3Conn::spawn(quic.conn.clone(), (driver, requests), (), &tasks);
        Ok(Arc::new(Self { quic, h3, tasks }))
    }

    pub(super) fn usable(&self) -> bool {
        self.h3.takes_streams()
    }

    pub(super) async fn request(
        &self,
        config: &Config,
        target: Option<&str>,
    ) -> io::Result<RequestStream> {
        let mut request = if let Some(target) = target {
            Request::builder()
                .method(Method::CONNECT)
                .uri(format!("https://{target}"))
                .header("accept-encoding", "gzip")
                .header("user-agent", "quic-go HTTP/3")
                .body(())
        } else {
            Request::builder()
                .method(Method::CONNECT)
                .uri(config.uri.clone())
                .header("capsule-protocol", "?1")
                .body(())
        }
        .map_err(io_error)?;
        if target.is_none() {
            request
                .extensions_mut()
                .insert(h3::ext::Protocol::CF_CONNECT_IP);
        }
        self.send_request(request, target.is_none()).await
    }

    async fn send_request(&self, request: Request<()>, ip: bool) -> io::Result<RequestStream> {
        let mut stream = match self.h3.send(request).await {
            Ok(stream) => stream,
            Err(error) => {
                // A GOAWAY leaves the connection to the streams it has (RFC 9114 §5.2).
                if !ip && !matches!(error, StreamError::RemoteClosing { .. }) {
                    self.quic.conn.close(
                        quinn::VarInt::from_u32(0),
                        b"HTTP/3 request creation failed",
                    );
                }
                return Err(io_error(error));
            }
        };
        let response = stream.recv_response().await.map_err(io_error)?;
        if !response.status().is_success() || (ip && response.status() != http::StatusCode::OK) {
            let message = format!("MASQUE CONNECT rejected: {}", response.status());
            if ip || matches!(response.status().as_u16(), 401 | 407) {
                return Err(io::Error::other(message));
            }
            return Err(CoreError::TargetRefused(message).into());
        }
        Ok(stream)
    }
}

pub(super) fn builder(ip: bool) -> h3::client::Builder {
    let mut builder = h3::client::builder();
    builder
        .send_grease(false)
        .max_field_section_size(10 << 20)
        .omit_zero_settings(true)
        .enable_datagram(ip)
        .enable_legacy_datagram(ip);
    builder
}
