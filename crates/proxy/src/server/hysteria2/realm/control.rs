use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use concord_common::serve::InboundCx;
use concord_common::{Address, BoxStream};
use http::header::ACCEPT;
use http::{Method, StatusCode};
use hyper::body::Incoming;
use serde_json::{Value, json};
use tokio::time::timeout;

use super::{
    CONNECT_RESP_TIMEOUT, CONTROL_TIMEOUT, DEFAULT_TTL_SECS, DEREGISTER_TIMEOUT, RealmConfig,
};
use crate::hysteria2::realm::control::{path_escape, read, send, status_error};
use crate::server::inner;

#[derive(Debug)]
pub(super) enum ControlError {
    Status { status: u16, err: io::Error },
    Io(io::Error),
}

impl ControlError {
    pub(super) fn is_session_lost(&self) -> bool {
        matches!(
            self,
            ControlError::Status {
                status: 401 | 404,
                ..
            }
        )
    }
}

impl fmt::Display for ControlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ControlError::Status { err, .. } | ControlError::Io(err) => err.fmt(f),
        }
    }
}

impl From<io::Error> for ControlError {
    fn from(err: io::Error) -> Self {
        ControlError::Io(err)
    }
}

pub(super) struct ControlClient {
    cfg: Arc<RealmConfig>,
    cx: Arc<InboundCx>,
}

impl ControlClient {
    pub(super) fn new(cfg: Arc<RealmConfig>, cx: Arc<InboundCx>) -> Self {
        ControlClient { cfg, cx }
    }

    async fn dial(&self) -> io::Result<BoxStream> {
        let addr = Address::new(&self.cfg.target.host, self.cfg.target.port);
        if self.cfg.target.https {
            let tls = self
                .cfg
                .tls
                .connect_dialing(
                    || {
                        let stream =
                            inner::dial(&self.cx, addr.clone(), self.cfg.proxy.clone(), None);
                        async move { Ok(stream) }
                    },
                    &self.cfg.target.host,
                )
                .await?;
            Ok(Box::new(tls))
        } else {
            Ok(inner::dial(&self.cx, addr, self.cfg.proxy.clone(), None))
        }
    }

    async fn send_http(
        &self,
        method: Method,
        path: &str,
        bearer: &str,
        body: Bytes,
    ) -> io::Result<(StatusCode, Bytes)> {
        let request = self.cfg.target.request(method, path, bearer);
        read(send(self.dial().await?, request, body, &self.cx.tasks).await?).await
    }

    pub(super) async fn register(
        &self,
        addrs: &[SocketAddr],
    ) -> Result<(String, u64), ControlError> {
        let body = json!({
            "addresses": addrs.iter().map(ToString::to_string).collect::<Vec<_>>(),
        })
        .to_string();
        let path = format!("/v1/{}", path_escape(&self.cfg.realm_id));
        let (status, resp) = timeout(
            CONTROL_TIMEOUT,
            self.send_http(Method::POST, &path, &self.cfg.token, Bytes::from(body)),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "realm register timed out"))??;
        if !status.is_success() {
            let code = status.as_u16();
            return Err(ControlError::Status {
                status: code,
                err: status_error(code, &resp),
            });
        }
        let val: Value = serde_json::from_slice(&resp)
            .map_err(|err| io::Error::other(format!("decode register response: {err}")))?;
        let sid = val
            .get("session_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| io::Error::other("register response missing session_id"))?
            .to_owned();
        let ttl = val
            .get("ttl")
            .and_then(Value::as_u64)
            .unwrap_or(DEFAULT_TTL_SECS);
        Ok((sid, ttl))
    }

    pub(super) async fn heartbeat(
        &self,
        sid: &str,
        updated: Option<&[SocketAddr]>,
    ) -> Result<u64, ControlError> {
        let body = match updated {
            Some(addrs) => Bytes::from(
                json!({ "addresses": addrs.iter().map(ToString::to_string).collect::<Vec<_>>() })
                    .to_string(),
            ),
            None => Bytes::new(),
        };
        let path = format!("/v1/{}/heartbeat", path_escape(&self.cfg.realm_id));
        let (status, resp) = timeout(
            CONTROL_TIMEOUT,
            self.send_http(Method::POST, &path, sid, body),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "realm heartbeat timed out"))??;
        if !status.is_success() {
            let code = status.as_u16();
            return Err(ControlError::Status {
                status: code,
                err: status_error(code, &resp),
            });
        }
        let ttl = serde_json::from_slice::<Value>(&resp)
            .ok()
            .and_then(|v| v.get("ttl").and_then(Value::as_u64))
            .unwrap_or(DEFAULT_TTL_SECS);
        Ok(ttl)
    }

    pub(super) async fn deregister(&self, sid: &str) {
        if sid.is_empty() {
            return;
        }
        let path = format!("/v1/{}", path_escape(&self.cfg.realm_id));
        let _ = timeout(
            DEREGISTER_TIMEOUT,
            self.send_http(Method::DELETE, &path, sid, Bytes::new()),
        )
        .await;
    }

    pub(super) async fn post_connects(
        &self,
        sid: &str,
        nonce_hex: &str,
        addrs: &[SocketAddr],
    ) -> io::Result<()> {
        let path = format!(
            "/v1/{}/connects/{}",
            path_escape(&self.cfg.realm_id),
            path_escape(nonce_hex)
        );
        let body = Bytes::from(
            json!({ "addresses": addrs.iter().map(ToString::to_string).collect::<Vec<_>>() })
                .to_string(),
        );
        let _ = timeout(
            CONNECT_RESP_TIMEOUT,
            self.send_http(Method::POST, &path, sid, body),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "realm connects timed out"))??;
        Ok(())
    }

    pub(super) async fn open_sse(&self, session_id: &str) -> io::Result<Incoming> {
        let path = format!("/v1/{}/events", path_escape(&self.cfg.realm_id));
        let request = (self.cfg.target.request(Method::GET, &path, session_id))
            .header(ACCEPT, "text/event-stream");
        let response = send(self.dial().await?, request, Bytes::new(), &self.cx.tasks).await?;
        if !response.status().is_success() {
            let (status, body) = read(response).await?;
            return Err(status_error(status.as_u16(), &body));
        }
        Ok(response.into_body())
    }
}
