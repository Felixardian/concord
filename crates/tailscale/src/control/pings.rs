//! What the control server asks of the node itself, and the node's answers on the same channel.

use std::convert::Infallible;
use std::io;

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;

use super::connect::Session;
use crate::wire::map::PingRequest;

/// `ping` carries an HTTP request in `payload`, and wants the response back.
const REQUEST_TO_NODE: &str = "c2n";

/// The server repeats a request until it is answered; its URL tells one from another.
#[derive(Default)]
pub(super) struct Pings {
    last: String,
}

impl Pings {
    pub(super) fn is_new(&mut self, ping: &PingRequest) -> bool {
        if ping.url.is_empty() || ping.url == self.last {
            return false;
        }
        self.last.clone_from(&ping.url);
        true
    }
}

pub(super) async fn answer(session: &Session, ping: PingRequest) {
    let answered = match ping.types.as_str() {
        REQUEST_TO_NODE => match respond(&ping.payload).await {
            Ok(response) => session.send_to(Method::POST, &ping.url, response).await,
            Err(err) => Err(err.into()),
        },
        "" if ping.url_is_noise => session.send_to(Method::HEAD, &ping.url, Bytes::new()).await,
        kind => {
            tracing::debug!("[Tailscale] unsupported ping request {kind:?}");
            return;
        }
    };
    match answered {
        Err(err) => tracing::debug!("[Tailscale] ping request not answered: {err}"),
        Ok(()) if ping.log => tracing::info!("[Tailscale] answered a ping request"),
        Ok(()) => {}
    }
}

/// The response to a request, both as HTTP/1 has them on a connection.
async fn respond(request: &[u8]) -> io::Result<Bytes> {
    let io = TokioIo::new(tokio::io::join(request, Vec::new()));
    let connection = http1::Builder::new()
        .half_close(true)
        .keep_alive(false)
        .serve_connection(io, service_fn(serve));
    let parts = connection.without_shutdown().await;
    let (_, response) = parts
        .map_err(io::Error::other)?
        .io
        .into_inner()
        .into_inner();
    if response.is_empty() {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(response.into())
}

async fn serve(request: Request<Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
    let (status, body) = if request.uri().path() == "/echo" {
        match request.into_body().collect().await {
            Ok(body) => (StatusCode::OK, body.to_bytes()),
            Err(_) => (StatusCode::BAD_REQUEST, Bytes::new()),
        }
    } else {
        let why = Bytes::from_static(b"unknown c2n path\n");
        (StatusCode::BAD_REQUEST, why)
    };
    let mut response = Response::new(Full::new(body));
    *response.status_mut() = status;
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn response(request: &str) -> String {
        let response = respond(request.as_bytes()).await.unwrap();
        String::from_utf8(response.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn an_echo_returns_the_body_and_any_other_path_is_unknown() {
        let echo = "POST /echo HTTP/1.1\r\nHost: node\r\nContent-Length: 5\r\n\r\nhello";
        let echoed = response(echo).await;
        assert!(echoed.starts_with("HTTP/1.1 200 OK\r\n"), "{echoed}");
        assert!(echoed.ends_with("\r\n\r\nhello"), "{echoed}");

        let other = response("GET /debug/goroutines HTTP/1.1\r\nHost: node\r\n\r\n").await;
        assert!(other.starts_with("HTTP/1.1 400 "), "{other}");
        assert!(other.ends_with("unknown c2n path\n"), "{other}");
    }

    #[tokio::test]
    async fn what_is_no_request_gets_no_answer() {
        assert!(respond(b"").await.is_err());
        assert!(respond(b"GET /echo HTT").await.is_err());
    }

    #[test]
    fn a_repeated_request_is_answered_once() {
        let ask = |url: &str| PingRequest {
            url: url.to_owned(),
            ..PingRequest::default()
        };
        let mut pings = Pings::default();
        let asked = ["https://a/1", "https://a/1", "https://a/2", ""];
        assert_eq!(
            asked.map(|url| pings.is_new(&ask(url))),
            [true, false, true, false]
        );
    }
}
