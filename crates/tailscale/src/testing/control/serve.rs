//! The server's connections: HTTP/1.1, the upgrade to Noise, and HTTP/2 inside it.

use std::convert::Infallible;
use std::io;
use std::sync::Arc;

use concord_tls::server::TlsServer;
use http::{HeaderValue, Method, StatusCode, header};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use hyper::upgrade::Upgraded;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_util::codec::Framed;
use tokio_util::io::{SinkWriter, StreamReader};
use ts_control_noise::BiCodec;
use ts_keys::MachineKeyPair;
use ts_noise::core::Session;

use super::{Reply, Scope, State, json_reply, reply, text};

pub(super) async fn serve(
    state: Arc<State>,
    scope: Scope,
    tls: Option<TlsServer>,
    stream: TcpStream,
) {
    match tls {
        None => serve_http(state, scope, stream).await,
        Some(tls) => {
            if let Ok(stream) = tls.accept(stream).await {
                serve_http(state, scope, stream).await;
            }
        }
    }
}

async fn serve_http<S>(state: Arc<State>, scope: Scope, stream: S)
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let service = service_fn(move |request| plain(state.clone(), scope.clone(), request));
    let _ = http1::Builder::new()
        .serve_connection(TokioIo::new(stream), service)
        .with_upgrades()
        .await;
}

async fn plain(
    state: Arc<State>,
    scope: Scope,
    mut request: Request<Incoming>,
) -> Result<Response<Reply>, Infallible> {
    state.gate().await;
    Ok(match (request.method(), request.uri().path()) {
        (&Method::GET, "/key") => key(&state),
        (&Method::POST, "/ts2021") => upgrade(&state, &scope, &mut request),
        _ => text(StatusCode::NOT_FOUND, "no such page"),
    })
}

fn key(state: &State) -> Response<Reply> {
    let inner = state.inner.borrow();
    if let Some(location) = &inner.key_moved {
        let mut answer = text(StatusCode::MOVED_PERMANENTLY, "moved");
        let location = HeaderValue::from_str(location).expect("a location");
        answer.headers_mut().insert(header::LOCATION, location);
        return answer;
    }
    let own = || state.key.public.to_string();
    json_reply(&json!({
        "legacyPublicKey": format!("mkey:{}", "0".repeat(64)),
        "publicKey": inner.key_told.clone().unwrap_or_else(own),
    }))
}

fn upgrade(state: &Arc<State>, scope: &Scope, request: &mut Request<Incoming>) -> Response<Reply> {
    let Some((response, session, machine)) = state.handshake(request.headers()) else {
        return text(StatusCode::BAD_REQUEST, "bad handshake");
    };
    let upgraded = hyper::upgrade::on(request);
    let state = state.clone();
    let streams = scope.clone();
    scope.spawn(async move {
        let Ok(upgraded) = upgraded.await else {
            return;
        };
        let io = TokioIo::new(upgraded);
        // The client hanging up is the usual end.
        let _ = tunnel(state, streams, io, response, session, machine).await;
    });
    let mut answer = reply(StatusCode::SWITCHING_PROTOCOLS, Reply::Full(None));
    let headers = answer.headers_mut();
    headers.insert(
        header::UPGRADE,
        HeaderValue::from_static("tailscale-control-protocol"),
    );
    headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    answer
}

async fn tunnel(
    state: Arc<State>,
    scope: Scope,
    mut io: TokioIo<Upgraded>,
    response: Vec<u8>,
    session: Session,
    machine: String,
) -> io::Result<()> {
    io.write_all(&response).await?;
    io.flush().await?;
    let framed = Framed::new(io, BiCodec::from(session));
    let mut noise = SinkWriter::new(StreamReader::new(framed));
    let early = state.inner.borrow().early_payload;
    if early {
        noise.write_all(&early_payload()).await?;
        noise.flush().await?;
    }
    let service = service_fn(move |request| secured(state.clone(), machine.clone(), request));
    http2::Builder::new(scope)
        .serve_connection(TokioIo::new(noise), service)
        .await
        .map_err(io::Error::other)
}

/// Go's `EarlyNoise`, behind its magic and a big-endian length.
fn early_payload() -> Vec<u8> {
    let challenge = MachineKeyPair::random().public.to_string();
    let json = json!({ "nodeKeyChallenge": challenge.replace("mkey:", "chalpub:") }).to_string();
    let length = u32::try_from(json.len()).expect("a short payload");
    [
        b"\xff\xff\xffTS".as_slice(),
        &length.to_be_bytes(),
        json.as_bytes(),
    ]
    .concat()
}

async fn secured(
    state: Arc<State>,
    machine: String,
    request: Request<Incoming>,
) -> Result<Response<Reply>, Infallible> {
    state.gate().await;
    let path = request.uri().path().to_owned();
    let method = request.method().to_string();
    let Ok(body) = request.into_body().collect().await else {
        return Ok(text(StatusCode::BAD_REQUEST, "unreadable body"));
    };
    if path.starts_with("/ping/") {
        let body = String::from_utf8_lossy(&body.to_bytes()).into_owned();
        state
            .inner
            .send_modify(|inner| inner.pongs.push((method, path, body)));
        return Ok(text(StatusCode::OK, ""));
    }
    let Ok(body) = serde_json::from_slice::<Value>(&body.to_bytes()) else {
        return Ok(text(StatusCode::BAD_REQUEST, "body is not JSON"));
    };
    Ok(match path.as_str() {
        "/machine/register" => json_reply(&state.register(&machine, body).await),
        "/machine/map" => state.map(&machine, body),
        path => match path.strip_prefix("/machine/tka/") {
            Some(what) => state.tailnet_lock(what, body),
            None => text(StatusCode::NOT_FOUND, "no such page"),
        },
    })
}
