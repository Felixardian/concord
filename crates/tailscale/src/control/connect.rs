//! A connection to the control server: HTTP/2 inside the server's Noise channel.

use std::fmt;
use std::io;
use std::net::IpAddr;
use std::pin::pin;
use std::time::Duration;

use bytes::Bytes;
use concord_common::redirect::{MAX_REDIRECTS, is_redirect_status};
use concord_common::{BoxStream, IpVersion, PeekedStream, Tasks};
use concord_tls::{TlsConnector, TlsOptions};
use http::header::{CONNECTION, CONTENT_TYPE, HOST, LOCATION, RETRY_AFTER, UPGRADE};
use http::{HeaderValue, Method, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt as _, Empty, Full, Limited};
use hyper::body::Incoming;
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc2822;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite};
use tokio_util::sync::DropGuard;
use tokio_util::task::AbortOnDropHandle;
use ts_capabilityversion::CapabilityVersion;
use ts_control_noise::Handshake;
use ts_keys::{MachineKeyPair, MachinePublicKey};
use url::{Position, Url};

use super::REQUEST_TIMEOUT;
use super::records::Records;
use crate::types::{CAPABILITY_VERSION, Env, NodeError};
use crate::wire::register::OverTlsPublicKeyResponse;

const DEFAULT_HOST: &str = "controlplane.tailscale.com";
const LOGIN_HOST: &str = "login.tailscale.com";
const HTTP_PORT: u16 = 80;
const HTTPS_PORT: u16 = 443;
const UPGRADE_PROTOCOL: &str = "tailscale-control-protocol";
const HANDSHAKE_HEADER: &str = "X-Tailscale-Handshake";
const BALANCER_HEADER: &str = "Ts-Lb";
pub(super) const MAP_PATH: &str = "/machine/map";
const EARLY_MAGIC: &[u8] = b"\xff\xff\xffTS";
const EARLY_HEADER_BYTES: usize = 9;
const MAX_EARLY_BYTES: u64 = 10 << 20;
const MAX_KEY_BYTES: usize = 64 << 10;
const MAX_TEXT_CHARS: usize = 200;
const FALLBACK_DELAY: Duration = Duration::from_millis(500);
const PING_INTERVAL: Duration = Duration::from_secs(30);
const PING_TIMEOUT: Duration = Duration::from_secs(15);
const STREAM_WINDOW: u32 = 4 << 20;
const CONNECTION_WINDOW: u32 = 1 << 30;
const RETRY_AFTER_MAX: Duration = Duration::from_secs(3600);
const RETRY_AFTER_MIN: Duration = Duration::from_secs(5);
const RETRY_AFTER_JITTER: Duration = Duration::from_secs(5);

/// Where the control server is, as the profile names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ControlUrl {
    pub(crate) https: bool,
    pub(crate) host: String,
    pub(crate) port: u16,
    /// Empty, or a path without a trailing slash. Every request carries it but the upgrade.
    pub(crate) prefix: String,
}

impl ControlUrl {
    /// Empty text is Tailscale's own server.
    pub(crate) fn parse(text: &str) -> Result<Self, NodeError> {
        let refuse = |why: &str| NodeError::Fatal(format!("control-url {why}"));
        if text.contains('#') {
            return Err(refuse("must not have a fragment"));
        }
        let (https, host, port, prefix) = if text.is_empty() {
            (true, DEFAULT_HOST.to_owned(), HTTPS_PORT, String::new())
        } else {
            let uri: Uri = text.parse().map_err(|_| refuse("is not a URL"))?;
            let https = match uri.scheme_str() {
                Some("https") => true,
                Some("http") => false,
                _ => return Err(refuse("must begin with http:// or https://")),
            };
            let authority = uri.authority().ok_or_else(|| refuse("names no host"))?;
            if authority.as_str().contains('@') {
                return Err(refuse("must not carry a user name or password"));
            }
            if uri.query().is_some() {
                return Err(refuse("must not have a query"));
            }
            let host = authority.host();
            let port = match authority.port_u16() {
                Some(0) => return Err(refuse("has port 0")),
                Some(port) => port,
                None if authority.as_str() != host => return Err(refuse("has an invalid port")),
                None if https => HTTPS_PORT,
                None => HTTP_PORT,
            };
            let host = host.trim_start_matches('[').trim_end_matches(']');
            if host.is_empty() {
                return Err(refuse("names no host"));
            }
            let prefix = uri.path().trim_end_matches('/');
            (https, host.to_owned(), port, prefix.to_owned())
        };
        let synonym = https && port == HTTPS_PORT && prefix.is_empty() && host == LOGIN_HOST;
        Ok(Self {
            https,
            host: if synonym {
                DEFAULT_HOST.to_owned()
            } else {
                host
            },
            port,
            prefix,
        })
    }

    fn bracketed_host(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        }
    }

    fn authority(&self) -> String {
        let default = if self.https { HTTPS_PORT } else { HTTP_PORT };
        if self.port == default {
            self.bracketed_host()
        } else {
            format!("{}:{}", self.bracketed_host(), self.port)
        }
    }

    /// The port the upgrade is tried on in the clear, and the TLS port behind it. An `https` URL
    /// still has port 80 tried first: Noise protects the channel by itself.
    fn upgrade_ports(&self) -> (u16, Option<u16>) {
        if self.https {
            return (HTTP_PORT, Some(self.port));
        }
        let private = match self.host.parse::<IpAddr>().map(|addr| addr.to_canonical()) {
            Ok(IpAddr::V4(addr)) => addr.is_private() || addr.is_loopback(),
            Ok(IpAddr::V6(addr)) => addr.is_unique_local() || addr.is_loopback(),
            Err(_) => self.host == "localhost",
        };
        (self.port, (!private).then_some(HTTPS_PORT))
    }
}

/// The form the state on disk keeps, which [`ControlUrl::parse`] reads back as the same value.
impl fmt::Display for ControlUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scheme = if self.https { "https" } else { "http" };
        write!(f, "{scheme}://{}{}", self.authority(), self.prefix)
    }
}

/// A request the server turned down, carried inside [`NodeError::Retry`].
#[derive(Debug, thiserror::Error)]
#[error("control server answered {status}: {text}")]
struct Refusal {
    status: StatusCode,
    text: String,
    wait: Option<Duration>,
    removed: bool,
}

fn refusal(err: &io::Error) -> Option<&Refusal> {
    err.get_ref()?.downcast_ref()
}

/// How long a rate-limiting server asked to be left alone.
pub(crate) fn retry_after(err: &NodeError) -> Option<Duration> {
    match err {
        NodeError::Retry(err) => refusal(err)?.wait,
        _ => None,
    }
}

/// Whether a map request was answered with 404: the server no longer has the node.
pub(crate) fn is_removed(err: &NodeError) -> bool {
    matches!(err, NodeError::Retry(err) if refusal(err).is_some_and(|refusal| refusal.removed))
}

pub(crate) fn cut(text: &str) -> String {
    text.trim().chars().take(MAX_TEXT_CHARS).collect()
}

/// Only the position: serde's own message quotes the value, which may be a login link.
pub(crate) fn unreadable(err: &serde_json::Error) -> io::Error {
    let (line, column) = (err.line(), err.column());
    let text = format!("unreadable answer from the control server at {line}:{column}");
    io::Error::new(io::ErrorKind::InvalidData, text)
}

/// Requests share the connection; dropping this closes it.
pub(crate) struct Session {
    sender: http2::SendRequest<Full<Bytes>>,
    authority: String,
    prefix: String,
    /// Ends the connection's tasks, hyper's own included.
    _close: DropGuard,
}

impl Session {
    /// `tasks` carries the connection's driver and ends it.
    pub(crate) async fn open(
        env: &dyn Env,
        server: &ControlUrl,
        machine: &MachineKeyPair,
        tasks: &Tasks,
    ) -> Result<Self, NodeError> {
        let close = tasks.child_token();
        let tasks = tasks.with_stop(close.clone());
        let close = close.drop_guard();
        let server_key = bounded(fetch_key(env, server, &tasks)).await?;
        let noise = upgrade(env, server, machine, &server_key, &tasks).await?;
        let mut builder = http2::Builder::new(tasks.clone());
        builder
            .timer(TokioTimer::new())
            .initial_stream_window_size(STREAM_WINDOW)
            .initial_connection_window_size(CONNECTION_WINDOW)
            .keep_alive_interval(PING_INTERVAL)
            .keep_alive_timeout(PING_TIMEOUT)
            .keep_alive_while_idle(true);
        let (sender, connection) = bounded(async {
            let handshake = builder.handshake::<_, Full<Bytes>>(TokioIo::new(noise));
            handshake.await.map_err(io::Error::other)
        })
        .await?;
        tasks.spawn(async move {
            if let Err(err) = connection.await {
                tracing::debug!("[Tailscale] control connection ended: {err}");
            }
        });
        Ok(Self {
            sender,
            authority: server.authority(),
            prefix: server.prefix.clone(),
            _close: close,
        })
    }

    /// An answer other than 200 is an error, with the start of its text. The time bound ends with
    /// the answer's head; its body is the caller's to watch.
    pub(crate) async fn post<T: Serialize + Sync>(
        &self,
        path: &str,
        body: &T,
    ) -> Result<Response<Incoming>, NodeError> {
        bounded(self.send(Method::POST, path, body)).await
    }

    /// [`Self::post`], and the whole answer, refused above `limit` bytes.
    pub(crate) async fn call<T: Serialize + Sync>(
        &self,
        path: &str,
        body: &T,
        limit: usize,
    ) -> Result<Bytes, NodeError> {
        bounded(self.call_held(path, body, limit)).await
    }

    /// [`Self::call`] for an answer the server holds back as long as it likes: only the
    /// connection's pings bound it.
    pub(crate) async fn call_held<T: Serialize + Sync>(
        &self,
        path: &str,
        body: &T,
        limit: usize,
    ) -> Result<Bytes, NodeError> {
        self.whole(Method::POST, path, body, limit).await
    }

    /// [`Self::call`] for the requests Go makes with this method, a body notwithstanding.
    pub(crate) async fn get<T: Serialize + Sync>(
        &self,
        path: &str,
        body: &T,
        limit: usize,
    ) -> Result<Bytes, NodeError> {
        bounded(self.whole(Method::GET, path, body, limit)).await
    }

    async fn whole<T: Serialize + Sync>(
        &self,
        method: Method,
        path: &str,
        body: &T,
        limit: usize,
    ) -> Result<Bytes, NodeError> {
        let response = self.send(method, path, body).await?;
        let whole = Limited::new(response.into_body(), limit).collect().await;
        Ok(whole.map_err(io::Error::other)?.to_bytes())
    }

    /// To a URL the server gave, whatever the answer. The channel leads to that server alone.
    pub(crate) async fn send_to(
        &self,
        method: Method,
        url: &str,
        body: Bytes,
    ) -> Result<(), NodeError> {
        let request = Request::builder().method(method).uri(url);
        let request = request.body(Full::new(body)).map_err(io::Error::other)?;
        let sending = self.sender.clone().send_request(request);
        bounded(async { sending.await.map_err(io::Error::other) }).await?;
        Ok(())
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.sender.is_closed()
    }

    async fn send<T: Serialize + Sync>(
        &self,
        method: Method,
        path: &str,
        body: &T,
    ) -> Result<Response<Incoming>, NodeError> {
        let body = serde_json::to_vec(body).map_err(io::Error::other)?;
        let uri = format!("https://{}{}{path}", self.authority, self.prefix);
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .header(CONTENT_TYPE, "application/json");
        for key in balancer_keys(&body) {
            request = request.header(BALANCER_HEADER, key);
        }
        let request = request
            .body(Full::new(Bytes::from(body)))
            .map_err(io::Error::other)?;
        let response = self.sender.clone().send_request(request).await;
        let response = response.map_err(io::Error::other)?;
        if response.status() == StatusCode::OK {
            Ok(response)
        } else {
            Err(refused(path, response).await.into())
        }
    }
}

fn balancer_keys(body: &[u8]) -> impl Iterator<Item = String> + use<> {
    #[derive(Default, Deserialize)]
    #[serde(default, rename_all = "PascalCase")]
    struct Keys {
        old_node_key: String,
        node_key: String,
    }
    let keys: Keys = serde_json::from_slice(body).unwrap_or_default();
    [keys.old_node_key, keys.node_key]
        .into_iter()
        .filter(|key| {
            let hex = key.strip_prefix("nodekey:");
            hex.is_some_and(|hex| hex.bytes().any(|digit| digit != b'0'))
        })
}

async fn bounded<T, E: From<io::Error>>(work: impl Future<Output = Result<T, E>>) -> Result<T, E> {
    tokio::time::timeout(REQUEST_TIMEOUT, work)
        .await
        .unwrap_or_else(|_| Err(io::Error::from(io::ErrorKind::TimedOut).into()))
}

async fn connect(env: &dyn Env, host: &str, port: u16, tls: bool) -> io::Result<BoxStream> {
    let stream = env.dial(host, port, IpVersion::Dual).await?;
    if !tls {
        return Ok(stream);
    }
    let tls = TlsConnector::new(TlsOptions::default(), env.trust().clone())?;
    Ok(Box::new(tls.connect_unaligned(stream, host).await?))
}

/// An HTTP/1.1 connection for one request, whose driver ends with the handle.
async fn single_request(
    stream: BoxStream,
    tasks: &Tasks,
) -> io::Result<(http1::SendRequest<Empty<Bytes>>, AbortOnDropHandle<()>)> {
    let handshake = http1::handshake::<_, Empty<Bytes>>(TokioIo::new(stream)).await;
    let (sender, connection) = handshake.map_err(io::Error::other)?;
    let driver = tasks.spawn(async move {
        // The request and the upgrade report what goes wrong.
        let _ = connection.with_upgrades().await;
    });
    Ok((sender, AbortOnDropHandle::new(driver)))
}

async fn fetch_key(
    env: &dyn Env,
    server: &ControlUrl,
    tasks: &Tasks,
) -> io::Result<MachinePublicKey> {
    let mut at = ControlUrl {
        prefix: String::new(),
        ..server.clone()
    };
    let mut path = format!("{}/key?v={CAPABILITY_VERSION}", server.prefix);
    for _ in 0..MAX_REDIRECTS {
        let stream = connect(env, &at.host, at.port, at.https).await?;
        let (mut sender, _driver) = single_request(stream, tasks).await?;
        let request = Request::get(&path)
            .header(HOST, at.authority())
            .header(CONNECTION, "close")
            .body(Empty::new())
            .map_err(io::Error::other)?;
        let response = sender.send_request(request).await;
        let response = response.map_err(io::Error::other)?;
        if is_redirect_status(response.status().as_u16())
            && let Some(to) = response.headers().get(LOCATION)
        {
            (at, path) = redirected(&at, &path, to)
                .ok_or_else(|| io::Error::other("control server redirects /key to no web page"))?;
            continue;
        }
        if response.status() != StatusCode::OK {
            return Err(refused("/key", response).await);
        }
        let body = Limited::new(response.into_body(), MAX_KEY_BYTES);
        let body = body.collect().await.map_err(io::Error::other)?.to_bytes();
        let keys: OverTlsPublicKeyResponse =
            serde_json::from_slice(&body).map_err(|err| unreadable(&err))?;
        return keys
            .public_key
            .ok_or_else(|| io::Error::other("control server is too old: it has no Noise key"));
    }
    Err(io::Error::other(
        "control server redirects /key without end",
    ))
}

/// The server and the path that `to` names, seen from `path` on `at`.
fn redirected(at: &ControlUrl, path: &str, to: &HeaderValue) -> Option<(ControlUrl, String)> {
    let base = Url::parse(&format!("{at}{path}")).ok()?;
    let to = base.join(to.to_str().ok()?).ok()?;
    let https = match to.scheme() {
        "https" => true,
        "http" => false,
        _ => return None,
    };
    let host = to.host_str()?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let at = ControlUrl {
        https,
        host: host.to_owned(),
        port: to.port_or_known_default()?,
        prefix: String::new(),
    };
    Some((
        at,
        to[Position::BeforePath..Position::AfterQuery].to_owned(),
    ))
}

async fn upgrade(
    env: &dyn Env,
    server: &ControlUrl,
    machine: &MachineKeyPair,
    server_key: &MachinePublicKey,
    tasks: &Tasks,
) -> io::Result<impl AsyncRead + AsyncWrite + Unpin + Send + 'static> {
    let (plain, secure) = server.upgrade_ports();
    let attempt = |port, tls| {
        bounded(upgrade_once(
            env, server, port, tls, machine, server_key, tasks,
        ))
    };
    match secure {
        Some(secure) => with_fallback(attempt(plain, false), attempt(secure, true)).await,
        None => attempt(plain, false).await,
    }
}

async fn upgrade_once(
    env: &dyn Env,
    server: &ControlUrl,
    port: u16,
    tls: bool,
    machine: &MachineKeyPair,
    server_key: &MachinePublicKey,
    tasks: &Tasks,
) -> io::Result<impl AsyncRead + AsyncWrite + Unpin + Send + 'static> {
    let version = CapabilityVersion::new(CAPABILITY_VERSION).unwrap_or_default();
    let prologue = format!("Tailscale Control Protocol v{version}");
    let (handshake, initiation) = Handshake::initialize(&prologue, machine, server_key, version);
    let stream = connect(env, &server.host, port, tls).await?;
    let (mut sender, _driver) = single_request(stream, tasks).await?;
    let request = Request::post("/ts2021")
        .header(HOST, format!("{}:{port}", server.bracketed_host()))
        .header(UPGRADE, UPGRADE_PROTOCOL)
        .header(CONNECTION, "upgrade")
        .header(HANDSHAKE_HEADER, initiation)
        .body(Empty::new())
        .map_err(io::Error::other)?;
    let response = sender.send_request(request).await;
    let response = response.map_err(io::Error::other)?;
    if response.status() != StatusCode::SWITCHING_PROTOCOLS {
        return Err(refused("/ts2021", response).await);
    }
    let protocol = response.headers().get(UPGRADE);
    if protocol.is_none_or(|protocol| protocol != UPGRADE_PROTOCOL) {
        return Err(io::Error::other(
            "control server switched to another protocol",
        ));
    }
    let upgraded = hyper::upgrade::on(response).await;
    let upgraded = upgraded.map_err(io::Error::other)?;
    let noise = handshake
        .complete(Records::new(TokioIo::new(upgraded)), machine)
        .await?;
    past_early_data(noise).await
}

/// `first`, and `second` once the first has failed or had its head start. The first success wins.
async fn with_fallback<T>(
    first: impl Future<Output = io::Result<T>>,
    second: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    let mut first = pin!(first);
    let mut second = pin!(second);
    tokio::select! {
        result = &mut first => return match result {
            Ok(won) => Ok(won),
            Err(plain) => second.await.map_err(|tls| both_failed(plain, tls)),
        },
        () = tokio::time::sleep(FALLBACK_DELAY) => {}
    }
    tokio::select! {
        result = &mut first => match result {
            Ok(won) => Ok(won),
            Err(plain) => second.await.map_err(|tls| both_failed(plain, tls)),
        },
        result = &mut second => match result {
            Ok(won) => Ok(won),
            Err(tls) => first.await.map_err(|plain| both_failed(plain, tls)),
        },
    }
}

fn both_failed(plain: io::Error, tls: io::Error) -> io::Error {
    let has_wait = |err: &io::Error| refusal(err).is_some_and(|refusal| refusal.wait.is_some());
    if has_wait(&tls) {
        tls
    } else if has_wait(&plain) {
        plain
    } else {
        io::Error::other(format!("upgrade over HTTP: {plain}; over HTTPS: {tls}"))
    }
}

/// Skips what a server may say between the Noise handshake and HTTP/2.
async fn past_early_data<S: AsyncRead + Unpin>(mut stream: S) -> io::Result<PeekedStream<S>> {
    let mut header = [0; EARLY_HEADER_BYTES];
    stream.read_exact(&mut header).await?;
    let length = header.strip_prefix(EARLY_MAGIC);
    let Some(length) = length.and_then(|rest| rest.first_chunk::<4>()) else {
        return Ok(PeekedStream::new(header.to_vec(), stream));
    };
    let length = u64::from(u32::from_be_bytes(*length));
    if length > MAX_EARLY_BYTES {
        let text = "control server's early payload is too long";
        return Err(io::Error::new(io::ErrorKind::InvalidData, text));
    }
    let mut payload = (&mut stream).take(length);
    if tokio::io::copy(&mut payload, &mut tokio::io::sink()).await? < length {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(PeekedStream::new(Bytes::new(), stream))
}

async fn refused(path: &str, response: Response<Incoming>) -> io::Error {
    let status = response.status();
    let asked = response.headers().get(RETRY_AFTER);
    let asked = asked.map(|value| value.to_str().unwrap_or_default());
    let wait = rate_limit_wait(status, asked, OffsetDateTime::now_utc());
    let mut body = response.into_body();
    let mut head = Vec::new();
    // Four bytes are the most a character takes. A body that breaks off has said enough.
    while head.len() < MAX_TEXT_CHARS * 4
        && let Some(Ok(frame)) = body.frame().await
    {
        if let Ok(data) = frame.into_data() {
            head.extend_from_slice(&data);
        }
    }
    io::Error::other(Refusal {
        status,
        text: cut(&String::from_utf8_lossy(&head)),
        wait,
        removed: status == StatusCode::NOT_FOUND && path == MAP_PATH,
    })
}

fn rate_limit_wait(
    status: StatusCode,
    retry_after: Option<&str>,
    now: OffsetDateTime,
) -> Option<Duration> {
    let limited = status == StatusCode::TOO_MANY_REQUESTS
        || (status == StatusCode::SERVICE_UNAVAILABLE && retry_after.is_some());
    if !limited {
        return None;
    }
    let asked = retry_after.and_then(|value| match value.parse::<i64>() {
        Ok(seconds) => u64::try_from(seconds).ok().map(Duration::from_secs),
        Err(_) => {
            let at = OffsetDateTime::parse(value, &Rfc2822).ok()?;
            Duration::try_from(at - now).ok()
        }
    });
    let usable = asked.filter(|wait| !wait.is_zero() && *wait <= RETRY_AFTER_MAX);
    Some(usable.unwrap_or_else(|| {
        RETRY_AFTER_MIN + rand::random_range(Duration::ZERO..RETRY_AFTER_JITTER)
    }))
}

#[cfg(test)]
mod tests {
    use tokio_util::sync::CancellationToken;
    use tokio_util::task::TaskTracker;

    use super::*;
    use crate::testing::{FakeControl, TestEnv};

    fn url(text: &str) -> ControlUrl {
        ControlUrl::parse(text).unwrap()
    }

    #[test]
    fn control_urls_name_a_server_and_its_upgrade_ports() {
        let default = DEFAULT_HOST;
        for (text, https, host, port, prefix, ports) in [
            ("", true, default, 443, "", (80, Some(443))),
            (
                "https://login.tailscale.com/",
                true,
                default,
                443,
                "",
                (80, Some(443)),
            ),
            (
                "https://hs.example/",
                true,
                "hs.example",
                443,
                "",
                (80, Some(443)),
            ),
            (
                "https://hs.example:8443",
                true,
                "hs.example",
                8443,
                "",
                (80, Some(8443)),
            ),
            (
                "http://hs.example",
                false,
                "hs.example",
                80,
                "",
                (80, Some(443)),
            ),
            (
                "http://hs.example:8080/a/b/",
                false,
                "hs.example",
                8080,
                "/a/b",
                (8080, Some(443)),
            ),
            (
                "http://192.168.1.2:8080",
                false,
                "192.168.1.2",
                8080,
                "",
                (8080, None),
            ),
            ("http://localhost", false, "localhost", 80, "", (80, None)),
            ("http://[::1]:8080", false, "::1", 8080, "", (8080, None)),
        ] {
            let parsed = url(text);
            let got = (
                parsed.https,
                parsed.host.as_str(),
                parsed.port,
                parsed.prefix.as_str(),
            );
            assert_eq!(got, (https, host, port, prefix), "{text}");
            assert_eq!(parsed.upgrade_ports(), ports, "{text}");
            assert_eq!(url(&parsed.to_string()), parsed, "{text}");
        }
    }

    #[test]
    fn a_control_url_is_written_without_what_goes_without_saying() {
        for (text, written) in [
            ("", "https://controlplane.tailscale.com"),
            (
                "https://login.tailscale.com:443",
                "https://controlplane.tailscale.com",
            ),
            ("https://hs.example:443/", "https://hs.example"),
            ("http://hs.example:80/a/", "http://hs.example/a"),
            ("http://[::1]:8080", "http://[::1]:8080"),
        ] {
            assert_eq!(url(text).to_string(), written, "{text}");
        }
    }

    #[test]
    fn other_control_urls_are_fatal() {
        for text in [
            "hs.example",
            "ftp://hs.example",
            "https://",
            "https://user@hs.example",
            "https://hs.example?a=1",
            "https://hs.example#a",
            "https://hs.example:0",
            "https://hs.example:70000",
        ] {
            let parsed = ControlUrl::parse(text);
            assert!(matches!(parsed, Err(NodeError::Fatal(_))), "{text}");
        }
    }

    async fn after_early_data(sent: &[u8]) -> io::Result<Vec<u8>> {
        let mut rest = Vec::new();
        past_early_data(sent).await?.read_to_end(&mut rest).await?;
        Ok(rest)
    }

    #[tokio::test]
    async fn early_data_is_skipped_and_anything_else_handed_back() {
        let early = b"\xff\xff\xffTS\x00\x00\x00\x02{}http2";
        assert_eq!(after_early_data(early).await.unwrap(), b"http2");
        let settings = b"\x00\x00\x00\x04\x00\x00\x00\x00\x00more";
        assert_eq!(after_early_data(settings).await.unwrap(), settings);
        for cut_short in [&b"\x00\x00\x00"[..], b"\xff\xff\xffTS\x00\x00\x00\x05{}"] {
            let err = after_early_data(cut_short).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        }
        let err = after_early_data(b"\xff\xff\xffTS\x00\xa0\x00\x01").await;
        assert_eq!(err.unwrap_err().kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn a_redirect_of_the_key_may_change_path_host_port_and_scheme() {
        let from = ControlUrl {
            prefix: String::new(),
            ..url("http://hs.example:8080/a")
        };
        let to = |location: &'static str| {
            let location = HeaderValue::from_static(location);
            redirected(&from, "/a/key?v=1", &location).map(|(at, path)| format!("{at}{path}"))
        };
        for (location, there) in [
            ("/b?v=2", "http://hs.example:8080/b?v=2"),
            ("other", "http://hs.example:8080/a/other"),
            ("//hs2.example/key", "http://hs2.example/key"),
            (
                "https://hs.example/a/key?v=1",
                "https://hs.example/a/key?v=1",
            ),
            ("https://[::1]:8443/key#top", "https://[::1]:8443/key"),
        ] {
            assert_eq!(to(location).as_deref(), Some(there), "{location}");
        }
        assert_eq!(to("ftp://hs.example/key"), None);
        assert_eq!(to("http://"), None);
    }

    #[tokio::test]
    async fn a_key_redirected_without_end_is_an_error() {
        let control = FakeControl::start(&[]).await;
        control.redirect_key("/key");
        let env = TestEnv::new();
        let tasks = Tasks::current(TaskTracker::new(), CancellationToken::new());

        let got = fetch_key(&env, &url(control.url()), &tasks).await;

        let why = got.unwrap_err().to_string();
        assert!(why.contains("without end"), "{why}");
        assert_eq!(env.dialed().len(), MAX_REDIRECTS);
    }

    #[test]
    fn rate_limits_say_how_long_to_wait() {
        let now = OffsetDateTime::UNIX_EPOCH;
        let wait = |status, value| rate_limit_wait(status, value, now);
        let limited = StatusCode::TOO_MANY_REQUESTS;
        let busy = StatusCode::SERVICE_UNAVAILABLE;
        assert_eq!(wait(limited, Some("7")), Some(Duration::from_secs(7)));
        let date = "Thu, 01 Jan 1970 00:01:00 GMT";
        assert_eq!(wait(busy, Some(date)), Some(Duration::from_secs(60)));
        assert_eq!(wait(busy, None), None);
        assert_eq!(wait(StatusCode::BAD_GATEWAY, Some("7")), None);
        for value in [None, Some("0"), Some("-1"), Some("3601"), Some("soon")] {
            let got = wait(limited, value).unwrap();
            let least = RETRY_AFTER_MIN;
            assert!(
                got >= least && got < least + RETRY_AFTER_JITTER,
                "{value:?}"
            );
        }
    }

    #[test]
    fn only_set_node_keys_reach_the_load_balancer() {
        let zero = format!("nodekey:{}", "0".repeat(64));
        let set = format!("nodekey:{}", "1".repeat(64));
        let body = format!(r#"{{"Version":1,"OldNodeKey":"{zero}","NodeKey":"{set}"}}"#);
        assert_eq!(balancer_keys(body.as_bytes()).collect::<Vec<_>>(), [set]);
    }
}
