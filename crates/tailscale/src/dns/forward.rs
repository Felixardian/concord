//! Go's forwarder: every resolver of a route is asked in its turn, a plain one over UDP and then TCP,
//! the others over HTTP.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use concord_common::{
    Address, BoxStream, IpVersion, PacketBuf, PacketSession, Tasks, recv_packet, send_packet,
};
use concord_tls::{TlsConnector, TlsOptions};
use futures_util::future::BoxFuture;
use futures_util::stream::FuturesUnordered;
use futures_util::{FutureExt as _, StreamExt as _};
use hickory_proto::op::ResponseCode;
use http::header::{ACCEPT, CONTENT_TYPE, HOST};
use http::{Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::body::Incoming;
use hyper::client::conn::{http1, http2};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::{DnsError, InTailnet, Question};
use crate::types::{Env, Resolver, Upstream};

const TCP_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a REFUSED or SERVFAIL waits, once every resolver is asked, for one to do better.
const RCODE_HOLD: Duration = Duration::from_secs(2);
/// How long an address of an HTTP resolver is tried alone before the next one beside it.
const DIAL_STEP: Duration = Duration::from_millis(300);
/// The longest datagram passed on, and the largest size a query may advertise.
const MAX_UDP_BYTES: u16 = 4095;
const MAX_MESSAGE_BYTES: usize = u16::MAX as usize;
const HEADER_BYTES: usize = 12;
const OPT_BYTES: usize = 11;
const SERVER_FAILURE: u8 = 2;
const REFUSED: u8 = 5;
const DOH_TYPE: &str = "application/dns-message";

enum Failure {
    /// REFUSED or SERVFAIL, handed to the client if no other resolver does better.
    Rcode(Vec<u8>),
    Broken(DnsError),
}

impl Failure {
    fn refused(&self) -> bool {
        matches!(self, Self::Rcode(reply) if rcode(reply) == REFUSED)
    }
}

impl From<DnsError> for Failure {
    fn from(err: DnsError) -> Self {
        Self::Broken(err)
    }
}

impl From<io::Error> for Failure {
    fn from(err: io::Error) -> Self {
        Self::Broken(err.into())
    }
}

/// The first good answer, else a resolver's own refusal, else SERVFAIL. The caller bounds it.
pub(super) async fn forward(
    env: &dyn Env,
    in_tailnet: InTailnet<'_>,
    question: &Question,
    upstreams: &[Upstream],
    query: &[u8],
) -> Result<Vec<u8>, DnsError> {
    let mut query = query.to_vec();
    clamp_size(&mut query);
    let query = query.as_slice();
    let mut pending: FuturesUnordered<_> = upstreams
        .iter()
        .map(|upstream| async move {
            sleep(upstream.after).await;
            send(env, in_tailnet, &upstream.resolver, query).await
        })
        .collect();
    let last = upstreams.iter().map(|upstream| upstream.after).max();
    let mut hold = pin!(sleep(last.unwrap_or_default() + RCODE_HOLD));
    let mut holding = false;
    let mut held: Option<Failure> = None;
    loop {
        let next = tokio::select! {
            biased;
            next = pending.next() => next,
            () = &mut hold, if holding => None,
        };
        let failure = match next {
            Some(Ok(reply)) => return Ok(reply),
            Some(Err(failure)) => failure,
            None => break,
        };
        if let Failure::Broken(err) = &failure {
            tracing::debug!("[Tailscale] a DNS resolver failed: {err}");
        }
        holding |= matches!(failure, Failure::Rcode(_));
        if held
            .as_ref()
            .is_none_or(|held| held.refused() && !failure.refused())
        {
            held = Some(failure);
        }
    }
    match held {
        Some(Failure::Rcode(reply)) => Ok(reply),
        _ => question.reply(ResponseCode::ServFail, None, None),
    }
}

async fn send(
    env: &dyn Env,
    in_tailnet: InTailnet<'_>,
    resolver: &Resolver,
    query: &[u8],
) -> Result<Vec<u8>, Failure> {
    match resolver {
        Resolver::Plain(to) => plain(env, in_tailnet, *to, query).await,
        Resolver::Http { url, addrs } => {
            let (host, port) = endpoint(url)?;
            let stream = if addrs.is_empty() {
                connect(env, in_tailnet, &host, port).await?
            } else {
                connect_any(env, in_tailnet, addrs, port).await?
            };
            Ok(over_http(env, stream, url, query).await?)
        }
    }
}

/// The first of `addrs` to take a connection. The next one is tried when the one before it fails,
/// or beside it after a step.
async fn connect_any(
    env: &dyn Env,
    in_tailnet: InTailnet<'_>,
    addrs: &[IpAddr],
    port: u16,
) -> io::Result<BoxStream> {
    let dial =
        |addr: IpAddr| async move { connect(env, in_tailnet, &addr.to_string(), port).await };
    let mut untried = addrs.iter();
    let mut tries = FuturesUnordered::new();
    let mut failed = io::ErrorKind::AddrNotAvailable.into();
    loop {
        if let Some(&addr) = untried.next() {
            tries.push(dial(addr));
        } else if tries.is_empty() {
            return Err(failed);
        }
        tokio::select! {
            Some(dialed) = tries.next() => match dialed {
                Ok(stream) => return Ok(stream),
                Err(err) => failed = err,
            },
            () = sleep(DIAL_STEP), if untried.len() > 0 => {}
        }
    }
}

async fn plain(
    env: &dyn Env,
    in_tailnet: InTailnet<'_>,
    to: SocketAddr,
    query: &[u8],
) -> Result<Vec<u8>, Failure> {
    let mut udp = pin!(udp(env, in_tailnet, to, query));
    let mut tcp = pin!(tcp(env, in_tailnet, to, query));
    let (mut over_udp, mut over_tcp) = (None, None);
    loop {
        tokio::select! {
            biased;
            result = &mut udp, if over_udp.is_none() => {
                // A truncated answer is only of use if TCP fails.
                let done = match &result {
                    Ok(reply) => !is_truncated(reply),
                    Err(failure) => matches!(failure, Failure::Rcode(_)),
                };
                if done {
                    return result;
                }
                over_udp = Some(result);
            }
            result = &mut tcp, if over_tcp.is_none() => {
                if result.is_ok() {
                    return result;
                }
                over_tcp = Some(result);
            }
        }
        if over_udp.is_some() && over_tcp.is_some() {
            break;
        }
    }
    match (over_udp, over_tcp) {
        (Some(Ok(truncated)), _) => Ok(truncated),
        (_, Some(Err(refusal @ Failure::Rcode(_)))) => Err(refusal),
        (Some(Err(err)), _) => Err(err),
        _ => Err(DnsError::Reply.into()),
    }
}

/// Closes the session with the query that opened it.
struct Session(Arc<dyn PacketSession>);

impl Drop for Session {
    fn drop(&mut self) {
        self.0.close();
    }
}

async fn udp(
    env: &dyn Env,
    in_tailnet: InTailnet<'_>,
    to: SocketAddr,
    query: &[u8],
) -> Result<Vec<u8>, Failure> {
    let limit = usize::from(MAX_UDP_BYTES);
    let mut reply = if in_tailnet(to.ip()) {
        let session = Session(env.udp_tailnet().await?);
        let mut packet = PacketBuf::from_slice(query);
        send_packet(&*session.0, &mut packet, &Address::Socket(to)).await?;
        loop {
            let (packet, _) = recv_packet(&*session.0).await?;
            if answers(packet.as_slice(), query) {
                break packet.as_slice().to_vec();
            }
        }
    } else {
        let socket = env.bind_udp(to.is_ipv6(), 0).await?;
        socket.send_to(query, to).await?;
        // One byte past the limit shows that a datagram was longer.
        let mut buf = vec![0; limit + 1];
        loop {
            let (len, from) = socket.recv_from(&mut buf).await?;
            let asked = from.ip() == to.ip() && from.port() == to.port();
            if asked && buf.get(..len).is_some_and(|reply| answers(reply, query)) {
                buf.truncate(len);
                break buf;
            }
        }
    };
    let cut = reply.len() > limit;
    reply.truncate(limit);
    if is_refusal(&reply) {
        return Err(Failure::Rcode(reply));
    }
    if cut {
        set_truncated(&mut reply);
    }
    clamp_size(&mut reply);
    Ok(reply)
}

async fn tcp(
    env: &dyn Env,
    in_tailnet: InTailnet<'_>,
    to: SocketAddr,
    query: &[u8],
) -> Result<Vec<u8>, Failure> {
    let exchange = async {
        let mut stream = connect(env, in_tailnet, &to.ip().to_string(), to.port()).await?;
        let len = u16::try_from(query.len()).map_err(|_| DnsError::Query)?;
        let mut framed = len.to_be_bytes().to_vec();
        framed.extend_from_slice(query);
        stream.write_all(&framed).await?;
        stream.flush().await?;
        let mut reply = vec![0; usize::from(stream.read_u16().await?)];
        stream.read_exact(&mut reply).await?;
        if !answers(&reply, query) {
            return Err(DnsError::Reply);
        }
        Ok(reply)
    };
    let reply = timeout(TCP_TIMEOUT, exchange)
        .await
        .map_err(|_| DnsError::Timeout)??;
    if is_refusal(&reply) {
        return Err(Failure::Rcode(reply));
    }
    Ok(reply)
}

async fn connect(
    env: &dyn Env,
    in_tailnet: InTailnet<'_>,
    host: &str,
    port: u16,
) -> io::Result<BoxStream> {
    match host.parse::<IpAddr>() {
        Ok(ip) if in_tailnet(ip) => env.dial_tailnet(SocketAddr::new(ip, port)).await,
        _ => env.dial(host, port, IpVersion::Dual).await,
    }
}

fn endpoint(url: &str) -> io::Result<(String, u16)> {
    let uri: Uri = url.parse().map_err(io::Error::other)?;
    let default = if uri.scheme_str() == Some("https") {
        443
    } else {
        80
    };
    let host = uri.host().ok_or(io::ErrorKind::InvalidInput)?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    Ok((host.to_owned(), uri.port_u16().unwrap_or(default)))
}

/// One query as a `POST`, on a connection of its own.
async fn over_http(
    env: &dyn Env,
    mut stream: BoxStream,
    url: &str,
    query: &[u8],
) -> Result<Vec<u8>, DnsError> {
    let uri: Uri = url.parse().map_err(io::Error::other)?;
    let mut by_h2 = false;
    if uri.scheme_str() == Some("https") {
        let (host, _) = endpoint(url)?;
        let options = TlsOptions {
            alpn: vec!["h2".into(), "http/1.1".into()],
            tls13_only: true,
            ..TlsOptions::default()
        };
        let tls = TlsConnector::new(options, env.trust().clone()).map_err(io::Error::from)?;
        let secured = tls.connect_unaligned(stream, &host).await?;
        by_h2 = secured.negotiated_alpn() == Some(b"h2");
        stream = Box::new(secured);
    }
    let request = if by_h2 {
        Request::post(&uri)
    } else {
        let authority = uri
            .authority()
            .ok_or(io::Error::from(io::ErrorKind::InvalidInput))?;
        Request::post(uri.path_and_query().map_or("/", |path| path.as_str()))
            .header(HOST, authority.as_str())
    };
    let request = request
        .header(CONTENT_TYPE, DOH_TYPE)
        .header(ACCEPT, DOH_TYPE)
        .body(Full::new(Bytes::copy_from_slice(query)))
        .map_err(io::Error::other)?;
    let stop = CancellationToken::new();
    let _stop = stop.clone().drop_guard();
    let (mut sender, connection) = Sender::open(stream, by_h2, stop).await?;
    let exchange = async move {
        let response = sender.send(request).await.map_err(io::Error::other)?;
        if response.status() != StatusCode::OK {
            return Err(DnsError::Status(response.status()));
        }
        let kind = response.headers().get(CONTENT_TYPE);
        if kind.is_none_or(|kind| kind != DOH_TYPE) {
            return Err(DnsError::Reply);
        }
        let body = Limited::new(response.into_body(), MAX_MESSAGE_BYTES);
        let body = body.collect().await.map_err(io::Error::other)?.to_bytes();
        if body.len() < HEADER_BYTES {
            return Err(DnsError::Reply);
        }
        Ok(body.to_vec())
    };
    let mut exchange = pin!(exchange);
    tokio::select! {
        reply = &mut exchange => reply,
        // What the connection read before it ended is still there to take.
        _ = connection => exchange.await,
    }
}

enum Sender {
    H1(http1::SendRequest<Full<Bytes>>),
    H2(http2::SendRequest<Full<Bytes>>),
}

impl Sender {
    /// Also gives the connection, to be driven until the answer is read. `stop` ends the task
    /// that HTTP/2 needs beside it.
    async fn open(
        stream: BoxStream,
        by_h2: bool,
        stop: CancellationToken,
    ) -> io::Result<(Self, BoxFuture<'static, ()>)> {
        let io = TokioIo::new(stream);
        if by_h2 {
            let tasks = Tasks::current(TaskTracker::new(), stop);
            let opened = http2::handshake(tasks, io).await;
            let (sender, connection) = opened.map_err(io::Error::other)?;
            return Ok((Self::H2(sender), connection.map(drop).boxed()));
        }
        let (sender, connection) = http1::handshake(io).await.map_err(io::Error::other)?;
        Ok((Self::H1(sender), connection.map(drop).boxed()))
    }

    async fn send(&mut self, request: Request<Full<Bytes>>) -> hyper::Result<Response<Incoming>> {
        match self {
            Self::H1(sender) => sender.send_request(request).await,
            Self::H2(sender) => sender.send_request(request).await,
        }
    }
}

fn answers(reply: &[u8], query: &[u8]) -> bool {
    reply.len() >= HEADER_BYTES && reply.get(..2) == query.get(..2)
}

fn rcode(message: &[u8]) -> u8 {
    message.get(3).map_or(REFUSED, |flags| flags & 0x0f)
}

fn is_refusal(reply: &[u8]) -> bool {
    matches!(rcode(reply), SERVER_FAILURE | REFUSED)
}

fn is_truncated(message: &[u8]) -> bool {
    message.get(2).is_some_and(|flags| flags & 0x02 != 0)
}

fn set_truncated(message: &mut [u8]) {
    if let Some(flags) = message.get_mut(2) {
        *flags |= 0x02;
    }
}

/// Where the size an OPT record asks for stands, and the size: only a record with no options that
/// ends the message is looked at.
fn advertised(message: &[u8]) -> Option<(usize, u16)> {
    let at = message.len().checked_sub(OPT_BYTES)?;
    if at < HEADER_BYTES || message.get(10..12)? == [0, 0] {
        return None;
    }
    match *message.get(at..)? {
        [0, 0, 41, high, low, _, 0, _, _, 0, 0] => Some((at + 3, u16::from_be_bytes([high, low]))),
        _ => None,
    }
}

pub(super) fn clamp_size(message: &mut [u8]) {
    let Some((at, size)) = advertised(message) else {
        return;
    };
    if size > MAX_UDP_BYTES
        && let Some(field) = message.get_mut(at..at + 2)
    {
        field.copy_from_slice(&MAX_UDP_BYTES.to_be_bytes());
    }
}
