//! Queries over HTTP. A connection is kept a while for the next query, as Go's `http.Transport` does
//! for its forwarder.

use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use bytes::Bytes;
use concord_common::resets::{Resets, Ticket};
use concord_common::sync::lock;
use concord_common::{BoxStream, Tasks};
use concord_tls::{TlsConnector, TlsOptions};
use http::header::{ACCEPT, CONTENT_TYPE, HOST};
use http::{Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::body::Incoming;
use hyper::client::conn::{http1, http2};
use hyper_util::rt::TokioIo;
use tokio::time::{Instant, sleep_until};

use super::DnsError;
use super::forward::HEADER_BYTES;
use crate::types::{Env, Install, Resolver};

/// Go's `dohIdleConnTimeout`: servers send keepalives, and each would wake a phone's modem.
const IDLE: Duration = Duration::from_secs(10);
const MAX_MESSAGE_BYTES: usize = u16::MAX as usize;
const DOH_TYPE: &str = "application/dns-message";

/// The connections kept to the resolvers that are asked over HTTP: one for each, Go's
/// `MaxIdleConnsPerHost`. One of HTTP/2 stays here while it is used, so queries share it.
pub(crate) struct Connections {
    tasks: Tasks,
    kept: Mutex<Vec<Kept>>,
    resets: Resets,
}

/// What one query asks with. It keeps no connection that was made before a reset.
pub(crate) struct Doh {
    connections: Arc<Connections>,
    ticket: Ticket,
}

struct Kept {
    resolver: Resolver,
    sender: Sender,
    /// When it last brought an answer: a query alone does not show that the server is still there.
    answered: Instant,
}

enum Sender {
    H1(http1::SendRequest<Full<Bytes>>),
    H2(http2::SendRequest<Full<Bytes>>),
}

impl Connections {
    pub(crate) fn new(tasks: Tasks) -> Arc<Self> {
        Arc::new(Self {
            tasks,
            kept: Mutex::default(),
            resets: Resets::default(),
        })
    }

    pub(crate) fn reset(&self) {
        let mut kept = lock(&self.kept);
        self.resets.bump();
        kept.clear();
    }

    pub(crate) fn follow(&self, old: &Install, new: &Install) {
        if old.epoch != new.epoch || ways(old) != ways(new) {
            self.reset();
        }
    }

    /// For one query, before it reads the map.
    pub(crate) fn begin(self: &Arc<Self>) -> Doh {
        Doh {
            connections: self.clone(),
            ticket: self.resets.ticket(),
        }
    }

    fn take(&self, resolver: &Resolver) -> Option<Sender> {
        let mut kept = self.fresh();
        let at = kept.iter().position(|kept| kept.resolver == *resolver)?;
        if let Sender::H2(sender) = &kept.get(at)?.sender {
            return Some(Sender::H2(sender.clone()));
        }
        Some(kept.swap_remove(at).sender)
    }

    fn keep(&self, resolver: &Resolver, sender: Sender, ticket: &Ticket) {
        let mut kept = lock(&self.kept);
        if !ticket.current() {
            return;
        }
        kept.retain(|kept| kept.resolver != *resolver);
        kept.push(Kept {
            resolver: resolver.clone(),
            sender,
            answered: Instant::now(),
        });
    }

    fn fresh(&self) -> MutexGuard<'_, Vec<Kept>> {
        let now = Instant::now();
        let mut kept = lock(&self.kept);
        kept.retain(|kept| kept.answered + IDLE > now && !kept.sender.is_closed());
        kept
    }

    fn expire(&self) -> Instant {
        let next = self.fresh().iter().map(|kept| kept.answered + IDLE).min();
        next.unwrap_or_else(|| Instant::now() + IDLE)
    }

    async fn open(
        self: &Arc<Self>,
        env: &dyn Env,
        uri: &Uri,
        mut stream: BoxStream,
    ) -> io::Result<Sender> {
        let mut by_h2 = false;
        if uri.scheme_str() == Some("https") {
            let options = TlsOptions {
                alpn: vec!["h2".into(), "http/1.1".into()],
                tls13_only: true,
                ..TlsOptions::default()
            };
            let tls = TlsConnector::new(options, env.trust().clone()).map_err(io::Error::from)?;
            let secured = tls.connect_unaligned(stream, host(uri)?).await?;
            by_h2 = secured.negotiated_alpn() == Some(b"h2");
            stream = Box::new(secured);
        }
        let io = TokioIo::new(stream);
        if by_h2 {
            let opened = http2::handshake(self.tasks.clone(), io).await;
            let (sender, connection) = opened.map_err(io::Error::other)?;
            self.carry(connection);
            return Ok(Sender::H2(sender));
        }
        let (sender, connection) = http1::handshake(io).await.map_err(io::Error::other)?;
        self.carry(connection);
        Ok(Sender::H1(sender))
    }

    /// Drives a connection until it ends, as it does once nothing can send on it.
    fn carry(self: &Arc<Self>, connection: impl Future + Send + 'static) {
        let connections = self.clone();
        self.tasks.spawn(async move {
            let mut connection = Box::pin(connection);
            let mut due = Instant::now() + IDLE;
            loop {
                tokio::select! {
                    _ = &mut connection => break,
                    () = sleep_until(due) => due = connections.expire(),
                }
            }
            drop(connection);
            connections.expire();
        });
    }
}

impl Doh {
    pub(super) async fn ask(
        &self,
        env: &dyn Env,
        resolver: &Resolver,
        url: &str,
        query: &[u8],
        dial: impl Future<Output = io::Result<BoxStream>>,
    ) -> Result<Vec<u8>, DnsError> {
        let uri: Uri = url.parse().map_err(io::Error::other)?;
        let query = Bytes::copy_from_slice(query);
        if let Some(mut sender) = self.connections.take(resolver) {
            // The server may have closed it since, which says nothing of a new one.
            if let Ok(response) = sender.send(&uri, query.clone()).await {
                return self.answer(resolver, sender, response).await;
            }
        }
        let mut sender = self.connections.open(env, &uri, dial.await?).await?;
        let response = sender.send(&uri, query).await?;
        self.answer(resolver, sender, response).await
    }

    async fn answer(
        &self,
        resolver: &Resolver,
        sender: Sender,
        response: Response<Incoming>,
    ) -> Result<Vec<u8>, DnsError> {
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
        self.connections.keep(resolver, sender, &self.ticket);
        Ok(body.to_vec())
    }
}

impl Sender {
    fn is_closed(&self) -> bool {
        match self {
            Self::H1(sender) => sender.is_closed(),
            Self::H2(sender) => sender.is_closed(),
        }
    }

    async fn send(&mut self, uri: &Uri, query: Bytes) -> io::Result<Response<Incoming>> {
        let request = match self {
            Self::H1(_) => {
                let authority = uri.authority().ok_or(io::ErrorKind::InvalidInput)?;
                Request::post(uri.path_and_query().map_or("/", |path| path.as_str()))
                    .header(HOST, authority.as_str())
            }
            Self::H2(_) => Request::post(uri),
        };
        let request = request
            .header(CONTENT_TYPE, DOH_TYPE)
            .header(ACCEPT, DOH_TYPE)
            .body(Full::new(query))
            .map_err(io::Error::other)?;
        let sent = match self {
            Self::H1(sender) => match sender.ready().await {
                Ok(()) => sender.send_request(request).await,
                Err(err) => Err(err),
            },
            Self::H2(sender) => match sender.ready().await {
                Ok(()) => sender.send_request(request).await,
                Err(err) => Err(err),
            },
        };
        sent.map_err(io::Error::other)
    }
}

/// For each resolver over HTTP, which of its addresses are reached through the tailnet.
fn ways(install: &Install) -> Vec<(&Resolver, Vec<bool>)> {
    let Some(map) = &install.map else {
        return Vec::new();
    };
    let upstreams = map.dns.routes.iter().flat_map(|(_, upstreams)| upstreams);
    let ways = upstreams.filter_map(|upstream| {
        let Resolver::Http { url, addrs } = &upstream.resolver else {
            return None;
        };
        let literal: Option<IpAddr> = endpoint(url).ok().and_then(|(host, _)| host.parse().ok());
        let addrs = addrs.iter().copied().chain(literal);
        let ways: Vec<bool> = addrs.map(|addr| map.reaches(addr)).collect();
        Some((&upstream.resolver, ways))
    });
    ways.collect()
}

pub(super) fn endpoint(url: &str) -> io::Result<(String, u16)> {
    let uri: Uri = url.parse().map_err(io::Error::other)?;
    let default = if uri.scheme_str() == Some("https") {
        443
    } else {
        80
    };
    Ok((host(&uri)?.to_owned(), uri.port_u16().unwrap_or(default)))
}

fn host(uri: &Uri) -> io::Result<&str> {
    let host = uri.host().ok_or(io::ErrorKind::InvalidInput)?;
    Ok(host.trim_start_matches('[').trim_end_matches(']'))
}
