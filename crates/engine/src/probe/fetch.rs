use std::io;
use std::pin::pin;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use bytes::Bytes;
use concord_common::Address;
use concord_common::redirect::{MAX_REDIRECTS, is_redirect_status, strip_cross_origin};
use concord_download::http::{HttpError, Streaming, Target, TlsSettings, connect};
use futures_util::{Stream, StreamExt, stream};
use http::{HeaderMap, Method, header};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;
use url::Url;

use super::ctx::{Ctx, ProbeError, Stop};
use super::{DEFAULT_PROBE_TIMEOUT, Dialed, Prober};

const SCAN_OVERLAP: usize = 256;
const BODY_HEADERS: [&str; 5] = [
    "content-type",
    "content-length",
    "content-encoding",
    "content-language",
    "transfer-encoding",
];

#[derive(Clone)]
pub struct ProbeRequest {
    pub method: Method,
    pub url: String,
    pub proxy: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub timeout: Duration,
    pub max_body: usize,
    /// A followed redirect loses the Location that Netflix names its region in.
    pub no_redirect: bool,
    /// Sees the latest frame of the body and 256 bytes before it.
    pub until: Option<Until>,
}

pub type Until = Arc<dyn Fn(&str) -> bool + Send + Sync>;

impl ProbeRequest {
    pub fn get(url: &str) -> Self {
        Self {
            method: Method::GET,
            url: url.to_string(),
            proxy: String::new(),
            headers: Vec::new(),
            body: Vec::new(),
            timeout: Duration::ZERO,
            max_body: 0,
            no_redirect: false,
            until: None,
        }
    }
}

#[derive(Default)]
pub struct ProbeResult {
    pub status: u16,
    pub delay: i64,
    pub body: String,
    pub url: String,
    pub chains: Vec<String>,
    pub route: Option<String>,
    pub error: Option<ProbeError>,
    pub core_epoch: u64,
    pub route_version: u64,
    pub headers: HeaderMap,
    pub(super) lower_body: OnceLock<String>,
}

impl ProbeResult {
    pub fn body_contains(&self, needles: &[&str]) -> bool {
        let lower = self.lower_body.get_or_init(|| self.body.to_lowercase());
        needles.iter().any(|needle| lower.contains(needle))
    }

    #[cfg(test)]
    pub fn answer(status: u16, body: &str) -> Self {
        Self {
            status,
            body: body.to_string(),
            ..Self::default()
        }
    }

    fn failed(mut self, error: ProbeError) -> Self {
        self.error = Some(error);
        self
    }
}

impl From<HttpError> for ProbeError {
    fn from(err: HttpError) -> Self {
        match err {
            HttpError::Tls(err) => err.into(),
            HttpError::Url(_) | HttpError::Protocol(_) | HttpError::Budget(_) => Self::Failed,
        }
    }
}

impl From<io::Error> for ProbeError {
    fn from(err: io::Error) -> Self {
        match err.kind() {
            io::ErrorKind::TimedOut => Self::Timeout,
            _ => Self::Failed,
        }
    }
}

pub(super) async fn acquire(
    slots: &Arc<Semaphore>,
    ctx: &Ctx,
) -> Result<OwnedSemaphorePermit, Stop> {
    if let Some(stop) = ctx.err() {
        return Err(stop);
    }
    tokio::select! {
        permit = slots.clone().acquire_owned() => permit.map_err(|_| Stop::Cancelled),
        stop = ctx.done() => Err(stop),
    }
}

struct HopTarget {
    url: Url,
    target: Target,
}

impl HopTarget {
    fn from_url(url: Url) -> Result<Self, ProbeError> {
        let target = Target::from_url(&url)?;
        Ok(HopTarget { url, target })
    }

    fn parse(raw: &str) -> Result<Self, ProbeError> {
        Self::from_url(Url::parse(raw).map_err(|_| ProbeError::Failed)?)
    }
}

struct Head {
    url: Url,
    response: Streaming,
    chains: Vec<String>,
    route: Option<String>,
}

impl Prober {
    pub(super) async fn run_probe(&self, parent: &Ctx, req: ProbeRequest) -> ProbeResult {
        let stamp = self.env.stamp();
        let result = ProbeResult {
            url: req.url.clone(),
            core_epoch: stamp.epoch,
            route_version: stamp.version,
            ..ProbeResult::default()
        };
        if !req.proxy.is_empty() && !self.env.knows(&req.proxy) {
            return result.failed(ProbeError::Failed);
        }

        let timeout = if req.timeout.is_zero() {
            DEFAULT_PROBE_TIMEOUT
        } else {
            req.timeout
        };
        let _slot = match acquire(&self.slots, &parent.child(timeout)).await {
            Ok(slot) => slot,
            Err(stop) => return result.failed(stop.kind()),
        };

        let ctx = parent.child(timeout);
        let fetched = self.fetch(&ctx, &req).await;
        ctx.cancel();
        match fetched {
            Ok(fetched) => ProbeResult {
                status: fetched.status,
                delay: fetched.delay,
                body: fetched.body,
                url: fetched.url,
                chains: fetched.chains,
                route: fetched.route,
                headers: fetched.headers,
                ..result
            },
            Err(error) => result.failed(error),
        }
    }

    async fn fetch(&self, ctx: &Ctx, req: &ProbeRequest) -> Result<Fetched, ProbeError> {
        let start = Instant::now();
        let head = tokio::select! {
            stop = ctx.done() => return Err(stop.kind()),
            head = self.exchange(req) => head?,
        };
        let delay = i64::try_from(start.elapsed().as_millis()).unwrap_or(i64::MAX);

        let (status, headers) = (head.response.status, head.response.headers.clone());
        let mut body = Vec::new();
        if req.max_body > 0 {
            let mut chunks = pin!(stream::try_unfold(
                head.response,
                |mut response| async move {
                    Ok::<_, HttpError>(response.chunk().await?.map(|chunk| (chunk, response)))
                }
            ));
            tokio::select! {
                read = read_body(&mut chunks, &mut body, req.max_body, req.until.as_deref()) => read?,
                stop = ctx.done() => return Err(stop.kind()),
            }
        }
        let url = if head.url.as_str() == req.url {
            req.url.clone()
        } else {
            head.url.to_string()
        };
        Ok(Fetched {
            status,
            delay,
            body: String::from_utf8_lossy(&body).into_owned(),
            url,
            chains: head.chains,
            route: head.route,
            headers,
        })
    }

    async fn exchange(&self, req: &ProbeRequest) -> Result<Head, ProbeError> {
        let mut hop = HopTarget::parse(&req.url)?;
        let mut headers = req.headers.clone();
        let mut method = req.method.clone();
        let mut body = Bytes::from(req.body.clone());
        let mut hops = 0;
        loop {
            let (response, chains, route) = self
                .round_trip(&req.proxy, &hop, &method, &headers, &body)
                .await?;
            let next = if req.no_redirect {
                None
            } else {
                redirect_target(&hop.url, &response)
            };
            let Some(next) = next else {
                return Ok(Head {
                    url: hop.url,
                    response,
                    chains,
                    route: route.filter(|_| hops == 0),
                });
            };
            hops += 1;
            if hops == MAX_REDIRECTS {
                return Err(ProbeError::Failed);
            }
            let keeps_body = matches!(response.status, 307 | 308);
            if !keeps_body && method != Method::GET && method != Method::HEAD {
                method = Method::GET;
            }
            if !keeps_body {
                body = Bytes::new();
                headers.retain(|(name, _)| {
                    !BODY_HEADERS.contains(&name.to_ascii_lowercase().as_str())
                });
            }
            let next = HopTarget::from_url(next)?;
            strip_cross_origin(&mut headers, &hop.target.origin(), &next.target.origin());
            hop = next;
        }
    }

    /// The chains are those of the connection this hop was sent on.
    async fn round_trip(
        &self,
        proxy: &str,
        hop: &HopTarget,
        method: &Method,
        headers: &[(String, String)],
        body: &Bytes,
    ) -> Result<(Streaming, Vec<String>, Option<String>), ProbeError> {
        let Dialed {
            stream,
            chains,
            route,
        } = self.dial(proxy, &hop.target.address()).await?;
        let tls = TlsSettings {
            trust: self.env.trust(),
            skip_cert_verify: false,
            alpn: vec!["http/1.1".to_string()],
        };
        let mut connection = connect(stream, &hop.target, &tls, &self.env.tasks()).await?;
        let mut headers = headers.to_vec();
        headers.push(("Accept-Encoding".to_string(), "identity".to_string()));
        let response = connection
            .open(method.clone(), &headers, body.clone(), u64::MAX)
            .await?;
        Ok((response, chains, route))
    }

    async fn dial(&self, proxy: &str, address: &Address) -> Result<Dialed, ProbeError> {
        let pinned = (!proxy.is_empty()).then_some(proxy);
        if pinned.is_none() {
            self.env.resumed().await;
        }
        Ok(self.env.dial(address, pinned).await?)
    }
}

struct Fetched {
    status: u16,
    delay: i64,
    body: String,
    url: String,
    chains: Vec<String>,
    route: Option<String>,
    headers: HeaderMap,
}

fn redirect_target(from: &Url, response: &Streaming) -> Option<Url> {
    if !is_redirect_status(response.status) {
        return None;
    }
    let location = response.headers.get(header::LOCATION)?.to_str().ok()?;
    if location.is_empty() {
        return None;
    }
    from.join(location).ok()
}

pub(super) async fn read_body<S, E>(
    chunks: &mut S,
    buf: &mut Vec<u8>,
    max: usize,
    until: Option<&(dyn Fn(&str) -> bool + Send + Sync)>,
) -> Result<(), E>
where
    S: Stream<Item = Result<Bytes, E>> + Unpin,
{
    while buf.len() < max {
        let Some(chunk) = chunks.next().await.transpose()? else {
            break;
        };
        let room = max - buf.len();
        let piece = chunk.get(..room.min(chunk.len())).unwrap_or_default();
        let from = buf.len().saturating_sub(SCAN_OVERLAP);
        buf.extend_from_slice(piece);
        if let Some(until) = until
            && until(&String::from_utf8_lossy(
                buf.get(from..).unwrap_or_default(),
            ))
        {
            break;
        }
    }
    Ok(())
}
