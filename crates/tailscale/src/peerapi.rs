//! The `PeerAPI` on a stream a peer opened, as Go serves it for a node that offers neither an exit
//! node nor an app connector: DNS for its owner's other nodes, and a greeting.

use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use concord_common::mesh::{SERVICE_V4, SERVICE_V6};
use concord_common::{BoxStream, CoreError};
use hickory_proto::op::ResponseCode;
use hickory_proto::rr::RecordType;
use http::header::{CONTENT_TYPE, HOST, ORIGIN, REFERER, X_CONTENT_TYPE_OPTIONS};
use http::{HeaderValue, Method, Request, Response, StatusCode, Version};
use http_body_util::{BodyExt as _, Full, LengthLimitError, Limited};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::sync::Semaphore;
use tokio::time::timeout;

use crate::dns::{DnsError, InTailnet, Question, address, is_below};
use crate::types::{DeviceDns, Env};

const MAX_PEER_QUERIES: usize = 256;
const PEER_DNS_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_QUERY_BYTES: usize = 256 << 10;
const DOH_TYPE: &str = "application/dns-message";
const TEXT_TYPE: &str = "text/plain; charset=utf-8";

/// Who is on a stream, as of its start, and what the network map in force says at each request. A
/// peer the map does not know is not served at all.
pub(crate) struct Visitor<'a> {
    /// This node's addresses as the peer knows them: a masquerade address replaces the node's own
    /// of its family.
    pub(crate) own: Vec<IpAddr>,
    /// Its user is this node's, and neither of the two is tagged.
    pub(crate) owner: bool,
    pub(crate) withheld: &'a (dyn Fn(&str) -> bool + Send + Sync),
    pub(crate) in_tailnet: InTailnet<'a>,
}

type Page = Response<Full<Bytes>>;

/// One per node: the bound on peers' queries holds across all their streams.
pub(crate) struct PeerApi {
    queries: Semaphore,
}

impl PeerApi {
    pub(crate) fn new() -> Self {
        Self {
            queries: Semaphore::new(MAX_PEER_QUERIES),
        }
    }

    /// Serves `stream` until either end closes it; dropping the future closes it.
    pub(crate) async fn serve(
        &self,
        stream: BoxStream,
        visitor: &Visitor<'_>,
        env: &dyn Env,
    ) -> Result<(), hyper::Error> {
        let service = service_fn(move |request| async move {
            Ok::<_, Infallible>(self.answer(request, visitor, env).await)
        });
        let server = http1::Builder::new();
        server.serve_connection(TokioIo::new(stream), service).await
    }

    async fn answer(
        &self,
        request: Request<Incoming>,
        visitor: &Visitor<'_>,
        env: &dyn Env,
    ) -> Page {
        if request.version() == Version::HTTP_11 && !request.headers().contains_key(HOST) {
            let why = "400 Bad Request: missing required Host header";
            return error(StatusCode::BAD_REQUEST, why);
        }
        if !is_valid(&request, visitor) {
            return error(StatusCode::FORBIDDEN, "invalid peerapi request");
        }
        let path = request.uri().path();
        if path.starts_with("/dns-query") {
            self.dns(request, visitor, env).await
        } else if path == "/v0/ingress" {
            // Nothing is served to the internet here, so no peer holds the capability.
            error(StatusCode::FORBIDDEN, "denied; no ingress cap")
        } else if path == "/" {
            page(StatusCode::OK, TEXT_TYPE, "This is a Tailscale node.\n")
        } else {
            error(StatusCode::NOT_FOUND, "unsupported peerapi path")
        }
    }

    async fn dns(&self, request: Request<Incoming>, visitor: &Visitor<'_>, env: &dyn Env) -> Page {
        if !visitor.owner {
            return error(StatusCode::FORBIDDEN, "DNS access denied");
        }
        let query = match doh_query(request).await {
            Ok(query) => query,
            Err(why) => return error(StatusCode::BAD_REQUEST, why),
        };
        let answered = timeout(PEER_DNS_TIMEOUT, self.look_up(&query, visitor, env)).await;
        let reply = match answered {
            Ok(Ok(reply)) => reply,
            Ok(Err(err)) => {
                tracing::debug!("[Tailscale] a peer's DNS query failed: {err}");
                return error(StatusCode::INTERNAL_SERVER_ERROR, "DNS forwarding error");
            }
            Err(_) => {
                let why = "context deadline exceeded";
                return error(StatusCode::INTERNAL_SERVER_ERROR, why);
            }
        };
        page(StatusCode::OK, DOH_TYPE, reply)
    }

    /// The device's own DNS answers, as Go's `HandlePeerDNSQuery` has it, and never the tailnet's.
    async fn look_up(
        &self,
        query: &[u8],
        visitor: &Visitor<'_>,
        env: &dyn Env,
    ) -> Result<Vec<u8>, DnsError> {
        let _slot = self.queries.try_acquire().map_err(|_| DnsError::Busy)?;
        let question = Question::read(query).ok_or(DnsError::Query)?;
        if (visitor.withheld)(&question.name) {
            return question.reply(ResponseCode::Refused, None, None);
        }
        let mut servers = match env.device_dns() {
            DeviceDns::Lookup => return by_name(&question, env).await,
            DeviceDns::Servers(servers) => servers,
        };
        // Another Tailscale client on the device, which would ask this node again.
        servers.retain(|at| at.ip() != SERVICE_V4 && at.ip() != SERVICE_V6);
        if servers.is_empty() {
            return Err(DnsError::NoServer);
        }
        question
            .relay(servers, env, query, visitor.in_tailnet)
            .await
    }
}

async fn by_name(question: &Question, env: &dyn Env) -> Result<Vec<u8>, DnsError> {
    let wanted: fn(&IpAddr) -> bool = match question.kind() {
        RecordType::A => IpAddr::is_ipv4,
        RecordType::AAAA => IpAddr::is_ipv6,
        _ => return question.reply(ResponseCode::NotImp, None, None),
    };
    match env.lookup(&question.name).await {
        Ok(addrs) => {
            let records = addrs.into_iter().filter(wanted).map(address);
            question.reply(ResponseCode::NoError, records, None)
        }
        Err(err) if matches!(CoreError::of(&err), Some(CoreError::IpNotFound(_))) => {
            question.reply(ResponseCode::NXDomain, None, None)
        }
        Err(err) => Err(err.into()),
    }
}

/// Refuses what a web page could make a browser send.
fn is_valid(request: &Request<Incoming>, visitor: &Visitor<'_>) -> bool {
    let headers = request.headers();
    let set = |name| headers.get(name).is_some_and(|value| !value.is_empty());
    if set(REFERER) || set(ORIGIN) {
        return false;
    }
    let host = match request.uri().authority() {
        Some(authority) => Some(authority.as_str()),
        None => headers.get(HOST).and_then(|host| host.to_str().ok()),
    };
    host.is_some_and(|host| {
        let own = |at: SocketAddr| visitor.own.contains(&at.ip());
        host == "peer" || host.parse::<SocketAddr>().is_ok_and(own)
    })
}

fn page(status: StatusCode, kind: &'static str, body: impl Into<Bytes>) -> Page {
    let mut response = Response::new(Full::new(body.into()));
    *response.status_mut() = status;
    let kind = HeaderValue::from_static(kind);
    response.headers_mut().insert(CONTENT_TYPE, kind);
    response
}

fn error(status: StatusCode, why: &str) -> Page {
    let mut response = page(status, TEXT_TYPE, format!("{why}\n"));
    let nosniff = HeaderValue::from_static("nosniff");
    response
        .headers_mut()
        .insert(X_CONTENT_TYPE_OPTIONS, nosniff);
    response
}

/// RFC 8484's two forms. The error is what the peer is told.
async fn doh_query(request: Request<Incoming>) -> Result<Bytes, &'static str> {
    const TOO_LARGE: &str = "query too large";
    if request.method() == Method::GET {
        // Base64url needs no percent-encoding.
        let mut params = request.uri().query().unwrap_or_default().split('&');
        let encoded = params.find_map(|param| param.strip_prefix("dns="));
        let encoded = encoded
            .filter(|encoded| !encoded.is_empty())
            .ok_or("missing ‘dns’ parameter")?;
        if encoded.len().saturating_mul(3) / 4 > MAX_QUERY_BYTES {
            return Err(TOO_LARGE);
        }
        let decoded = URL_SAFE_NO_PAD.decode(encoded);
        return decoded
            .map(Bytes::from)
            .map_err(|_| "invalid 'dns' base64 encoding");
    }
    if request.method() != Method::POST {
        return Err("bad HTTP method");
    }
    let kind = request.headers().get(CONTENT_TYPE);
    if kind.is_none_or(|kind| kind != DOH_TYPE) {
        return Err("unexpected Content-Type");
    }
    let body = Limited::new(request.into_body(), MAX_QUERY_BYTES);
    match body.collect().await {
        Ok(body) => Ok(body.to_bytes()),
        Err(err) if err.is::<LengthLimitError>() => Err(TOO_LARGE),
        Err(_) => Err("error reading post body with DNS query"),
    }
}

/// `ExitNodeFilteredSet`: a leading dot covers what is below a suffix. Go compares a whole name
/// with its final dot, so an exact entry needs one.
pub(crate) fn is_filtered(withheld: &[String], name: &str) -> bool {
    withheld.iter().any(|entry| match entry.strip_prefix('.') {
        Some(suffix) => is_below(name, suffix.trim_end_matches('.')),
        None => entry.strip_suffix('.') == Some(name),
    })
}

#[cfg(test)]
mod tests {
    use hickory_proto::op::{Message, MessageType, OpCode, Query};
    use hickory_proto::rr::Name;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;
    use crate::dns::{Connections, resolve};
    use crate::testing::TestEnv;
    use crate::types::{DnsPlan, Resolver};

    fn visitor(withheld: &(dyn Fn(&str) -> bool + Send + Sync)) -> Visitor<'_> {
        Visitor {
            own: vec!["100.64.0.1".parse().unwrap()],
            owner: true,
            withheld,
            in_tailnet: &|_| false,
        }
    }

    fn env(dns: DeviceDns) -> TestEnv {
        let env = TestEnv::new();
        env.set_device_dns(dns);
        env
    }

    fn query(name: &str) -> Vec<u8> {
        let mut message = Message::new(1, MessageType::Query, OpCode::Query);
        let name = Name::from_labels(name.split('.').map(str::as_bytes)).unwrap();
        message.add_query(Query::query(name, RecordType::A));
        message.to_vec().unwrap()
    }

    /// The device's DNS server: it answers NOTIMP, which nothing here says by itself.
    async fn server() -> DeviceDns {
        let socket = TestEnv::new().bind_udp(false, 0).await.unwrap();
        let at = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0; 512];
            loop {
                let (len, from) = socket.recv_from(&mut buf).await.unwrap();
                let question = Question::read(&buf[..len]).unwrap();
                let reply = question.reply(ResponseCode::NotImp, None, None).unwrap();
                socket.send_to(&reply, from).await.unwrap();
            }
        });
        DeviceDns::Servers(vec![at])
    }

    async fn exchange(
        api: &PeerApi,
        visitor: &Visitor<'_>,
        env: &TestEnv,
        request: &str,
    ) -> (u16, Vec<u8>) {
        let (mut near, far) = tokio::io::duplex(1 << 16);
        let served = api.serve(Box::new(far), visitor, env);
        let client = async {
            near.write_all(request.as_bytes()).await.unwrap();
            let mut response = Vec::new();
            near.read_to_end(&mut response).await.unwrap();
            let end = response.windows(4).position(|part| part == b"\r\n\r\n");
            let body = response.split_off(end.unwrap() + 4);
            let head = String::from_utf8(response).unwrap();
            (head.split(' ').nth(1).unwrap().parse().unwrap(), body)
        };
        tokio::join!(served, client).1
    }

    async fn get(
        api: &PeerApi,
        visitor: &Visitor<'_>,
        env: &TestEnv,
        path: &str,
    ) -> (u16, Vec<u8>) {
        let request =
            format!("GET {path} HTTP/1.1\r\nHost: 100.64.0.1:1\r\nConnection: close\r\n\r\n");
        exchange(api, visitor, env, &request).await
    }

    fn asking(name: &str) -> String {
        format!("/dns-query?dns={}", URL_SAFE_NO_PAD.encode(query(name)))
    }

    async fn code(env: &TestEnv, name: &str) -> ResponseCode {
        let set = [".internal.example".to_owned()];
        let withheld = |name: &str| is_filtered(&set, name);
        let (status, body) = get(&PeerApi::new(), &visitor(&withheld), env, &asking(name)).await;
        assert_eq!(status, 200);
        Message::from_vec(&body).unwrap().metadata.response_code
    }

    #[tokio::test]
    async fn the_owner_is_answered_by_the_devices_server() {
        let env = env(server().await);
        assert_eq!(code(&env, "public.example").await, ResponseCode::NotImp);
        let held = code(&env, "db.internal.example").await;
        assert_eq!(held, ResponseCode::Refused);
        let empty = get(&PeerApi::new(), &visitor(&|_| false), &env, "/dns-query").await;
        assert_eq!(empty.0, 400);
    }

    #[tokio::test]
    async fn a_device_that_names_no_server_looks_the_name_up() {
        let env = env(DeviceDns::Lookup);
        env.set_host("public.example", &["192.0.2.1".parse().unwrap()]);
        assert_eq!(code(&env, "public.example").await, ResponseCode::NoError);
        assert_eq!(code(&env, "absent.example").await, ResponseCode::NXDomain);
    }

    #[tokio::test]
    async fn a_device_without_dns_fails_the_query() {
        let env = env(DeviceDns::Servers(Vec::new()));
        let path = asking("public.example");
        let failed = get(&PeerApi::new(), &visitor(&|_| false), &env, &path).await;
        assert_eq!(failed.0, 500);
    }

    #[tokio::test]
    async fn a_query_is_not_sent_round_through_another_tailscale() {
        let path = asking("public.example");
        for service in [IpAddr::from(SERVICE_V4), IpAddr::from(SERVICE_V6)] {
            let env = env(DeviceDns::Servers(vec![SocketAddr::new(service, 53)]));
            let failed = get(&PeerApi::new(), &visitor(&|_| false), &env, &path).await;
            assert_eq!(failed.0, 500);
            assert!(env.dialed().is_empty());
        }
    }

    #[tokio::test]
    async fn an_unpermitted_peer_is_refused() {
        let mut other = visitor(&|_| false);
        other.owner = false;
        let path = asking("public.example");
        let refused = get(&PeerApi::new(), &other, &env(server().await), &path).await;
        assert_eq!(refused.0, 403);
    }

    #[tokio::test]
    async fn the_query_after_the_limit_is_refused_at_once() {
        let (api, env, visitor) = (PeerApi::new(), env(server().await), visitor(&|_| false));
        let most = u32::try_from(MAX_PEER_QUERIES).unwrap();
        let held = api.queries.try_acquire_many(most).unwrap();
        let path = asking("public.example");
        assert_eq!(get(&api, &visitor, &env, &path).await.0, 500);
        drop(held);
        assert_eq!(get(&api, &visitor, &env, &path).await.0, 200);
    }

    #[tokio::test]
    async fn what_a_web_page_can_send_is_refused() {
        let (api, env, visitor) = (PeerApi::new(), TestEnv::new(), visitor(&|_| false));
        assert_eq!(get(&api, &visitor, &env, "/").await.0, 200);
        assert_eq!(get(&api, &visitor, &env, "/v0/put/x").await.0, 404);
        for headers in [
            "Host: evil.example",
            "Host: 100.64.0.1:1\r\nOrigin: http://a.example",
        ] {
            let request = format!("GET / HTTP/1.1\r\n{headers}\r\nConnection: close\r\n\r\n");
            assert_eq!(exchange(&api, &visitor, &env, &request).await.0, 403);
        }
    }

    #[tokio::test]
    async fn a_query_reaches_a_peers_service_through_the_tailnet() {
        let server = server().await;
        let near_env = TestEnv::new();
        near_env.on_dial_tailnet(move |_| {
            let env = env(server.clone());
            async move {
                let (near, far) = tokio::io::duplex(1 << 16);
                tokio::spawn(async move {
                    let api = PeerApi::new();
                    let _ = api.serve(Box::new(far), &visitor(&|_| false), &env).await;
                });
                Ok(Box::new(near) as BoxStream)
            }
        });
        let peer = Resolver::Http {
            url: "http://100.64.0.1:1/dns-query".to_owned(),
            addrs: Vec::new(),
        };
        let plan = DnsPlan {
            routes: vec![("example".to_owned(), vec![peer.into()])],
            ..DnsPlan::default()
        };
        let doh = Connections::new(concord_common::Tasks::current(
            Default::default(),
            Default::default(),
        ))
        .begin();
        let reply = resolve(&plan, &near_env, &doh, &query("public.example"), &|_| true).await;
        let message = Message::from_vec(&reply.unwrap()).unwrap();
        assert_eq!(message.metadata.response_code, ResponseCode::NotImp);
    }
}
