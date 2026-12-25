use std::collections::HashMap;
use std::future::{Future, poll_fn};
use std::io;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use concord_common::sync::lock;
use concord_common::{CoreError, LookupIps};
use concord_config::proxy::wireguard_dns;
use futures_util::StreamExt;
use futures_util::future::maybe_done;
use futures_util::stream::FuturesUnordered;
use hickory_proto::rr::RecordType;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::{Instant, timeout};

use super::Stack;
use super::dns::{Answer, parse, query};
use crate::ctx::BuildError;

const QUERY_TIMEOUT: Duration = Duration::from_secs(5);
const SECOND_ANSWER_GRACE: Duration = Duration::from_millis(100);
const MAX_CACHE: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DnsTransport {
    Udp,
    Tcp,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DnsServer {
    pub(crate) addr: SocketAddr,
    pub(crate) transport: DnsTransport,
}

pub(crate) fn dns_server(text: &str) -> Option<DnsServer> {
    let (addr, tcp) = wireguard_dns(text)?;
    let transport = if tcp {
        DnsTransport::Tcp
    } else {
        DnsTransport::Udp
    };
    Some(DnsServer { addr, transport })
}

/// The servers of `dns` when `remote-dns-resolve` is on, without the ones that are neither plain
/// UDP nor TCP.
pub(crate) fn dns_servers(resolve: bool, dns: &[String]) -> Result<Vec<DnsServer>, BuildError> {
    if !resolve || dns.is_empty() {
        return Ok(Vec::new());
    }
    let servers: Vec<DnsServer> = dns.iter().filter_map(|text| dns_server(text)).collect();
    if servers.is_empty() {
        return Err(BuildError::unsupported(
            "none of the dns servers is a plain udp or tcp server",
        ));
    }
    Ok(servers)
}

struct Cached {
    until: Instant,
    ips: LookupIps,
}

/// Name lookups for `remote-dns-resolve`: the query itself travels through the tunnel.
pub(crate) struct RemoteDns {
    servers: Vec<DnsServer>,
    ipv6: bool,
    cache: Mutex<HashMap<String, Cached>>,
}

async fn over_stream(
    conn: &mut (impl AsyncRead + AsyncWrite + Unpin),
    id: u16,
    wire: &[u8],
) -> io::Result<Answer> {
    let len = u16::try_from(wire.len()).map_err(|_| io::Error::other("query too long"))?;
    let mut framed = len.to_be_bytes().to_vec();
    framed.extend_from_slice(wire);
    conn.write_all(&framed).await?;
    conn.flush().await?;
    let mut size = [0u8; 2];
    conn.read_exact(&mut size).await?;
    let mut reply = vec![0u8; usize::from(u16::from_be_bytes(size))];
    conn.read_exact(&mut reply).await?;
    parse(&reply, id).ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))
}

async fn over_udp(
    stack: &Arc<Stack>,
    server: SocketAddr,
    id: u16,
    wire: &[u8],
) -> io::Result<Answer> {
    let port = stack.bind_udp()?;
    port.send_to(wire, server).await?;
    let mut buf = vec![0u8; 4096];
    loop {
        let (n, _from) = poll_fn(|cx| port.poll_recv_from(cx, &mut buf)).await?;
        if let Some(answer) = buf.get(..n).and_then(|reply| parse(reply, id)) {
            return Ok(answer);
        }
    }
}

/// `v4`'s outcome, and `v6`'s if it is in by then or within [`SECOND_ANSWER_GRACE`]. Without an
/// address from `v4`, `v6` is all there is and gets its full time, as in sing-box.
async fn both(
    v4: impl Future<Output = io::Result<Answer>>,
    v6: impl Future<Output = io::Result<Answer>>,
) -> (io::Result<Answer>, Option<Answer>) {
    let mut v6 = pin!(maybe_done(v6));
    let mut v4 = pin!(v4);
    let first = poll_fn(|cx| {
        let _ = v6.as_mut().poll(cx);
        v4.as_mut().poll(cx)
    })
    .await;
    if first.as_ref().is_ok_and(|answer| !answer.ips.is_empty()) {
        let _ = timeout(SECOND_ANSWER_GRACE, v6.as_mut()).await;
    } else {
        v6.as_mut().await;
    }
    (first, v6.take_output().and_then(Result::ok))
}

impl RemoteDns {
    pub(crate) fn new(servers: Vec<DnsServer>, ipv6: bool) -> Self {
        RemoteDns {
            servers,
            ipv6,
            cache: Mutex::new(HashMap::new()),
        }
    }

    fn cached(&self, host: &str) -> Option<LookupIps> {
        let cache = lock(&self.cache);
        cache
            .get(host)
            .filter(|entry| entry.until > Instant::now())
            .map(|entry| entry.ips.clone())
    }

    fn store(&self, host: &str, ips: &LookupIps, ttl: u32) {
        if ttl == 0 {
            return;
        }
        let ttl = Duration::from_secs(u64::from(ttl));
        let mut cache = lock(&self.cache);
        if cache.len() >= MAX_CACHE {
            let now = Instant::now();
            cache.retain(|_, entry| entry.until > now);
            if cache.len() >= MAX_CACHE {
                cache.clear();
            }
        }
        cache.insert(
            host.to_string(),
            Cached {
                until: Instant::now() + ttl,
                ips: ips.clone(),
            },
        );
    }

    /// Asks every server at once and takes the first that has an address. `connect` opens a
    /// stream through the tunnel; `stack` carries the UDP servers, where the tunnel has one.
    pub(crate) async fn lookup<F, Fut, S>(
        &self,
        stack: Option<&Arc<Stack>>,
        host: &str,
        connect: F,
    ) -> io::Result<LookupIps>
    where
        F: Fn(SocketAddr) -> Fut + Send + Sync,
        Fut: Future<Output = io::Result<S>> + Send,
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let key = host.to_ascii_lowercase();
        if let Some(hit) = self.cached(&key) {
            return Ok(hit);
        }
        let connect = &connect;
        let exchange = async |server: &DnsServer, rtype| {
            let (id, wire) = query(host, rtype)?;
            let answered = async {
                if server.transport == DnsTransport::Udp {
                    let stack = stack.ok_or(io::ErrorKind::Unsupported)?;
                    let answer = over_udp(stack, server.addr, id, &wire).await?;
                    if !answer.truncated {
                        return Ok(answer);
                    }
                }
                over_stream(&mut connect(server.addr).await?, id, &wire).await
            };
            timeout(QUERY_TIMEOUT, answered).await?
        };
        let ask = async |server: &DnsServer| {
            if !self.ipv6 {
                let v4 = exchange(server, RecordType::A).await?;
                return Ok((
                    LookupIps {
                        v4: v4.ips,
                        v6: Vec::new(),
                    },
                    v4.ttl,
                ));
            }
            let v4 = exchange(server, RecordType::A);
            let v6 = exchange(server, RecordType::AAAA);
            let (v4, v6, ttl) = match both(v4, v6).await {
                (Ok(v4), Some(v6)) => (v4.ips, v6.ips, v4.ttl.min(v6.ttl)),
                (Ok(v4), None) => (v4.ips, Vec::new(), v4.ttl),
                // Not cached: the next lookup may get the A record.
                (Err(_), Some(v6)) => (Vec::new(), v6.ips, 0),
                (Err(err), None) => return Err(err),
            };
            Ok((LookupIps { v4, v6 }, ttl))
        };
        let mut asks: FuturesUnordered<_> = self.servers.iter().map(ask).collect();
        let mut last: io::Error = CoreError::IpNotFound(host.to_string()).into();
        while let Some(result) = asks.next().await {
            match result {
                Ok((ips, ttl)) if !ips.is_empty() => {
                    self.store(&key, &ips, ttl);
                    return Ok(ips);
                }
                Ok(_) => {}
                Err(err) => last = err,
            }
        }
        Err(last)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "the tests assert on fixed messages")]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use hickory_proto::op::Message;
    use hickory_proto::rr::rdata::{A, AAAA};
    use hickory_proto::rr::{RData, Record};

    use super::*;

    const V4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);

    /// How long a server takes to answer, and with what; `None` never answers.
    type Reply = Option<(Duration, Option<RData>)>;

    fn after(millis: u64, data: impl Into<Option<RData>>) -> Reply {
        Some((Duration::from_millis(millis), data.into()))
    }

    async fn serve(mut conn: tokio::io::DuplexStream, a: Reply, aaaa: Reply) {
        let len = conn.read_u16().await.unwrap();
        let mut wire = vec![0; usize::from(len)];
        conn.read_exact(&mut wire).await.unwrap();
        let request = Message::from_vec(&wire).unwrap();
        let question = request.queries.first().unwrap().clone();
        let reply = match question.query_type {
            RecordType::A => a,
            _ => aaaa,
        };
        let Some((delay, data)) = reply else {
            return std::future::pending().await;
        };
        tokio::time::sleep(delay).await;
        let mut message = Message::response(request.metadata.id, request.metadata.op_code);
        if let Some(data) = data {
            message.add_answer(Record::from_rdata(question.name.clone(), 60, data));
        }
        message.add_query(question);
        let wire = message.to_vec().unwrap();
        conn.write_u16(u16::try_from(wire.len()).unwrap())
            .await
            .unwrap();
        conn.write_all(&wire).await.unwrap();
    }

    async fn lookup(a: Reply, aaaa: Reply) -> (io::Result<LookupIps>, Duration) {
        let dns = RemoteDns::new(vec![dns_server("tcp://192.0.2.53").unwrap()], true);
        let connect = |_| {
            let (near, far) = tokio::io::duplex(1024);
            tokio::spawn(serve(far, a.clone(), aaaa.clone()));
            std::future::ready(Ok(near))
        };
        let started = Instant::now();
        let found = dns.lookup(None, "name.example", connect).await;
        (found, started.elapsed())
    }

    #[tokio::test(start_paused = true)]
    async fn both_families_are_asked_at_once() {
        let (found, took) = lookup(
            after(1000, RData::A(A(V4))),
            after(1000, RData::AAAA(AAAA(V6))),
        )
        .await;
        let found = found.unwrap();
        assert_eq!((found.v4, found.v6), (vec![V4.into()], vec![V6.into()]));
        assert!(took < Duration::from_millis(1500), "{took:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn an_ipv4_address_does_not_wait_out_a_silent_ipv6_answer() {
        let (found, took) = lookup(after(10, RData::A(A(V4))), None).await;
        assert_eq!(found.unwrap().v4, [IpAddr::from(V4)]);
        assert!(took < QUERY_TIMEOUT, "{took:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn an_unanswered_a_query_does_not_lose_the_aaaa_answer() {
        let (found, _) = lookup(None, after(10, RData::AAAA(AAAA(V6)))).await;
        assert_eq!(found.unwrap().v6, [IpAddr::from(V6)]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_name_with_only_a_slow_aaaa_answer_resolves() {
        let (found, _) = lookup(after(10, None), after(1000, RData::AAAA(AAAA(V6)))).await;
        assert_eq!(found.unwrap().v6, [IpAddr::from(V6)]);
    }

    #[test]
    fn dns_servers_accept_plain_forms_only() {
        assert_eq!(
            dns_server("1.1.1.1"),
            Some(DnsServer {
                addr: "1.1.1.1:53".parse().unwrap(),
                transport: DnsTransport::Udp
            })
        );
        assert_eq!(
            dns_server("tcp://8.8.8.8:5353").map(|s| (s.addr, s.transport)),
            Some(("8.8.8.8:5353".parse().unwrap(), DnsTransport::Tcp))
        );
        assert_eq!(
            dns_server("[2606:4700::1111]:53").map(|s| s.addr),
            Some("[2606:4700::1111]:53".parse().unwrap())
        );
        assert!(dns_server("https://dns.example/dns-query").is_none());
    }
}
