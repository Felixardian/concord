//! Split DNS, one whole message in and one out: the tailnet's own names first, then the resolvers
//! of the longest suffix that routes the name. The device's DNS is never asked.

mod forward;
#[cfg(test)]
mod tests;

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use concord_common::dns_relay::DNS_TIMEOUT;
use hickory_proto::op::{Header, Message, MessageType, Metadata, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA, PTR, SOA};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable as _, BinDecoder};
use http::StatusCode;

use crate::types::{DnsPlan, Env, Resolver, Upstream};

const TTL: Duration = Duration::from_secs(5);
const NEGATIVE_TTL: Duration = Duration::from_secs(10);
pub(crate) const SERVICE_V4: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 100);
pub(crate) const SERVICE_V6: Ipv6Addr = Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0x53);
const SERVICE_NAME: &str = "magicdns.localhost-tailscale-daemon";

#[derive(Debug, thiserror::Error)]
pub(crate) enum DnsError {
    #[error("not a DNS query")]
    Query,
    #[error("no resolver answered in time")]
    Timeout,
    #[error("an answer is not a DNS message")]
    Reply,
    #[error("a resolver answered HTTP {0}")]
    Status(StatusCode),
    #[error("too many DNS queries from peers")]
    Busy,
    #[error("the device has no DNS server to ask")]
    NoServer,
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Whether an address is reached through the tailnet.
pub(crate) type InTailnet<'a> = &'a (dyn Fn(IpAddr) -> bool + Send + Sync);

/// Dropping the future ends the query and closes its sockets.
pub(crate) async fn resolve(
    plan: &DnsPlan,
    env: &dyn Env,
    query: &[u8],
    in_tailnet: InTailnet<'_>,
) -> Result<Vec<u8>, DnsError> {
    let question = Question::read(query).ok_or(DnsError::Query)?;
    let own = local(plan, &question.name, question.kind());
    let mut reply = if let Some((code, record, zone)) = own {
        question.reply(code, record, zone)?
    } else {
        match upstreams(plan, &question.name) {
            Some(resolvers) if !is_bonjour(&question.name) => {
                let forwarded = forward::forward(env, in_tailnet, &question, resolvers, query);
                tokio::time::timeout(DNS_TIMEOUT, forwarded)
                    .await
                    .map_err(|_| DnsError::Timeout)??
            }
            _ => question.reply(ResponseCode::NXDomain, None, None)?,
        }
    };
    // As today's node, which restores the caller's ID whatever came back.
    if let (Some(id), Some(asked)) = (reply.get_mut(..2), query.get(..2)) {
        id.copy_from_slice(asked);
    }
    Ok(reply)
}

/// Has `servers` answer in place of the plan, as the device's own programs are answered.
pub(crate) async fn relay(
    servers: Vec<SocketAddr>,
    env: &dyn Env,
    query: &[u8],
    in_tailnet: InTailnet<'_>,
) -> Result<Vec<u8>, DnsError> {
    let question = Question::read(query).ok_or(DnsError::Query)?;
    let servers = servers.into_iter().map(Resolver::Plain);
    let servers: Vec<Upstream> = servers.map(Upstream::from).collect();
    forward::forward(env, in_tailnet, &question, &servers, query).await
}

pub(crate) struct Question {
    metadata: Metadata,
    query: Query,
    pub(crate) name: String,
}

impl Question {
    pub(crate) fn read(message: &[u8]) -> Option<Self> {
        let mut decoder = BinDecoder::new(message);
        let header = Header::read(&mut decoder).ok()?;
        if header.metadata.message_type != MessageType::Query || header.counts.queries == 0 {
            return None;
        }
        let query = Query::read(&mut decoder).ok()?;
        let mut name = query.name.iter().collect::<Vec<_>>().join(&b'.');
        name.make_ascii_lowercase();
        if name.iter().any(|&byte| byte <= b' ' || byte == 0x7f) {
            return None;
        }
        Some(Self {
            metadata: header.metadata,
            name: String::from_utf8_lossy(&name).into_owned(),
            query,
        })
    }

    pub(crate) fn kind(&self) -> RecordType {
        self.query.query_type
    }

    /// An answer of this node's own; `zone` adds the SOA that bounds how long a miss is cached.
    pub(crate) fn reply(
        &self,
        code: ResponseCode,
        records: impl IntoIterator<Item = RData>,
        zone: Option<&str>,
    ) -> Result<Vec<u8>, DnsError> {
        let mut message = Message::response(self.metadata.id, self.metadata.op_code);
        message.metadata = self.metadata;
        message.metadata.message_type = MessageType::Response;
        message.metadata.authoritative = true;
        message.metadata.recursion_available |= self.metadata.recursion_desired;
        message.metadata.response_code = code;
        message.add_query(self.query.clone());
        for data in records {
            let name = self.query.name.clone();
            message.add_answer(Record::from_rdata(name, seconds(TTL), data));
        }
        if let Some(zone) = zone {
            message.add_authority(soa(zone)?);
        }
        message.to_vec().map_err(|_| DnsError::Reply)
    }
}

pub(crate) fn address(ip: IpAddr) -> RData {
    match ip {
        IpAddr::V4(v4) => RData::A(A(v4)),
        IpAddr::V6(v6) => RData::AAAA(AAAA(v6)),
    }
}

fn seconds(time: Duration) -> u32 {
    u32::try_from(time.as_secs()).unwrap_or(u32::MAX)
}

fn name_of(text: &str) -> Result<Name, DnsError> {
    Name::from_labels(text.split('.').map(str::as_bytes)).map_err(|_| DnsError::Reply)
}

fn soa(zone: &str) -> Result<Record, DnsError> {
    let name = name_of(zone)?;
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    let serial = since.map_or(0, seconds);
    let ttl = seconds(NEGATIVE_TTL);
    let timer = i32::try_from(ttl).unwrap_or(i32::MAX);
    let data = SOA::new(name.clone(), name.clone(), serial, timer, timer, timer, ttl);
    Ok(Record::from_rdata(name, ttl, RData::SOA(data)))
}

type Local<'a> = (ResponseCode, Option<RData>, Option<&'a str>);

/// What the plan answers by itself; `None` leaves the query to a resolver.
fn local<'a>(plan: &'a DnsPlan, name: &str, kind: RecordType) -> Option<Local<'a>> {
    if kind == RecordType::PTR {
        return reverse(plan, name);
    }
    if name.ends_with(".onion") {
        return Some((ResponseCode::NXDomain, None, None));
    }
    let made = service(name, kind).or_else(|| via(name, kind));
    let known = made
        .as_deref()
        .or_else(|| plan.hosts.get(name).map(Vec::as_slice))
        .or_else(|| device_above(plan, name));
    let Some(addrs) = known else {
        let zone = zone_of(plan, name)?;
        return Some((ResponseCode::NXDomain, None, Some(zone)));
    };
    let wanted = match kind {
        RecordType::A => addrs.iter().find(|addr| addr.is_ipv4()),
        RecordType::AAAA => addrs.iter().find(|addr| addr.is_ipv6()),
        RecordType::ANY => addrs.first(),
        RecordType::NS | RecordType::SOA | RecordType::AXFR | RecordType::HINFO => {
            return Some((ResponseCode::NotImp, None, None));
        }
        _ => return Some((ResponseCode::NoError, None, None)),
    };
    let record = wanted.map(|&ip| address(ip));
    let zone = record.is_none().then(|| zone_of(plan, name)).flatten();
    Some((ResponseCode::NoError, record, zone))
}

fn device_above<'a>(plan: &'a DnsPlan, name: &str) -> Option<&'a [IpAddr]> {
    if plan.subdomains.is_empty() {
        return None;
    }
    let mut parents = std::iter::successors(name.split_once('.'), |(_, rest)| rest.split_once('.'));
    parents.find_map(|(_, parent)| plan.subdomains.get(parent).map(Vec::as_slice))
}

fn reverse<'a>(plan: &'a DnsPlan, name: &str) -> Option<Local<'a>> {
    if is_bonjour(name) {
        return None;
    }
    let ip = reverse_address(name)?;
    let owner = embedded_v4(ip)
        .and_then(|v4| owner(plan, v4))
        .or_else(|| owner(plan, ip));
    match owner {
        Some(owner) => {
            let record = RData::PTR(PTR(name_of(owner).ok()?));
            Some((ResponseCode::NoError, Some(record), None))
        }
        None => {
            let zone = zone_of(plan, name)?;
            Some((ResponseCode::NXDomain, None, Some(zone)))
        }
    }
}

fn owner(plan: &DnsPlan, ip: IpAddr) -> Option<&str> {
    if ip == IpAddr::V4(SERVICE_V4) || ip == IpAddr::V6(SERVICE_V6) {
        return Some(SERVICE_NAME);
    }
    let mut hosts = plan.hosts.iter();
    let found = hosts.find(|(_, addrs)| addrs.contains(&ip));
    found.map(|(name, _)| name.as_str())
}

fn service(name: &str, kind: RecordType) -> Option<Vec<IpAddr>> {
    let asked = matches!(kind, RecordType::A | RecordType::AAAA);
    (asked && name == SERVICE_NAME).then(|| vec![SERVICE_V4.into(), SERVICE_V6.into()])
}

/// A 4via6 name, `10-0-0-1-via-7`, alone or under `ts.net`.
fn via(name: &str, kind: RecordType) -> Option<Vec<IpAddr>> {
    if !matches!(kind, RecordType::A | RecordType::AAAA | RecordType::ANY) {
        return None;
    }
    let (first, domain) = name.split_once('.').unwrap_or((name, ""));
    if !(domain.is_empty() || is_below(domain, "ts.net") || is_below(domain, "tailscale.net")) {
        return None;
    }
    let (hyphens, site) = first.split_once("-via-")?;
    let v4: Ipv4Addr = hyphens.replace('-', ".").parse().ok()?;
    let site = match site.strip_prefix("0x") {
        Some(hex) => u32::from_str_radix(hex, 16),
        None => site.parse(),
    };
    let [a, b, c, d] = site.ok()?.to_be_bytes();
    let [e, f, g, h] = v4.octets();
    let prefix = [0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0x0b, 0x1a];
    let mut bytes = [0; 16];
    let parts = prefix.into_iter().chain([a, b, c, d, e, f, g, h]);
    bytes
        .iter_mut()
        .zip(parts)
        .for_each(|(to, from)| *to = from);
    Some(vec![Ipv6Addr::from(bytes).into()])
}

/// The IPv4 address inside one of `fd7a:115c:a1e0:ab12:4843:cd96:6200::/104`.
fn embedded_v4(ip: IpAddr) -> Option<IpAddr> {
    let IpAddr::V6(v6) = ip else { return None };
    match v6.segments() {
        [0xfd7a, 0x115c, 0xa1e0, 0xab12, 0x4843, 0xcd96, high, low] if high >> 8 == 0x62 => {
            let [_, b] = high.to_be_bytes();
            let [c, d] = low.to_be_bytes();
            Some(Ipv4Addr::new(100, b, c, d).into())
        }
        _ => None,
    }
}

fn reverse_address(name: &str) -> Option<IpAddr> {
    if let Some(octets) = name.strip_suffix(".in-addr.arpa") {
        let [a, b, c, d] = octets.parse::<Ipv4Addr>().ok()?.octets();
        return Some(Ipv4Addr::new(d, c, b, a).into());
    }
    let nibbles = name.strip_suffix(".ip6.arpa")?;
    if nibbles.len() != 63 {
        return None;
    }
    let mut value = 0u128;
    for (at, byte) in nibbles.bytes().rev().enumerate() {
        if at % 2 == 1 {
            if byte != b'.' {
                return None;
            }
            continue;
        }
        value = value << 4 | u128::from(char::from(byte).to_digit(16)?);
    }
    Some(Ipv6Addr::from(value).into())
}

fn covers(suffix: &str, name: &str) -> bool {
    let below = name.strip_suffix(suffix);
    below.is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}

pub(crate) fn is_below(name: &str, suffix: &str) -> bool {
    covers(suffix, name) && name != suffix
}

/// The suffix without resolvers that makes this node authoritative for `name`.
fn zone_of<'a>(plan: &'a DnsPlan, name: &str) -> Option<&'a str> {
    let own = plan.routes.iter().filter(|(suffix, resolvers)| {
        !suffix.is_empty() && resolvers.is_empty() && covers(suffix, name)
    });
    own.map(|(suffix, _)| suffix.as_str()).min()
}

/// The root is no split route. A name none covers is NXDOMAIN, as Go's `QueryTailnet` has it: the
/// default resolvers are not asked.
fn upstreams<'a>(plan: &'a DnsPlan, name: &str) -> Option<&'a [Upstream]> {
    let mut routes = plan.routes.iter();
    let routed = routes.find(|(suffix, resolvers)| {
        !suffix.is_empty() && !resolvers.is_empty() && covers(suffix, name)
    });
    routed.map(|(_, resolvers)| resolvers.as_slice())
}

/// A service discovery browse, which Go answers NXDOMAIN and sends nowhere.
fn is_bonjour(name: &str) -> bool {
    let Some((first, rest)) = name.split_once('.') else {
        return false;
    };
    let browsing = matches!(first, "b" | "db" | "r" | "dr" | "lb");
    let after = rest.strip_prefix("_dns-sd._udp");
    browsing && after.is_some_and(|after| after.is_empty() || after.starts_with('.'))
}
