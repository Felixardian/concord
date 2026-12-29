//! The server's tables turned into the node's: access rules, name rules and relays.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use super::providers;
use crate::data::DEFAULT_PROTOCOLS;
use crate::types::{DnsPlan, Region, RelayMap, RelayNode, Resolver, Rule, Target, Upstream};
use crate::wire::Prefix;
use crate::wire::derp::{DerpMap, DerpNode};
use crate::wire::dns::{DnsConfig, Resolver as Server};
use crate::wire::filter::FilterRule;
use crate::wire::hostinfo::PEERAPI_DNS_PROXY;
use crate::wire::node::Node;

const DNS_PORT: u16 = 53;
const STUN_PORT: u16 = 3478;
const RELAY_PORT: u16 = 443;
/// The capability version from which a peer proxies DNS for those leaving through it.
const DNS_PROXY_VERSION: i64 = 26;
/// How long DNS over HTTPS has before the same service is asked on port 53.
const HTTPS_HEAD_START: Duration = Duration::from_millis(500);
/// How much longer a service's other addresses of one family wait.
const BACKUP_DELAY: Duration = Duration::from_millis(200);
const MAX_NAME: usize = 253;
const MAX_LABEL: usize = 63;
const MAGIC_AAAA: &str = "magicdns-aaaa";
const SUBDOMAIN_RESOLVE: &str = "dns-subdomain-resolve";
/// Reverse names of Tailscale's IPv6 range.
const ULA_REVERSE: &str = "0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa";

/// Why no rule of the set counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub(super) enum Voided {
    #[error("access rules refused: they use the obsolete SrcBits or DstPorts Bits")]
    ObsoleteBits,
    #[error("access rules refused: they grant access to a peer without a Tailnet Lock signature")]
    Unsigned,
}

/// An entry that does not parse is left out alone. `unsigned` is what unsigned peers may send
/// from, `capable` the addresses of the nodes that have a capability.
pub(super) fn packet_filter(
    filters: &BTreeMap<String, Vec<FilterRule>>,
    unsigned: &[Prefix],
    capable: impl Fn(&str) -> Vec<Prefix>,
) -> Result<Vec<Rule>, Voided> {
    let mut rules = Vec::new();
    for rule in filters.values().flatten() {
        if !rule.src_bits.is_empty() {
            return Err(Voided::ObsoleteBits);
        }
        let mut targets = Vec::new();
        for to in &rule.dst_ports {
            if to.bits.is_some() {
                return Err(Voided::ObsoleteBits);
            }
            if let Some(AddressSet::Nets(nets)) = address_set(&to.ip) {
                targets.extend(nets.into_iter().map(|net| Target {
                    net,
                    first: to.ports.first,
                    last: to.ports.last,
                }));
            }
        }
        if targets.is_empty() {
            continue;
        }
        let mut sources = Vec::new();
        let mut capabilities = Vec::new();
        for source in &rule.src_ips {
            match address_set(source) {
                Some(AddressSet::Nets(nets)) => sources.extend(nets),
                Some(AddressSet::Capability(name)) => capabilities.push(name),
                None => {}
            }
        }
        if sources
            .iter()
            .any(|&net| unsigned.iter().any(|&other| overlaps(net, other)))
        {
            return Err(Voided::Unsigned);
        }
        sources.extend(capabilities.into_iter().flat_map(&capable));
        if sources.is_empty() {
            continue;
        }
        let protocols = if rule.ip_proto.is_empty() {
            DEFAULT_PROTOCOLS.to_vec()
        } else {
            let numbers = rule.ip_proto.iter();
            numbers
                .filter_map(|&number| u8::try_from(number).ok().filter(|&number| number != 0))
                .collect()
        };
        rules.push(Rule {
            protocols,
            sources,
            targets,
        });
    }
    Ok(rules)
}

enum AddressSet<'a> {
    Nets(Vec<Prefix>),
    Capability(&'a str),
}

/// `*`, an address, a prefix without host bits, `first-last` or `cap:name`.
fn address_set(text: &str) -> Option<AddressSet<'_>> {
    if text == "*" {
        let all: [IpAddr; 2] = [Ipv4Addr::UNSPECIFIED.into(), Ipv6Addr::UNSPECIFIED.into()];
        let nets = all.map(|addr| Prefix { addr, bits: 0 });
        return Some(AddressSet::Nets(nets.to_vec()));
    }
    if let Some(name) = text.strip_prefix("cap:") {
        return Some(AddressSet::Capability(name));
    }
    if text.contains('/') {
        let net: Prefix = text.parse().ok()?;
        return (net == net.masked()).then(|| AddressSet::Nets(vec![net]));
    }
    if let Some((first, last)) = text.split_once('-') {
        return range(first.parse().ok()?, last.parse().ok()?).map(AddressSet::Nets);
    }
    Some(AddressSet::Nets(vec![host(text.parse().ok()?)]))
}

pub(super) fn host(addr: IpAddr) -> Prefix {
    let bits = if addr.is_ipv4() { 32 } else { 128 };
    Prefix { addr, bits }
}

fn overlaps(a: Prefix, b: Prefix) -> bool {
    let shorter = Prefix {
        addr: a.addr,
        bits: a.bits.min(b.bits),
    };
    shorter.contains(b.addr)
}

/// The fewest prefixes that cover `first` to `last`.
fn range(first: IpAddr, last: IpAddr) -> Option<Vec<Prefix>> {
    let (mut low, high, width) = match (first, last) {
        (IpAddr::V4(a), IpAddr::V4(b)) => (u128::from(a.to_bits()), u128::from(b.to_bits()), 32u8),
        (IpAddr::V6(a), IpAddr::V6(b)) => (a.to_bits(), b.to_bits(), 128),
        _ => return None,
    };
    if low > high {
        return None;
    }
    let ones = |count: u8| u128::MAX.checked_shr(128 - u32::from(count)).unwrap_or(0);
    let mut nets = Vec::new();
    loop {
        let aligned = u8::try_from(low.trailing_zeros()).unwrap_or(width);
        let mut free = aligned.min(width);
        while low | ones(free) > high {
            free -= 1;
        }
        let addr = if width == 32 {
            Ipv4Addr::from_bits(u32::try_from(low).ok()?).into()
        } else {
            Ipv6Addr::from_bits(low).into()
        };
        nets.push(Prefix {
            addr,
            bits: width - free,
        });
        let end = low | ones(free);
        if end >= high {
            return Some(nets);
        }
        low = end + 1;
    }
}

pub(super) fn relay_map(map: &DerpMap) -> RelayMap {
    let params = map.home_params.as_ref();
    let scores = params.and_then(|params| params.region_score.as_ref());
    let regions = map.regions.iter().flatten();
    let regions = regions.filter_map(|(&id, region)| {
        let region = region.as_ref()?;
        let number = u16::try_from(id).ok().filter(|&number| number != 0)?;
        let score = scores.and_then(|scores| scores.get(&id)).copied();
        let region = Region {
            code: region.region_code.clone(),
            no_measure_no_home: region.no_measure_no_home || region.avoid,
            score: score
                .filter(|score| score.is_finite() && *score > 0.0)
                .unwrap_or(1.0),
            nodes: region.nodes.iter().map(relay_node).collect(),
        };
        Some((number, region))
    });
    RelayMap {
        regions: regions.collect(),
    }
}

/// `none`, or anything that is no address, turns the family off: `off` says so.
fn declared<A: std::str::FromStr>(text: &str, off: A) -> Option<A> {
    (!text.is_empty()).then(|| text.parse().unwrap_or(off))
}

fn relay_node(node: &DerpNode) -> RelayNode {
    let cert_name = if node.cert_name.is_empty() {
        &node.host_name
    } else {
        &node.cert_name
    };
    RelayNode {
        name: node.name.clone(),
        host: node.host_name.clone(),
        cert_name: cert_name.clone(),
        v4: declared(&node.ipv4, Ipv4Addr::UNSPECIFIED),
        v6: declared(&node.ipv6, Ipv6Addr::UNSPECIFIED),
        stun_port: match node.stun_port {
            0 => Some(STUN_PORT),
            port => u16::try_from(port).ok(),
        },
        stun_only: node.stun_only,
        port: match node.derp_port {
            0 => RELAY_PORT,
            port => port,
        },
    }
}

/// The addresses that are a node's own.
pub(super) fn single_addrs(node: &Node) -> impl Iterator<Item = IpAddr> + '_ {
    let nets = node.addresses.iter().filter(|net| net.is_single_ip());
    nets.map(|net| net.addr)
}

/// The tailnet's domain, from this node's full name.
pub(super) fn magic_suffix(name: &str) -> &str {
    let name = name.trim_matches('.');
    name.split_once('.').map_or(name, |(_, rest)| rest)
}

/// `text` without its final dot, if it is a domain name; the root is empty.
fn fqdn(text: &str) -> Option<&str> {
    let name = text.strip_suffix('.').unwrap_or(text);
    let labels = || {
        name.split('.')
            .all(|label| !label.is_empty() && label.len() <= MAX_LABEL)
    };
    (name.is_empty() || (name.len() <= MAX_NAME && labels())).then_some(name)
}

/// The address records the server adds to the tailnet's names.
pub(super) fn extra_records(config: &DnsConfig) -> impl Iterator<Item = (&str, IpAddr)> {
    let records = config.extra_records.iter();
    records
        .filter(|record| matches!(record.kind.as_str(), "" | "A" | "AAAA"))
        .filter_map(|record| Some((fqdn(&record.name)?, record.value.parse::<IpAddr>().ok()?)))
}

/// `exit` is the exit node in use.
pub(super) fn dns_plan(
    own: &Node,
    peers: &[&Node],
    config: &DnsConfig,
    exit: Option<&Node>,
) -> DnsPlan {
    let mut routes: BTreeMap<String, Vec<Upstream>> = BTreeMap::new();
    let suffix = magic_suffix(&own.name);
    if config.proxied && !suffix.is_empty() {
        let reverse = (64..=127).map(|second| format!("{second}.100.in-addr.arpa"));
        let magic = [suffix.to_ascii_lowercase(), ULA_REVERSE.to_owned()];
        routes.extend(magic.into_iter().chain(reverse).map(|name| (name, vec![])));
    }
    let proxy = exit.filter(|exit| proxies_dns(exit));
    let split = config
        .routes
        .iter()
        .filter_map(|(name, servers)| Some((fqdn(name)?.to_ascii_lowercase(), servers.as_slice())));
    // Through an exit node, only the servers marked for that are asked.
    for (name, servers) in split {
        let asked: Vec<&Server> = servers
            .iter()
            .filter(|server| proxy.is_none() || server.use_with_exit_node)
            .collect();
        if servers.is_empty() || !asked.is_empty() {
            routes.insert(name, upstreams(asked));
        }
    }
    for (name, _) in extra_records(config) {
        let name = name.to_ascii_lowercase();
        if !routes.keys().any(|route| covers(route, &name)) {
            routes.insert(name, Vec::new());
        }
    }
    let mut routes: Vec<_> = routes.into_iter().collect();
    routes.sort_by_key(|(name, _)| Reverse(name.split_terminator('.').count()));
    let search = config.domains.iter().filter_map(|domain| fqdn(domain));
    let (hosts, subdomains) = hosts(own, peers, config);
    DnsPlan {
        hosts,
        subdomains,
        routes,
        search: search
            .filter(|domain| !domain.is_empty())
            .map(str::to_ascii_lowercase)
            .collect(),
    }
}

type Hosts = BTreeMap<String, Vec<IpAddr>>;

/// The names with an address, and the devices whose subdomains have theirs.
fn hosts(own: &Node, peers: &[&Node], config: &DnsConfig) -> (Hosts, Hosts) {
    let v6_only = own.addresses.iter().any(|net| net.addr.is_ipv6())
        && !own.addresses.iter().any(|net| net.addr.is_ipv4());
    let want_aaaa = own.cap_map.contains_key(MAGIC_AAAA);
    let (mut hosts, mut subdomains) = (Hosts::new(), Hosts::new());
    for node in std::iter::once(own).chain(peers.iter().copied()) {
        let Some(name) = fqdn(&node.name).filter(|name| name.contains('.')) else {
            continue;
        };
        let has_v4 = single_addrs(node).any(|addr| addr.is_ipv4());
        let answer: Vec<IpAddr> = single_addrs(node)
            .filter(|addr| {
                if v6_only {
                    addr.is_ipv6()
                } else {
                    addr.is_ipv4() || !has_v4 || want_aaaa
                }
            })
            .collect();
        if !answer.is_empty() {
            let name = name.to_ascii_lowercase();
            if node.cap_map.contains_key(SUBDOMAIN_RESOLVE) {
                subdomains.insert(name.clone(), answer.clone());
            }
            hosts.insert(name, answer);
        }
    }
    let mut extra = Hosts::new();
    for (name, addr) in extra_records(config) {
        extra
            .entry(name.to_ascii_lowercase())
            .or_default()
            .push(addr);
    }
    hosts.extend(extra);
    (hosts, subdomains)
}

fn covers(route: &str, name: &str) -> bool {
    let below = name.strip_suffix(route);
    route.is_empty() || below.is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}

/// Go's `resolversWithDelays`: a public service is asked over HTTPS first, and on port 53 later,
/// if it answers there at all.
fn upstreams<'a>(servers: impl IntoIterator<Item = &'a Server>) -> Vec<Upstream> {
    let (mut first, mut rest) = (Vec::<Upstream>::new(), Vec::new());
    let mut asked = BTreeSet::new();
    for server in servers {
        let text = server.addr.as_str();
        if text.starts_with("https://") || text.starts_with("http://") {
            rest.push(over_https(text.to_owned(), &server.bootstrap_resolution));
            continue;
        }
        let addr = text
            .parse::<IpAddr>()
            .map(|ip| SocketAddr::new(ip, DNS_PORT))
            .or_else(|_| text.parse::<SocketAddr>());
        let Ok(addr) = addr else { continue };
        let mut after = Duration::ZERO;
        if let Some(service) = providers::service(addr.ip()) {
            let https = over_https(service.url.clone(), &[]);
            if !first.contains(&https) {
                first.push(https);
            }
            if service.https_only {
                continue;
            }
            after = HTTPS_HEAD_START;
            if !asked.insert((service.url, addr.is_ipv6())) {
                after += BACKUP_DELAY;
            }
        }
        let resolver = Resolver::Plain(addr);
        rest.push(Upstream { resolver, after });
    }
    first.append(&mut rest);
    first
}

fn over_https(url: String, told: &[IpAddr]) -> Upstream {
    let mut addrs = providers::addresses(&url);
    if addrs.is_empty() {
        addrs = told.to_vec();
    }
    Resolver::Http { url, addrs }.into()
}

fn proxies_dns(node: &Node) -> bool {
    let services = &node.hostinfo.services;
    node.cap >= DNS_PROXY_VERSION
        || services
            .iter()
            .any(|service| service.proto == PEERAPI_DNS_PROXY && service.port >= 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filters(json: &str) -> BTreeMap<String, Vec<FilterRule>> {
        [("base".to_owned(), serde_json::from_str(json).unwrap())].into()
    }

    fn net(text: &str) -> Prefix {
        text.parse().unwrap()
    }

    fn filtered(json: &str, unsigned: &[Prefix]) -> Result<Vec<Rule>, Voided> {
        packet_filter(&filters(json), unsigned, |name| match name {
            "c" => vec![net("100.64.0.7/32")],
            _ => Vec::new(),
        })
    }

    fn dns(json: &str) -> DnsConfig {
        serde_json::from_str(json).unwrap()
    }

    fn node(json: &str) -> Node {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn a_range_becomes_the_prefixes_that_cover_it() {
        let cover = |first: &str, last: &str| {
            let nets = range(first.parse().unwrap(), last.parse().unwrap());
            nets.map(|nets| nets.iter().map(Prefix::to_string).collect::<Vec<_>>())
        };
        let got = cover("10.0.0.5", "10.0.0.9").unwrap();
        assert_eq!(got, ["10.0.0.5/32", "10.0.0.6/31", "10.0.0.8/31"]);
        assert_eq!(cover("0.0.0.0", "255.255.255.255").unwrap(), ["0.0.0.0/0"]);
        assert_eq!(
            cover("::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff").unwrap(),
            ["::/0"]
        );
        assert_eq!(cover("10.0.0.2", "10.0.0.1"), None);
        assert_eq!(cover("10.0.0.1", "::1"), None);
    }

    #[test]
    fn a_bad_entry_is_left_out_alone_and_obsolete_bits_void_everything() {
        let rules = filtered(
            r#"[{"SrcIPs":["10.0.0.1/8","nonsense","cap:c","10.0.0.2"],"IPProto":[6,0,300,-1],
            "DstPorts":[{"IP":"cap:c","Ports":{"First":1,"Last":2}},
            {"IP":"100.64.0.1","Ports":{"First":22,"Last":22}}]},
            {"SrcIPs":["*"],"CapGrant":[{"Caps":["x"]}]}]"#,
            &[],
        )
        .unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].protocols, [6]);
        assert_eq!(rules[0].sources, [net("10.0.0.2/32"), net("100.64.0.7/32")]);
        assert_eq!(rules[0].targets.len(), 1);

        for obsolete in [
            r#"{"SrcBits":[8]}"#,
            r#"{"DstPorts":[{"IP":"10.0.0.1","Bits":0,"Ports":{"Last":65535}}]}"#,
        ] {
            let rules = format!(r#"[{{"SrcIPs":["*"]}},{obsolete}]"#);
            assert_eq!(
                filtered(&rules, &[]).unwrap_err(),
                Voided::ObsoleteBits,
                "{obsolete}"
            );
        }
        let absent = r#"[{"SrcIPs":["*"],"DstPorts":[{"IP":"*","Bits":null}]}]"#;
        assert_eq!(filtered(absent, &[]).unwrap().len(), 1);
    }

    #[test]
    fn any_access_for_an_unsigned_peer_voids_the_rules() {
        let unsigned = [net("100.64.0.9/32")];
        let to = r#""DstPorts":[{"IP":"*","Ports":{"Last":65535}}]"#;
        for source in ["*", "100.64.0.0/10", "100.64.0.9"] {
            let rules = format!(r#"[{{"SrcIPs":["{source}"],{to}}}]"#);
            assert_eq!(filtered(&rules, &unsigned).unwrap_err(), Voided::Unsigned);
        }
        let elsewhere = format!(r#"[{{"SrcIPs":["100.64.0.8"],{to}}}]"#);
        assert!(filtered(&elsewhere, &unsigned).is_ok());
        assert!(filtered(r#"[{"SrcIPs":["*"]}]"#, &unsigned).is_ok());
    }

    #[test]
    fn relays_get_their_defaults() {
        let map: DerpMap = serde_json::from_str(
            r#"{"HomeParams":{"RegionScore":{"1":0.5,"2":-1}},"Regions":{
            "0":{},"65536":{},"3":null,"2":{},
            "1":{"Nodes":[{"HostName":"a","IPv4":"none","IPv6":"2001:db8::1"},
            {"HostName":"b","CertName":"c","STUNPort":-1,"DERPPort":8443}]}}}"#,
        )
        .unwrap();
        let relays = relay_map(&map);
        assert_eq!(relays.regions.keys().collect::<Vec<_>>(), [&1, &2]);
        assert!((relays.regions[&1].score - 0.5).abs() < f64::EPSILON);
        assert!((relays.regions[&2].score - 1.0).abs() < f64::EPSILON);
        let first = &relays.regions[&1].nodes[0];
        let off = Some(Ipv4Addr::UNSPECIFIED);
        assert_eq!((first.cert_name.as_str(), first.v4), ("a", off));
        assert_eq!((first.stun_port, first.port), (Some(3478), 443));
        assert!(first.v6.is_some());
        let second = &relays.regions[&1].nodes[1];
        assert_eq!((second.cert_name.as_str(), second.stun_port), ("c", None));
        assert_eq!(second.port, 8443);
    }

    #[test]
    fn an_http_resolver_is_dialed_where_the_server_or_its_provider_says() {
        let own = node(r#"{"Name":"me.t.ts.net.","Addresses":["100.64.0.1/32"]}"#);
        let config = dns(r#"{"Proxied":true,"Routes":{
            "told.example":[{"Addr":"https://doh.example/q","BootstrapResolution":["10.0.0.7"]}],
            "next.example":[{"Addr":"2a07:a8c0::c3:a884"},{"Addr":"2a07:a8c1::c3:a884"}],
            "known.example":[{"Addr":"9.9.9.9"},{"Addr":"10.0.0.53"},{"Addr":"149.112.112.112:53"},
            {"Addr":"2620:fe::fe"},{"Addr":"https://dns.google/dns-query",
            "BootstrapResolution":["10.0.0.7"]}],
            "plain.example":[{"Addr":"2a07:a8c0:8000::1"}]}}"#);
        let plan = dns_plan(&own, &[], &config, None);
        let find = |name: &str| {
            let mut routes = plan.routes.iter();
            routes.find(|(route, _)| route == name).unwrap().1.clone()
        };
        let http = |url: &str, addrs: &[&str]| -> Upstream {
            let addrs = addrs.iter().map(|addr| addr.parse().unwrap()).collect();
            let url = url.to_owned();
            Resolver::Http { url, addrs }.into()
        };
        let plain = |to: &str, after| Upstream {
            resolver: Resolver::Plain(to.parse().unwrap()),
            after: Duration::from_millis(after),
        };
        assert_eq!(
            find("told.example"),
            [http("https://doh.example/q", &["10.0.0.7"])]
        );
        let addrs = [
            "45.90.28.0",
            "45.90.30.0",
            "2a07:a8c0::c3:a884",
            "2a07:a8c1::c3:a884",
        ];
        assert_eq!(
            find("next.example"),
            [http("https://dns.nextdns.io/c3a884", &addrs)]
        );
        assert_eq!(find("plain.example"), [plain("[2a07:a8c0:8000::1]:53", 0)]);
        let quad9 = ["9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"];
        let google = [
            "8.8.8.8",
            "8.8.4.4",
            "2001:4860:4860::8888",
            "2001:4860:4860::8844",
        ];
        assert_eq!(
            find("known.example"),
            [
                http("https://dns.quad9.net/dns-query", &quad9),
                plain("9.9.9.9:53", 500),
                plain("10.0.0.53:53", 0),
                plain("149.112.112.112:53", 700),
                plain("[2620:fe::fe]:53", 500),
                http("https://dns.google/dns-query", &google),
            ]
        );
    }

    #[test]
    fn a_device_with_the_attribute_has_subdomains_at_its_own_addresses() {
        let own = node(
            r#"{"Name":"Me.t.ts.net.","Addresses":["100.64.0.1/32"],"CapMap":{"dns-subdomain-resolve":[]}}"#,
        );
        let peer = node(
            r#"{"Name":"Peer.t.ts.net.","Addresses":["100.64.0.2/32"],"CapMap":{"dns-subdomain-resolve":[]}}"#,
        );
        let plain = node(r#"{"Name":"plain.t.ts.net.","Addresses":["100.64.0.3/32"]}"#);
        let single = node(
            r#"{"Name":"single","Addresses":["100.64.0.4/32"],"CapMap":{"dns-subdomain-resolve":[]}}"#,
        );
        let config = dns(r#"{"Proxied":true,"Domains":["t.ts.net"],
            "ExtraRecords":[{"Name":"peer.t.ts.net","Value":"192.0.2.9"}]}"#);
        let addrs = |text: &str| vec![text.parse::<IpAddr>().unwrap()];

        let plan = dns_plan(&own, &[&peer, &plain, &single], &config, None);
        let expected = [
            ("me.t.ts.net".to_owned(), addrs("100.64.0.1")),
            ("peer.t.ts.net".to_owned(), addrs("100.64.0.2")),
        ];
        assert_eq!(plan.subdomains, expected.into());
        assert_eq!(plan.hosts["peer.t.ts.net"], addrs("192.0.2.9"));
        let without = dns_plan(&plain, &[], &config, None);
        assert!(without.subdomains.is_empty());
    }

    #[test]
    fn split_routes_go_longest_first_and_an_exit_node_keeps_the_marked_ones() {
        let own = node(r#"{"Name":"me.t.ts.net.","Addresses":["100.64.0.1/32"]}"#);
        let exit = node(
            r#"{"Name":"Exit.t.ts.net.","Cap":100,"Addresses":["100.64.0.2/32","fd7a::2/128"],
            "Hostinfo":{"Services":[{"Proto":"peerapi4","Port":81}]}}"#,
        );
        let config = dns(r#"{"Proxied":true,"Domains":["t.ts.net"],
            "Routes":{"corp.example.":[{"Addr":"10.0.0.53"}],"a.b.corp.example":null,
            "kept.example":[{"Addr":"https://doh","UseWithExitNode":true}]},
            "ExtraRecords":[{"Name":"X.other.","Value":"100.64.0.5"},
            {"Name":"y.t.ts.net","Value":"100.64.0.6"},{"Name":"z","Type":"CNAME","Value":"a"}]}"#);
        let plain = |text: &str| Upstream::from(Resolver::Plain(text.parse().unwrap()));
        let find = |plan: &DnsPlan, name: &str| {
            let found = plan.routes.iter().find(|(route, _)| route == name);
            found.map(|(_, servers)| servers.clone())
        };

        let plan = dns_plan(&own, &[&exit], &config, None);
        assert_eq!(
            find(&plan, "corp.example"),
            Some(vec![plain("10.0.0.53:53")])
        );
        assert_eq!(find(&plan, "a.b.corp.example"), Some(vec![]));
        assert_eq!(find(&plan, "100.100.in-addr.arpa"), Some(vec![]));
        assert_eq!(find(&plan, "x.other"), Some(vec![]));
        assert_eq!(find(&plan, "y.t.ts.net"), None);
        let at = |name: &str| plan.routes.iter().position(|(route, _)| route == name);
        assert!(at("a.b.corp.example") < at("corp.example"));
        assert_eq!(
            plan.hosts["exit.t.ts.net"],
            ["100.64.0.2".parse::<IpAddr>().unwrap()]
        );
        assert!(plan.hosts.contains_key("x.other"));
        assert_eq!(plan.search, ["t.ts.net"]);

        let through = dns_plan(&own, &[&exit], &config, Some(&exit));
        assert_eq!(find(&through, "corp.example"), None);
        assert_eq!(find(&through, "a.b.corp.example"), Some(vec![]));
        assert!(find(&through, "kept.example").is_some());

        // One too old to proxy DNS leaves them all.
        let old = node(r#"{"Name":"old.t.ts.net.","Cap":1,"Addresses":["100.64.0.3/32"]}"#);
        let past = dns_plan(&own, &[&old], &config, Some(&old));
        assert!(find(&past, "corp.example").is_some());
    }
}
