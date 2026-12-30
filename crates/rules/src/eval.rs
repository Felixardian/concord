//! Single-condition evaluation: the compiled form of a rule's condition and the
//! per-step context it runs in.

use std::borrow::Cow;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use concord_common::domain::{has_suffix, lowercase};
use concord_common::{FlowMeta, InboundKind, Network, NetworkIdentity, NetworkType, RouteState};
use concord_config::domain::wildcard_match;
use concord_config::filter::Matcher;
use concord_config::net::{IpCidr, PortRange};
use concord_config::rule::{SubnetCond, UidRange};

use crate::geo::{Country, GeoStore, SiteSlot};
use crate::need::{Need, Needs};
use crate::observed::Observed;
use crate::ruleset::RuleSetHandle;
use crate::runs::{UrlCache, UrlNode, UrlSet};
use crate::text::equal_fold;

/// Why evaluation stopped before an answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Yield {
    /// The destination IP is needed. The count is how many address-dependent
    /// checks ran, unanswered, before this one in the same rule.
    Ip(u32),
    Process,
    /// The verdict of the rule script the program numbers so.
    Script(u32),
}

pub(crate) type EvResult = Result<bool, Yield>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PortKind {
    Src,
    Dst,
    In,
}

pub(crate) enum ProcessMode {
    Equal(Box<str>),
    Regex(Box<Matcher>),
    Wildcard(Box<[u8]>),
}

pub(crate) enum Node {
    Match,
    Domain(Box<str>),
    Suffix(Box<str>),
    Keyword(Box<str>),
    Wildcard(Box<[u8]>),
    Regex(Box<Matcher>),
    GeoSite(Arc<SiteSlot>),
    GeoIp {
        country: Country,
        negate: bool,
        src: bool,
        resolves: bool,
    },
    Asn {
        asn: Box<str>,
        src: bool,
        resolves: bool,
    },
    Cidr {
        net: IpCidr,
        src: bool,
        resolves: bool,
    },
    IpSuffix {
        ip: IpAddr,
        bits: u8,
        src: bool,
        resolves: bool,
    },
    Port {
        kind: PortKind,
        ranges: Box<[PortRange]>,
    },
    Dscp(Box<[PortRange]>),
    InUser(Box<[Box<str>]>),
    InName(Box<[Box<str>]>),
    RematchName(Box<[Box<str>]>),
    InType(u32),
    Url(UrlNode),
    UserAgent(Box<[u8]>),
    Subnet(SubnetCond),
    CellularRadio(Box<str>),
    Process {
        by_name: bool,
        mode: ProcessMode,
    },
    Network(Network),
    Uid(Box<[UidRange]>),
    RuleSet {
        handle: Arc<RuleSetHandle>,
        src: bool,
        resolves: bool,
    },
    SubRule {
        cond: Box<Node>,
        sub: u32,
    },
    And(Box<[Node]>),
    Or(Box<[Node]>),
    Not(Box<Node>),
    /// A domain rule with `extended-matching`, which holds for any of the flow's names.
    Extended(Box<Node>),
    Script {
        id: u32,
        resolves: bool,
    },
}

impl Node {
    pub(crate) fn extended(node: Node, extended: bool) -> Node {
        if extended {
            Node::Extended(Box::new(node))
        } else {
            node
        }
    }
}

const _: () = assert!(InboundKind::ALL.len() <= u32::BITS as usize);

pub(crate) fn inbound_bit(kind: InboundKind) -> u32 {
    1 << kind as u32
}

/// A flow's names as domain rules compare them: in lower case, like the rules' own.
pub(crate) struct Names<'a> {
    host: Cow<'a, str>,
    dialed: Cow<'a, str>,
    http: Cow<'a, str>,
}

impl<'a> Names<'a> {
    pub(crate) fn of(state: &'a RouteState) -> Self {
        let lower = |name: Option<&'a str>| lowercase(name.unwrap_or(""));
        Names {
            host: lower(state.host.as_deref()),
            dialed: lower(state.dialed.as_deref()),
            http: lower(state.http.as_deref().map(|http| &*http.host)),
        }
    }
}

pub(crate) struct Ev<'a> {
    names: &'a Names<'a>,
    pub flow: &'a FlowMeta,
    pub state: &'a RouteState,
    pub geo: &'a GeoStore,
    pub host: &'a str,
    pub observed: Observed,
    pub network: Option<&'a NetworkIdentity>,
    url_set: &'a UrlSet,
    pub url_hits: Option<Box<UrlCache>>,
    swapped: bool,
    quiet: bool,
    budget: u32,
    counted: u32,
    /// The last `false` came from a geo database still loading, an HTTP request not read or
    /// what a trial has no connection to ask, so `NOT` keeps it from matching.
    pub(crate) unknown: bool,
    /// An HTTP rule was left undecided for want of the request.
    pub(crate) http_gap: bool,
    pub(crate) trial: bool,
    pub(crate) needs: Needs,
}

impl<'a> Ev<'a> {
    /// The names besides `host` an `extended-matching` rule is matched against.
    pub(crate) fn other_hosts(&self) -> [Option<&'a str>; 2] {
        let host = self.host;
        let other = |name: &'a str| Some(name).filter(|name| !name.is_empty() && *name != host);
        [other(&self.names.dialed), other(&self.names.http)]
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "internal per-step evaluation context"
    )]
    pub(crate) fn new(
        flow: &'a FlowMeta,
        state: &'a RouteState,
        names: &'a Names<'a>,
        geo: &'a GeoStore,
        replay: u32,
        observed: Observed,
        network: Option<&'a NetworkIdentity>,
        url_set: &'a UrlSet,
        url_hits: Option<Box<UrlCache>>,
    ) -> Self {
        Ev {
            flow,
            state,
            names,
            geo,
            host: &names.host,
            observed,
            network,
            url_set,
            url_hits,
            swapped: false,
            quiet: false,
            budget: replay,
            counted: 0,
            unknown: false,
            http_gap: false,
            trial: false,
            needs: Needs::default(),
        }
    }

    #[inline]
    pub(crate) fn reset_op(&mut self) {
        self.budget = 0;
        self.counted = 0;
        self.unknown = false;
        self.http_gap = false;
        self.needs = Needs::default();
    }

    fn lacks(&mut self, need: Need) -> bool {
        if self.trial {
            self.unknown = true;
            self.needs.add(need);
        }
        self.trial
    }

    fn source(&mut self) -> Option<SocketAddr> {
        (!self.lacks(Need::Source)).then_some(self.flow.src)
    }

    fn dst_unknown(&self) -> bool {
        self.state.ip.is_none() && !self.state.ip_resolved && self.state.host.is_some()
    }

    /// The destination address as this check sees it. `resolves` marks a check
    /// that, in mihomo, calls the resolver first: it yields when the address is
    /// still unknown. Checks answered before the yield keep seeing "unknown" when
    /// the rule is evaluated again, as mihomo does not revisit them.
    pub(crate) fn dst_ip(&mut self, resolves: bool) -> Result<Option<IpAddr>, Yield> {
        if self.swapped {
            return Ok(self.source().map(|src| src.ip()));
        }
        if self.budget > 0 {
            self.budget -= 1;
            self.counted += 1;
            return Ok(None);
        }
        if self.dst_unknown() {
            if resolves && !self.quiet {
                return Err(Yield::Ip(self.counted));
            }
            self.counted += 1;
            return Ok(None);
        }
        Ok(self.state.ip)
    }

    pub(crate) fn src_ip(&mut self) -> Option<IpAddr> {
        if self.swapped {
            self.state.ip
        } else {
            self.source().map(|src| src.ip())
        }
    }

    fn view_ip(&mut self, src: bool, resolves: bool) -> Result<Option<IpAddr>, Yield> {
        if src {
            Ok(self.src_ip())
        } else {
            self.dst_ip(resolves)
        }
    }

    fn port(&mut self, kind: PortKind) -> Option<u16> {
        match (kind, self.swapped) {
            (PortKind::Dst, false) | (PortKind::Src, true) => Some(self.flow.dst.port()),
            (PortKind::Src, false) | (PortKind::Dst, true) => self.source().map(|src| src.port()),
            (PortKind::In, _) => (!self.lacks(Need::Inbound))
                .then(|| self.flow.inbound.addr.map_or(0, |addr| addr.port())),
        }
    }

    fn port_in(&mut self, kind: PortKind, ranges: &[PortRange]) -> bool {
        let held = |port| ranges.iter().any(|range| range.contains(port));
        ranges.is_empty() || self.port(kind).is_some_and(held)
    }

    fn lacks_process(&mut self) -> bool {
        !self.state.process_looked_up && self.lacks(Need::Process)
    }

    fn process(&self) -> Result<(&'a str, &'a str, Option<u32>), Yield> {
        if !self.state.process_looked_up {
            return Err(Yield::Process);
        }
        Ok(self.state.process.as_deref().map_or(("", "", None), |p| {
            (p.name.as_str(), p.path.as_str(), p.uid)
        }))
    }

    fn script(&mut self, id: u32, resolves: bool) -> EvResult {
        if self.lacks(Need::Script) {
            return Ok(false);
        }
        if resolves {
            self.dst_ip(true)?;
        }
        let verdict = self.state.scripts.iter().find(|(asked, _)| *asked == id);
        verdict
            .map(|(_, matched)| *matched)
            .ok_or(Yield::Script(id))
    }

    /// A condition within another: `needs` keeps what it asked for only while it is undecided.
    pub(crate) fn nested(&mut self, node: &Node) -> EvResult {
        let needs = self.needs;
        let matched = self.eval(node)?;
        if matched || !self.unknown {
            self.needs = needs;
        }
        Ok(matched)
    }

    fn not(&mut self, child: &Node) -> EvResult {
        let matched = self.nested(child)?;
        if matched {
            self.unknown = false;
        }
        Ok(!matched && !self.unknown)
    }

    fn any_name(&mut self, child: &Node) -> EvResult {
        let host = self.host;
        let mut matched = self.eval(child)?;
        for other in self.other_hosts().into_iter().flatten() {
            if matched {
                break;
            }
            self.host = other;
            matched = self.eval(child)?;
        }
        self.host = host;
        Ok(matched)
    }

    pub(crate) fn eval(&mut self, node: &Node) -> EvResult {
        self.unknown = false;
        Ok(match node {
            Node::Match => true,
            Node::Domain(domain) => self.host == &**domain,
            Node::Suffix(suffix) => has_suffix(self.host, suffix),
            Node::Keyword(keyword) => self.host.contains(&**keyword),
            Node::Wildcard(pattern) => wildcard_match(pattern, self.host.as_bytes(), false),
            Node::Regex(matcher) => matcher.is_match(self.host),
            Node::GeoSite(slot) => slot.matches(self.host),
            Node::GeoIp {
                country,
                negate,
                src,
                resolves,
            } => {
                let Some(ip) = self.view_ip(*src, *resolves)? else {
                    return Ok(false);
                };
                let geo = self.geo;
                let seen = self.observed.geoip_mut(*src != self.swapped);
                country.matches(ip, geo, seen) != *negate
            }
            Node::Asn { .. } if !self.geo.has_asn() => {
                self.unknown = true;
                false
            }
            Node::Asn { asn, src, resolves } => match self.view_ip(*src, *resolves)? {
                Some(ip) => {
                    let geo = self.geo;
                    let seen = self.observed.asn_mut(*src != self.swapped);
                    if seen.is_empty() {
                        let (number, org) = geo
                            .asn(ip)
                            .map_or_else(Default::default, |record| (record.asn, record.org));
                        *seen = format!("{number} {org}");
                    }
                    seen.split(' ').next() == Some(&**asn)
                }
                None => false,
            },
            Node::Cidr { net, src, resolves } => self
                .view_ip(*src, *resolves)?
                .is_some_and(|ip| net.contains(ip)),
            Node::IpSuffix {
                ip: rule,
                bits,
                src,
                resolves,
            } => match self.view_ip(*src, *resolves)? {
                Some(ip) => ip_suffix_match(*rule, *bits, ip),
                None => false,
            },
            Node::Port { kind, ranges } => self.port_in(*kind, ranges),
            Node::Dscp(_) | Node::InUser(_) | Node::InName(_) | Node::InType(_) => {
                self.arrival_rule(node)
            }
            Node::RematchName(names) => {
                let name = self.state.rematch_name.as_deref().unwrap_or_default();
                names.iter().any(|n| &**n == name)
            }
            Node::Url(_) | Node::UserAgent(_) => self.http_rule(node),
            Node::Subnet(cond) => self.subnet(cond),
            Node::CellularRadio(radio) => self.cellular_radio(radio),
            Node::Process { .. } | Node::Uid(_) if self.lacks_process() => false,
            Node::Process { by_name, mode } => {
                let (name, path, _) = self.process()?;
                let target = if *by_name { name } else { path };
                match mode {
                    ProcessMode::Equal(pattern) => equal_fold(target, pattern),
                    ProcessMode::Regex(matcher) => matcher.is_match(target),
                    ProcessMode::Wildcard(pattern) if target.is_ascii() => {
                        wildcard_match(pattern, target.as_bytes(), true)
                    }
                    ProcessMode::Wildcard(pattern) => {
                        wildcard_match(pattern, lowercase(target).as_bytes(), false)
                    }
                }
            }
            Node::Network(network) => self.flow.network == *network,
            Node::Uid(ranges) => match self.process()?.2 {
                Some(uid) if uid != 0 => ranges.iter().any(|r| (r.start..=r.end).contains(&uid)),
                _ => false,
            },
            Node::RuleSet {
                handle,
                src,
                resolves,
            } => {
                let set = handle.load();
                let saved = (self.swapped, self.quiet);
                if *src {
                    self.swapped = true;
                    self.quiet = true;
                } else if !*resolves {
                    self.quiet = true;
                }
                let result = set.matches(self);
                (self.swapped, self.quiet) = saved;
                result?
            }
            Node::SubRule { cond, .. } => self.eval(cond)?,
            Node::And(children) => {
                let mut unknown = false;
                for child in children.iter() {
                    if !self.nested(child)? {
                        if !self.unknown {
                            return Ok(false);
                        }
                        unknown = true;
                    }
                }
                self.unknown = unknown;
                !unknown
            }
            Node::Or(children) => {
                let mut unknown = false;
                for child in children.iter() {
                    if self.nested(child)? {
                        return Ok(true);
                    }
                    unknown |= self.unknown;
                }
                self.unknown = unknown;
                false
            }
            Node::Not(child) => self.not(child)?,
            Node::Extended(child) => self.any_name(child)?,
            Node::Script { id, resolves } => self.script(*id, *resolves)?,
        })
    }
}

impl Ev<'_> {
    fn undecided_network(&mut self) -> bool {
        self.unknown = true;
        false
    }

    /// SUBNET reads the identity the host or platform reported. A field it did
    /// not report is undecided, so `NOT` cannot turn an unknown network into a
    /// match; a reported field that differs is a plain no.
    fn subnet(&mut self, cond: &SubnetCond) -> bool {
        match self.network.and_then(|id| cond.matches(id)) {
            Some(matched) => matched,
            None => self.undecided_network(),
        }
    }

    fn cellular_radio(&mut self, radio: &str) -> bool {
        let Some(id) = self.network else {
            return self.undecided_network();
        };
        if matches!(id.kind, Some(kind) if kind != NetworkType::Cellular) {
            return false;
        }
        match &id.radio {
            Some(current) => current.eq_ignore_ascii_case(radio),
            None => self.undecided_network(),
        }
    }
}

impl Ev<'_> {
    fn arrival_rule(&mut self, node: &Node) -> bool {
        if matches!(node, Node::Dscp(ranges) if ranges.is_empty()) {
            return true;
        }
        if self.lacks(Need::Inbound) {
            return false;
        }
        let inbound = &self.flow.inbound;
        match node {
            Node::Dscp(ranges) => ranges.iter().any(|r| r.contains(u16::from(self.flow.dscp))),
            Node::InUser(users) => inbound
                .user
                .as_deref()
                .is_some_and(|user| users.iter().any(|u| &**u == user)),
            Node::InName(names) => names.iter().any(|n| **n == *inbound.name),
            Node::InType(mask) => mask & inbound_bit(inbound.kind) != 0,
            _ => false,
        }
    }

    /// URL-REGEX and USER-AGENT read the request once it is read; before then USER-AGENT reads
    /// the proxy CONNECT's User-Agent when there was one, and either is undecided otherwise.
    fn http_rule(&mut self, node: &Node) -> bool {
        let (state, flow) = (self.state, self.flow);
        match node {
            Node::Url(matcher) => match &state.http {
                Some(http) => match matcher {
                    UrlNode::Fancy(regex) => regex.is_match(&*http.url).unwrap_or(false),
                    UrlNode::Slot(slot) => self.url_set.matches(*slot, http, &mut self.url_hits),
                },
                None => self.undecided_http(),
            },
            Node::UserAgent(pattern) => {
                let agent = match (&state.http, &flow.inbound.user_agent) {
                    (Some(http), _) => http.user_agent.as_deref(),
                    (None, Some(agent)) => Some(&**agent),
                    (None, None) => return self.undecided_http(),
                };
                agent.is_some_and(|agent| wildcard_match(pattern, agent.as_bytes(), false))
            }
            _ => false,
        }
    }

    pub(crate) fn undecided_http(&mut self) -> bool {
        self.lacks(Need::Http);
        self.unknown = true;
        self.http_gap = true;
        false
    }
}

/// The last `bits` bits of the address equal those of the rule's address.
pub(crate) fn ip_suffix_match(rule: IpAddr, bits: u8, ip: IpAddr) -> bool {
    match (rule, ip) {
        (IpAddr::V4(rule), IpAddr::V4(ip)) => {
            let mask = if bits >= 32 {
                u32::MAX
            } else {
                (1u32 << bits) - 1
            };
            u32::from(rule) & mask == u32::from(ip) & mask
        }
        (IpAddr::V6(rule), IpAddr::V6(ip)) => {
            let mask = if bits >= 128 {
                u128::MAX
            } else {
                (1u128 << bits) - 1
            };
            u128::from(rule) & mask == u128::from(ip) & mask
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_suffix_compares_trailing_bits() {
        let rule: IpAddr = "0.0.0.1".parse().unwrap();
        assert!(ip_suffix_match(rule, 8, "9.9.9.1".parse().unwrap()));
        assert!(!ip_suffix_match(rule, 8, "9.9.9.2".parse().unwrap()));
        assert!(ip_suffix_match(rule, 12, "1.1.0.1".parse().unwrap()));
        assert!(!ip_suffix_match(rule, 12, "1.1.1.1".parse().unwrap()));
        assert!(!ip_suffix_match(rule, 8, "::1".parse().unwrap()));
        assert!(ip_suffix_match(
            "::1".parse().unwrap(),
            64,
            "5::1".parse().unwrap()
        ));
    }
}
