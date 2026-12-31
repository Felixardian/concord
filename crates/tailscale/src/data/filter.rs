//! Which packets pass, by the tailnet's access rules and by the flows this node opened.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use concord_common::mesh::PEERAPI_PORT;

use super::packet::{Fragment, ICMPV4, ICMPV6, Parsed, SCTP, TCP, TSMP, UDP};
use crate::types::{Own, Rule, Target};
use crate::wire::Prefix;

/// What a rule that names no protocol is for.
pub(crate) const DEFAULT_PROTOCOLS: [u8; 4] = [TCP, UDP, ICMPV4, ICMPV6];

/// Reply flows kept for each kind of peer; the least recently used goes first.
const FLOW_CAPACITY: usize = 512;

/// The one link-local destination that passes: a cloud's metadata and DNS server.
const METADATA: Ipv4Addr = Ipv4Addr::new(169, 254, 169, 254);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    Pass,
    /// For the packet task itself; neither delivered nor taken from an application.
    Control,
    Drop(&'static str),
}

#[derive(Default)]
pub(crate) struct Filter {
    /// None until the first install: nothing comes in.
    policy: Option<Policy>,
    flows: Flows,
    jailed_flows: Flows,
}

struct Policy {
    addrs: Vec<IpAddr>,
    local: Vec<Prefix>,
    v4: Vec<Rule>,
    v6: Vec<Rule>,
}

impl Filter {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Keeps the flows: a new key or new rules do not break an exchange under way.
    pub(crate) fn install(&mut self, own: &Own, rules: &[Rule]) {
        self.policy = Some(Policy {
            addrs: own.addrs.clone(),
            local: own.local.clone(),
            v4: of_family(rules, true),
            v6: of_family(rules, false),
        });
    }

    /// Whether this node has an address of `dst`'s family, at which peers reach its peer API.
    pub(crate) fn serves_peer_api(&self, dst: IpAddr) -> bool {
        let mut addrs = self.policy.iter().flat_map(|policy| &policy.addrs);
        addrs.any(|addr| addr.is_ipv4() == dst.is_ipv4())
    }

    /// Forgets the flows as well, for another identity.
    pub(crate) fn clear(&mut self) {
        self.policy = None;
        self.flows.clear();
        self.jailed_flows.clear();
    }

    /// `packet` is as the application sent it, before a masquerade.
    pub(crate) fn outbound(&mut self, packet: &[u8], jailed: bool) -> Verdict {
        let parsed = match Parsed::parse(packet) {
            Ok(parsed) => parsed,
            Err(why) => return Verdict::Drop(why),
        };
        let later = parsed.fragment == Fragment::Later;
        if parsed.protocol == TSMP && !later {
            return Verdict::Drop("TSMP from an application");
        }
        if let Some(why) = refused_destination(parsed.dst) {
            return Verdict::Drop(why);
        }
        if matches!(parsed.protocol, UDP | SCTP) && !later {
            let flows = if jailed {
                &mut self.jailed_flows
            } else {
                &mut self.flows
            };
            flows.insert(Flow::of(&parsed).reversed());
        }
        Verdict::Pass
    }

    /// `packet` has a source its peer may use and its masquerade undone.
    pub(crate) fn inbound(&mut self, packet: &[u8], jailed: bool) -> Verdict {
        let Some(policy) = &self.policy else {
            return Verdict::Drop("no network map");
        };
        let parsed = match Parsed::parse(packet) {
            Ok(parsed) => parsed,
            Err(why) => return Verdict::Drop(why),
        };
        let later = parsed.fragment == Fragment::Later;
        // Go acts on these before its filter sees them, whatever their destination.
        if parsed.protocol == TSMP && !later {
            return Verdict::Control;
        }
        if let Some(why) = refused_destination(parsed.dst) {
            return Verdict::Drop(why);
        }
        // Nothing to judge it by; it is of no use unless its first fragment passed.
        if later {
            return Verdict::Pass;
        }
        if !policy.local.iter().any(|net| net.contains(parsed.dst)) {
            return Verdict::Drop("destination is not this node");
        }
        let (rules, flows): (&[Rule], _) = match (jailed, parsed.dst) {
            (true, _) => (&[], &mut self.jailed_flows),
            (false, IpAddr::V4(_)) => (&policy.v4, &mut self.flows),
            (false, IpAddr::V6(_)) => (&policy.v6, &mut self.flows),
        };
        let admitted = match (parsed.protocol, parsed.dst) {
            (ICMPV4, IpAddr::V4(_)) | (ICMPV6, IpAddr::V6(_)) => {
                parsed.is_icmp_answer() || allows(rules, &parsed, None, |_| true)
            }
            (TCP, _) => {
                !parsed.is_tcp_syn() || allows_port(rules, &parsed) || policy.is_peer_api(&parsed)
            }
            (UDP | SCTP, _) => flows.touch(&Flow::of(&parsed)) || allows_port(rules, &parsed),
            _ => allows(rules, &parsed, Some(parsed.protocol), |to| {
                to.first == 0 && to.last == u16::MAX
            }),
        };
        if admitted {
            Verdict::Pass
        } else {
            Verdict::Drop("no rule allows it")
        }
    }
}

impl Policy {
    fn is_peer_api(&self, parsed: &Parsed<'_>) -> bool {
        parsed.dst_port == PEERAPI_PORT && self.addrs.contains(&parsed.dst)
    }
}

fn of_family(rules: &[Rule], v4: bool) -> Vec<Rule> {
    rules
        .iter()
        .filter_map(|rule| {
            let sources: Vec<Prefix> = rule
                .sources
                .iter()
                .copied()
                .filter(|net| net.addr.is_ipv4() == v4)
                .collect();
            let targets: Vec<Target> = rule
                .targets
                .iter()
                .filter(|to| to.net.addr.is_ipv4() == v4)
                .cloned()
                .collect();
            (!sources.is_empty() && !targets.is_empty()).then(|| Rule {
                protocols: rule.protocols.clone(),
                sources,
                targets,
            })
        })
        .collect()
}

fn allows(
    rules: &[Rule],
    parsed: &Parsed<'_>,
    protocol: Option<u8>,
    ports: impl Fn(&Target) -> bool,
) -> bool {
    rules.iter().any(|rule| {
        protocol.is_none_or(|protocol| rule.protocols.contains(&protocol))
            && rule.sources.iter().any(|net| net.contains(parsed.src))
            && rule
                .targets
                .iter()
                .any(|to| to.net.contains(parsed.dst) && ports(to))
    })
}

fn allows_port(rules: &[Rule], parsed: &Parsed<'_>) -> bool {
    allows(rules, parsed, Some(parsed.protocol), |to| {
        (to.first..=to.last).contains(&parsed.dst_port)
    })
}

fn refused_destination(dst: IpAddr) -> Option<&'static str> {
    let plain = dst.to_canonical();
    if plain.is_multicast() {
        return Some("multicast destination");
    }
    let link_local = match plain {
        IpAddr::V4(ip) => ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_unicast_link_local(),
    };
    (link_local && dst != IpAddr::V4(METADATA)).then_some("link-local destination")
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Flow {
    protocol: u8,
    src: SocketAddr,
    dst: SocketAddr,
}

impl Flow {
    fn of(parsed: &Parsed<'_>) -> Self {
        Self {
            protocol: parsed.protocol,
            src: SocketAddr::new(parsed.src, parsed.src_port),
            dst: SocketAddr::new(parsed.dst, parsed.dst_port),
        }
    }

    fn reversed(self) -> Self {
        Self {
            protocol: self.protocol,
            src: self.dst,
            dst: self.src,
        }
    }
}

struct Slot {
    flow: Flow,
    newer: usize,
    older: usize,
}

/// The flows used last, linked in a ring from `newest` to ever older ones and round again.
#[derive(Default)]
struct Flows {
    index: HashMap<Flow, usize>,
    slots: Vec<Slot>,
    newest: usize,
}

impl Flows {
    fn touch(&mut self, flow: &Flow) -> bool {
        let Some(&at) = self.index.get(flow) else {
            return false;
        };
        if at != self.newest {
            let Slot { newer, older, .. } = self.slots[at];
            self.slots[newer].older = older;
            self.slots[older].newer = newer;
            self.link(at);
        }
        true
    }

    fn insert(&mut self, flow: Flow) {
        if self.touch(&flow) {
            return;
        }
        if self.slots.is_empty() {
            // Room for twice the entries lets the map rehash in place as flows come and go.
            self.index.reserve(2 * FLOW_CAPACITY);
            self.slots.reserve_exact(FLOW_CAPACITY);
        }
        let at = self.slots.len();
        if at < FLOW_CAPACITY {
            self.slots.push(Slot {
                flow,
                newer: at,
                older: at,
            });
            self.index.insert(flow, at);
            self.link(at);
        } else {
            // The oldest follows the newest round the ring, so taking its slot moves no link.
            let oldest = self.slots[self.newest].newer;
            self.index.remove(&self.slots[oldest].flow);
            self.slots[oldest].flow = flow;
            self.index.insert(flow, oldest);
            self.newest = oldest;
        }
    }

    fn link(&mut self, at: usize) {
        let head = self.newest;
        let tail = self.slots[head].newer;
        self.slots[at].older = head;
        self.slots[at].newer = tail;
        self.slots[head].newer = at;
        self.slots[tail].older = at;
        self.newest = at;
    }

    fn clear(&mut self) {
        self.index.clear();
        self.slots.clear();
        self.newest = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::super::packet::tests::{fragmented, ip, ported, tcp, udp};
    use super::*;

    const SYN: u8 = 0x02;
    const ACK: u8 = 0x10;
    const ME: &str = "100.64.0.1";
    const PEER: &str = "100.64.0.2";
    const PASS: Verdict = Verdict::Pass;

    fn net(text: &str) -> Prefix {
        text.parse().unwrap()
    }

    fn rule(source: &str, target: &str, first: u16, last: u16) -> Rule {
        Rule {
            protocols: DEFAULT_PROTOCOLS.to_vec(),
            sources: vec![net(source)],
            targets: vec![Target {
                net: net(target),
                first,
                last,
            }],
        }
    }

    fn open() -> Rule {
        rule("100.64.0.2/32", "0.0.0.0/0", 0, u16::MAX)
    }

    fn own() -> Own {
        Own {
            addrs: vec![ME.parse().unwrap(), "fd7a::1".parse().unwrap()],
            local: vec![net("100.64.0.1/32"), net("fd7a::1/128")],
        }
    }

    fn filter(rules: &[Rule]) -> Filter {
        let mut filter = Filter::new();
        filter.install(&own(), rules);
        filter
    }

    fn dropped(verdict: Verdict) -> bool {
        matches!(verdict, Verdict::Drop(_))
    }

    fn icmp(src: &str, dst: &str, protocol: u8, kind: u8, code: u8) -> Vec<u8> {
        ip(src, dst, protocol, &[kind, code, 0, 0, 0, 0, 0, 0])
    }

    #[test]
    fn a_reply_to_our_datagram_passes_without_a_rule() {
        let mut filter = filter(&[]);
        let reply = udp("100.64.0.2:53", "100.64.0.1:5000");
        assert!(dropped(filter.inbound(&reply, false)));
        let query = udp("100.64.0.1:5000", "100.64.0.2:53");
        assert_eq!(filter.outbound(&query, false), PASS);
        assert_eq!(filter.inbound(&reply, false), PASS);
        let other = udp("100.64.0.2:54", "100.64.0.1:5000");
        assert!(dropped(filter.inbound(&other, false)));
    }

    #[test]
    fn tcp_needs_a_rule_to_open_a_connection_and_none_to_continue_one() {
        let mut filter = filter(&[rule("100.64.0.0/10", "100.64.0.1/32", 80, 80)]);
        let to = |port: u16, flags| tcp("100.64.0.2:40000", &format!("100.64.0.1:{port}"), flags);
        assert_eq!(filter.inbound(&to(80, SYN), false), PASS);
        assert!(dropped(filter.inbound(&to(81, SYN), false)));
        assert_eq!(filter.inbound(&to(81, SYN | ACK), false), PASS);
        assert_eq!(filter.inbound(&to(81, ACK), false), PASS);
    }

    #[test]
    fn a_destination_that_is_not_ours_is_refused_even_when_a_rule_covers_it() {
        let mut filter = filter(&[open()]);
        for (dst, passes) in [("100.64.0.1:80", true), ("100.64.0.9:80", false)] {
            let syn = tcp("100.64.0.2:40000", dst, SYN);
            assert_eq!(filter.inbound(&syn, false) == PASS, passes);
            let ack = tcp("100.64.0.2:40000", dst, ACK);
            assert_eq!(filter.inbound(&ack, false) == PASS, passes);
        }
    }

    #[test]
    fn multicast_and_link_local_destinations_are_refused() {
        let own = Own {
            addrs: Vec::new(),
            local: vec![net("0.0.0.0/0")],
        };
        let mut filter = Filter::new();
        filter.install(&own, &[open()]);
        for (dst, passes) in [
            ("224.0.0.251:53", false),
            ("169.254.1.1:53", false),
            ("169.254.169.254:53", true),
        ] {
            let packet = udp("100.64.0.2:5000", dst);
            assert_eq!(filter.inbound(&packet, false) == PASS, passes);
            assert_eq!(filter.outbound(&packet, false) == PASS, passes);
        }
    }

    #[test]
    fn an_echo_request_passes_to_a_host_with_any_port_open() {
        let mut filter = filter(&[rule("100.64.0.2/32", "100.64.0.1/32", 22, 22)]);
        assert_eq!(filter.inbound(&icmp(PEER, ME, ICMPV4, 8, 0), false), PASS);
        let stranger = icmp("100.64.0.3", ME, ICMPV4, 8, 0);
        assert!(dropped(filter.inbound(&stranger, false)));
    }

    #[test]
    fn echo_replies_and_errors_need_no_rule() {
        let mut filter = filter(&[]);
        for (kind, passes) in [(0, true), (3, true), (11, true), (8, false)] {
            let packet = icmp(PEER, ME, ICMPV4, kind, 0);
            assert_eq!(filter.inbound(&packet, false) == PASS, passes);
        }
        for (kind, passes) in [(129, true), (2, true), (128, false)] {
            let packet = icmp("fd7a::2", "fd7a::1", ICMPV6, kind, 0);
            assert_eq!(filter.inbound(&packet, false) == PASS, passes);
        }
    }

    #[test]
    fn a_protocol_without_ports_passes_only_by_a_rule_for_all_ports() {
        let gre = ip(PEER, ME, 47, &[0; 4]);
        for (last, passes) in [(u16::MAX, true), (u16::MAX - 1, false)] {
            let mut rule = rule("100.64.0.2/32", "100.64.0.1/32", 0, last);
            rule.protocols = vec![47];
            assert_eq!(filter(&[rule]).inbound(&gre, false) == PASS, passes);
        }
        assert!(dropped(filter(&[open()]).inbound(&gre, false)));
    }

    #[test]
    fn only_a_later_fragment_clear_of_the_transport_header_passes() {
        let mut filter = filter(&[]);
        let later = |offset| fragmented(ip(PEER, ME, UDP, &[0; 8]), offset, false);
        assert!(dropped(filter.inbound(&later(1), false)));
        assert!(dropped(filter.inbound(&later(9), false)));
        assert_eq!(filter.inbound(&later(10), false), PASS);
    }

    #[test]
    fn a_jailed_peer_opens_nothing_though_the_rules_would_let_it() {
        let mut filter = filter(&[open()]);
        for packet in [
            tcp("100.64.0.2:40000", "100.64.0.1:80", SYN),
            udp("100.64.0.2:40000", "100.64.0.1:80"),
            icmp(PEER, ME, ICMPV4, 8, 0),
        ] {
            assert_eq!(filter.inbound(&packet, false), PASS);
            assert!(dropped(filter.inbound(&packet, true)));
        }
    }

    #[test]
    fn jailed_and_other_peers_have_their_own_flows() {
        let mut filter = filter(&[]);
        let query = udp("100.64.0.1:5000", "100.64.0.2:53");
        let reply = udp("100.64.0.2:53", "100.64.0.1:5000");
        assert_eq!(filter.outbound(&query, false), PASS);
        assert!(dropped(filter.inbound(&reply, true)));
        assert_eq!(filter.outbound(&query, true), PASS);
        assert_eq!(filter.inbound(&reply, true), PASS);
    }

    #[test]
    fn a_new_connection_to_the_peer_api_passes() {
        let mut own = own();
        own.local.push(net("100.100.0.7/32"));
        let mut filter = Filter::new();
        filter.install(&own, &[]);
        let syn = |dst: &str, port| tcp("100.64.0.2:50000", &format!("{dst}:{port}"), SYN);
        for jailed in [false, true] {
            assert_eq!(
                filter.inbound(&syn("100.64.0.1", PEERAPI_PORT), jailed),
                PASS
            );
        }
        assert!(dropped(filter.inbound(&syn("100.64.0.1", 40000), false)));
        assert!(dropped(
            filter.inbound(&syn("100.100.0.7", PEERAPI_PORT), false)
        ));
        let v6 = tcp("[fd7a::2]:50000", &format!("[fd7a::1]:{PEERAPI_PORT}"), SYN);
        assert_eq!(filter.inbound(&v6, false), PASS);
        own.addrs.pop();
        filter.install(&own, &[]);
        assert!(dropped(filter.inbound(&v6, false)));
        let served = |addr: &str| filter.serves_peer_api(addr.parse().unwrap());
        assert!(served("100.100.0.7") && !served("fd7a::1"));
    }

    #[test]
    fn tsmp_is_for_the_node_inbound_and_refused_from_an_application() {
        let mut filter = filter(&[]);
        let tsmp = ip(PEER, ME, TSMP, &[b'p'; 9]);
        assert_eq!(filter.inbound(&tsmp, false), Verdict::Control);
        assert_eq!(filter.inbound(&tsmp, true), Verdict::Control);
        assert!(dropped(filter.outbound(&tsmp, false)));
    }

    #[test]
    fn installing_keeps_flows_and_clearing_forgets_them() {
        let query = udp("100.64.0.1:5000", "100.64.0.2:53");
        let reply = udp("100.64.0.2:53", "100.64.0.1:5000");
        let mut filter = Filter::new();
        assert!(dropped(filter.inbound(&reply, false)));
        filter.install(&own(), &[]);
        filter.outbound(&query, false);
        filter.install(&own(), &[]);
        assert_eq!(filter.inbound(&reply, false), PASS);
        filter.clear();
        assert!(dropped(filter.inbound(&reply, false)));
        filter.install(&own(), &[]);
        assert!(dropped(filter.inbound(&reply, false)));
    }

    #[test]
    fn the_least_recently_used_flow_is_forgotten_first() {
        let mut filter = filter(&[]);
        let query = |port: usize| udp(&format!("{ME}:{port}"), "100.64.0.2:53");
        let reply = |port: usize| udp("100.64.0.2:53", &format!("{ME}:{port}"));
        for port in 1..=FLOW_CAPACITY {
            filter.outbound(&query(port), false);
        }
        assert_eq!(filter.inbound(&reply(1), false), PASS);
        filter.outbound(&query(FLOW_CAPACITY + 1), false);
        assert!(dropped(filter.inbound(&reply(2), false)));
        for port in [1, 3, FLOW_CAPACITY, FLOW_CAPACITY + 1] {
            assert_eq!(filter.inbound(&reply(port), false), PASS);
        }
        for port in FLOW_CAPACITY + 2..=3 * FLOW_CAPACITY {
            filter.outbound(&query(port), false);
        }
        assert!(dropped(filter.inbound(&reply(1), false)));
        for port in 2 * FLOW_CAPACITY + 1..=3 * FLOW_CAPACITY {
            assert_eq!(filter.inbound(&reply(port), false), PASS);
        }
    }

    #[test]
    fn random_bytes_never_panic() {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut filter = filter(&[open()]);
        let valid = [
            ported("100.64.0.2:1", "100.64.0.1:2", SCTP, 12),
            tcp("[fd7a::2]:1", "[fd7a::1]:2", SYN),
            ip("fd7a::2", "fd7a::1", 44, &[UDP; 24]),
        ];
        for round in 0..30_000 {
            let mut packet = if round % 2 == 0 {
                valid[round / 2 % valid.len()].clone()
            } else {
                (0..next() % 80).map(|_| next() as u8).collect()
            };
            for _ in 0..next() % 4 {
                let at = next() as usize % packet.len().max(1);
                if let Some(byte) = packet.get_mut(at) {
                    *byte = next() as u8;
                }
            }
            packet.truncate(next() as usize % 96);
            let jailed = round % 3 == 0;
            filter.outbound(&packet, jailed);
            filter.inbound(&packet, jailed);
        }
    }
}
