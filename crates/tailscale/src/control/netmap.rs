//! From the control server's description to the network this node may use, and to its digest.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize as _;
use serde_json::{Value, json};
use time::OffsetDateTime;
use ts_keys::{NodeKeyPair, NodePublicKey};

use super::map::Tailnet;
use super::rules::{self, magic_suffix, single_addrs};
use crate::digest::{Digest, DigestDns, DigestPeer, DigestRecord};
use crate::types::{
    BackendState, DnsPlan, LocalReport, Netmap, NodeConfig, NodeId, Own, Peer, RegionId, Transport,
};
use crate::wire::Prefix;
use crate::wire::dns::DnsConfig;
use crate::wire::node::Node;

/// A clock set before this expires no key.
const EXPIRY_EPOCH: i64 = 1_673_373_066;
const SERVICE_HOST: &str = "service-host";
const SUGGEST_EXIT: &str = "suggest-exit-node";
const OWN_REACHABILITY: &str = "client-side-reachability";
const ROUTE_CHECK: &str = "client-side-reachability-routecheck";
const SILENT_DISCO: &str = "silent-disco";
const ONLY_TCP_443: &str = "only-tcp-443";
const TAILNET_NAME: &str = "tailnet-display-name";
const NO_UPNP: &str = "debug-disable-upnp";

pub(crate) struct Built {
    pub(crate) map: Netmap,
    /// When the next key expires, this node's or a peer's, by the server's clock: build again
    /// then.
    pub(crate) due: Option<OffsetDateTime>,
    /// What the user should know: an exit node that does not exist, a rule set refused.
    pub(crate) complaint: Option<String>,
    /// For [`digest`], which shows every peer Lock admits.
    refused: BTreeSet<i64>,
    expired: BTreeSet<i64>,
    accept_routes: bool,
    exit_wanted: bool,
    /// An exit node is still to be chosen, once a check of the relays finds the nearest.
    pub(crate) unmeasured: bool,
}

/// What the choice of an exit node goes by besides the network map.
pub(crate) struct LastExit<'a> {
    /// In use so far.
    pub(crate) node: Option<NodeId>,
    pub(crate) report: &'a LocalReport,
}

#[derive(Debug, thiserror::Error)]
enum ExitProblem {
    #[error("exit node {0:?} is not in the tailnet")]
    Unknown(String),
    #[error("exit node {0:?} names more than one node")]
    Ambiguous(String),
    #[error("exit node {0:?} offers no exit")]
    NotOffered(String),
    #[error("there is no exit node to choose")]
    NoneToChoose,
    #[error("the relays are being timed to choose an exit node")]
    Unmeasured,
}

/// `refused` are the peers Tailnet Lock turned away. A `map.exit` of `None` while the profile asks
/// for one means that whatever was to leave through it is refused.
pub(crate) fn build(
    tailnet: &Tailnet,
    config: &NodeConfig,
    key: &NodeKeyPair,
    refused: &BTreeSet<i64>,
    exit: &LastExit<'_>,
    now: OffsetDateTime,
) -> Built {
    let at = server_time(tailnet, now);
    let admitted: Vec<(i64, &Node)> = tailnet
        .peers
        .iter()
        .filter(|&(id, _)| !refused.contains(id))
        .map(|(&id, node)| (id, node))
        .collect();
    let expired_peers: BTreeSet<i64> = admitted
        .iter()
        .filter(|(_, node)| expired(node, at))
        .map(|&(id, _)| id)
        .collect();
    let live: Vec<&Node> = admitted
        .iter()
        .filter(|(id, node)| !expired_peers.contains(id) && node.key.is_some())
        .map(|&(_, node)| node)
        .collect();

    let wanted = !config.exit_node.is_empty();
    let (chosen, exit_problem) = match choose_exit(&tailnet.own, &config.exit_node, &live, exit) {
        Ok(chosen) => (chosen, None),
        Err(problem) => (None, Some(problem)),
    };

    let unsigned: Vec<Prefix> = admitted
        .iter()
        .filter(|(_, node)| node.unsigned_peer_api_only)
        .flat_map(|(_, node)| node.allowed_ips.iter().flatten().copied())
        .collect();
    let capable = |name: &str| -> Vec<Prefix> {
        std::iter::once(&tailnet.own)
            .chain(live.iter().copied())
            .filter(|node| !node.unsigned_peer_api_only && !name.is_empty())
            .filter(|node| node.cap_map.contains_key(name))
            .flat_map(single_addrs)
            .map(rules::host)
            .collect()
    };
    let (filter, refusal) = match rules::packet_filter(&tailnet.filters, &unsigned, capable) {
        Ok(filter) => (filter, None),
        Err(refusal) => (Vec::new(), Some(refusal)),
    };

    let dns = if expired(&tailnet.own, at) {
        DnsPlan::default()
    } else {
        rules::dns_plan(&tailnet.own, &live, &tailnet.dns, chosen)
    };
    let peers = live.iter().filter_map(|&node| {
        let exit = chosen.is_some_and(|chosen| chosen.id == node.id);
        let key = node.key?;
        let mut peer = peer(node, key, config.accept_routes, exit);
        let untagged = node.tags.is_empty() && tailnet.own.tags.is_empty();
        peer.owner = untagged && node.user == tailnet.own.user;
        Some(peer)
    });
    let unmeasured = is_auto(&config.exit_node) && !exit.report.has_nearest();
    let complaints: Vec<String> = exit_problem
        .filter(|_| !unmeasured)
        .map(|problem| problem.to_string())
        .into_iter()
        .chain(refusal.map(|refusal| refusal.to_string()))
        .collect();
    let map = Netmap {
        key: key.clone(),
        own: own(&tailnet.own),
        peers: peers.collect(),
        exit: chosen.map(|node| NodeId(node.id)),
        rules: filter,
        dns: Arc::new(dns),
        withheld: tailnet.dns.exit_node_filtered_set.clone(),
        relays: Arc::new(rules::relay_map(&tailnet.relays)),
        silent: tailnet.own.cap_map.contains_key(SILENT_DISCO),
        transport: if tailnet.own.cap_map.contains_key(ONLY_TCP_443) {
            Transport::RelayOnly
        } else if tailnet.own.cap_map.contains_key(NO_UPNP) {
            Transport::WithoutUpnp
        } else {
            Transport::Any
        },
    };
    Built {
        map,
        due: std::iter::once(&tailnet.own)
            .chain(admitted.iter().map(|&(_, node)| node))
            .filter(|node| !node.expired)
            .filter_map(|node| node.key_expiry)
            .filter(|&expiry| expiry > at)
            .min(),
        complaint: (!complaints.is_empty()).then(|| complaints.join("; ")),
        refused: refused.clone(),
        expired: expired_peers,
        accept_routes: config.accept_routes,
        exit_wanted: wanted,
        unmeasured,
    }
}

pub(crate) fn own_expired(tailnet: &Tailnet, now: OffsetDateTime) -> bool {
    expired(&tailnet.own, server_time(tailnet, now))
}

fn server_time(tailnet: &Tailnet, now: OffsetDateTime) -> OffsetDateTime {
    now.checked_add(tailnet.clock_ahead).unwrap_or(now)
}

fn expired(node: &Node, at: OffsetDateTime) -> bool {
    let past = || node.key_expiry.is_some_and(|expiry| expiry <= at);
    node.expired || (at.unix_timestamp() >= EXPIRY_EPOCH && past())
}

/// `ipn.NetworkProfile`, by which Go's list of accounts tells one tailnet from another.
pub(super) fn network_profile(tailnet: &Tailnet) -> Value {
    let own = &tailnet.own;
    let names = own.cap_map.get(TAILNET_NAME);
    let name = names.and_then(|names| names.first()?.as_str());
    json!({
        "MagicDNSName": magic_suffix(&own.name),
        "DomainName": tailnet.domain,
        "DisplayName": name.unwrap_or_default(),
    })
}

fn own(node: &Node) -> Own {
    let services = node.cap_map.get(SERVICE_HOST).into_iter().flatten();
    let services = services
        .filter_map(|value| BTreeMap::<String, Vec<IpAddr>>::deserialize(value).ok())
        .flat_map(|hosted| hosted.into_values().flatten())
        .map(rules::host);
    Own {
        addrs: single_addrs(node).collect(),
        local: node.addresses.iter().copied().chain(services).collect(),
    }
}

/// An address Tailscale assigns: the CGNAT range less the one `ChromeOS` uses, or its ULA.
fn is_tailscale(addr: IpAddr) -> bool {
    match addr.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            a == 100 && (64..128).contains(&b) && !(b == 115 && (92..94).contains(&c))
        }
        IpAddr::V6(v6) => matches!(v6.segments(), [0xfd7a, 0x115c, 0xa1e0, ..]),
    }
}

/// `net` unmapped, or `None` if it has bits set past its length.
fn normal(net: Prefix) -> Option<Prefix> {
    let addr = net.addr.to_canonical();
    if addr.is_ipv4() && net.bits > 32 {
        return None;
    }
    let net = Prefix {
        addr,
        bits: net.bits,
    };
    (net == net.masked()).then_some(net)
}

fn peer(node: &Node, key: NodePublicKey, accept_routes: bool, exit: bool) -> Peer {
    let mut addrs = Vec::new();
    let mut routes = Vec::new();
    for &net in node.allowed_ips.iter().flatten() {
        let its_own =
            (net.is_single_ip() && is_tailscale(net.addr)) || node.addresses.contains(&net);
        let Some(net) = normal(net) else {
            continue;
        };
        if its_own {
            addrs.push(net);
        } else if (net.bits == 0 && exit) || (net.bits != 0 && accept_routes) {
            routes.push(net);
        }
    }
    let region = u16::try_from(node.home_derp).ok();
    Peer {
        id: NodeId(node.id),
        stable_id: node.stable_id.as_str().into(),
        key,
        disco: node.disco_key,
        addrs,
        routes,
        endpoints: node.endpoints.clone(),
        home_relay: region.filter(|&region| region != 0),
        masquerade_v4: match node.self_node_v4_masq_addr_for_this_peer {
            Some(IpAddr::V4(addr)) => Some(addr),
            _ => None,
        },
        masquerade_v6: match node.self_node_v6_masq_addr_for_this_peer {
            Some(IpAddr::V6(addr)) => Some(addr),
            _ => None,
        },
        jailed: node.is_jailed,
        wireguard_only: node.is_wireguard_only,
        owner: false,
    }
}

fn offers_exit(node: &Node) -> bool {
    let has = |v4: bool| {
        node.allowed_ips
            .iter()
            .flatten()
            .any(|net| net.bits == 0 && net.addr.is_unspecified() && net.addr.is_ipv4() == v4)
    };
    has(true) && has(false)
}

/// The exit node `text` asks for among `live`. One found earlier is kept while it is there.
fn choose_exit<'a>(
    own: &Node,
    text: &str,
    live: &[&'a Node],
    last: &LastExit<'_>,
) -> Result<Option<&'a Node>, ExitProblem> {
    if text.is_empty() {
        return Ok(None);
    }
    let kept = last
        .node
        .and_then(|NodeId(id)| live.iter().copied().find(|node| node.id == id));
    if is_auto(text) {
        let kept = kept.filter(|node| offers_exit(node));
        return suggest(own, live, kept, last.report).map(Some);
    }
    let node = match kept {
        Some(node) => node,
        None => find_exit(own, text, live)?,
    };
    if offers_exit(node) {
        Ok(Some(node))
    } else {
        Err(ExitProblem::NotOffered(text.to_owned()))
    }
}

fn is_auto(text: &str) -> bool {
    let expression = text.strip_prefix("auto:");
    expression.is_some_and(|expression| !expression.is_empty())
}

/// `kept` while it is good, or the nearest relay is not known. Else of the good nodes the one whose
/// home relay is nearest, one without a home relay last, or `kept`. Good is a node that is suggested
/// and online, whose word for that is the server's unless it told this node not to go by it.
fn suggest<'a>(
    own: &Node,
    live: &[&'a Node],
    kept: Option<&'a Node>,
    report: &LocalReport,
) -> Result<&'a Node, ExitProblem> {
    let any_state =
        own.cap_map.contains_key(OWN_REACHABILITY) && !own.cap_map.contains_key(ROUTE_CHECK);
    let good = |node: &Node| {
        (any_state || node.online == Some(true))
            && node.cap_map.contains_key(SUGGEST_EXIT)
            && offers_exit(node)
    };
    if let Some(kept) = kept.filter(|node| good(node)) {
        return Ok(kept);
    }
    // Not `home_relay`, which without an answer is any of them.
    if !report.has_nearest() {
        return kept.ok_or(ExitProblem::Unmeasured);
    }
    let latency = |node: &Node| {
        let home = RegionId::try_from(node.home_derp).ok();
        let took = home.and_then(|home| report.recent_latency.get(&home));
        took.copied().unwrap_or(Duration::MAX)
    };
    let candidates = live.iter().copied().filter(|node| good(node));
    let nearest = |node: &&Node| (node.home_derp == 0, latency(node), node.id);
    let chosen = candidates.min_by_key(nearest).or(kept);
    chosen.ok_or(ExitProblem::NoneToChoose)
}

/// By an address of the node, its stable ID, or its name with or without the tailnet's domain.
fn find_exit<'a>(own: &Node, text: &str, live: &[&'a Node]) -> Result<&'a Node, ExitProblem> {
    let unknown = || ExitProblem::Unknown(text.to_owned());
    let mut nodes = live.iter().copied();
    if let Ok(ip) = text.parse::<IpAddr>() {
        let found = nodes.find(|node| single_addrs(node).any(|addr| addr == ip));
        return found.ok_or_else(unknown);
    }
    if let Some(node) = nodes.find(|node| node.stable_id == text) {
        return Ok(node);
    }
    let suffix = magic_suffix(&own.name);
    let mut named = live
        .iter()
        .copied()
        .filter(|node| is_named(&node.name, suffix, text));
    match (named.next(), named.next()) {
        (Some(node), None) => Ok(node),
        (None, _) => Err(unknown()),
        _ => Err(ExitProblem::Ambiguous(text.to_owned())),
    }
}

fn is_named(fqdn: &str, suffix: &str, text: &str) -> bool {
    let full = fqdn.strip_suffix('.').unwrap_or(fqdn);
    let below = full.strip_suffix(suffix);
    let base = below
        .and_then(|rest| rest.strip_suffix('.'))
        .unwrap_or(full);
    let same = |name: &str| !name.is_empty() && text.eq_ignore_ascii_case(name);
    // A node shared in from another tailnet also goes by its first label.
    same(base)
        || same(fqdn)
        || same(full)
        || (base == full && full.split_once('.').is_some_and(|(host, _)| same(host)))
}

/// Without `built` the node has no network to show.
pub(crate) fn digest(tailnet: &Tailnet, built: Option<&Built>, state: BackendState) -> Digest {
    let Some(built) = built else {
        return Digest::of_state(state);
    };
    let own = single_addrs(&tailnet.own).next().map(|_| {
        let mut own = peer_digest(&tailnet.own, tailnet.own.expired, false);
        own.online = state == BackendState::Running;
        own
    });
    let admitted = tailnet.peers.iter();
    let mut peers: Vec<DigestPeer> = admitted
        .filter(|&(id, _)| !built.refused.contains(id))
        .map(|(id, node)| peer_digest(node, built.expired.contains(id), built.accept_routes))
        .collect();
    peers.sort_by(|a, b| a.id.cmp(&b.id));
    let exit = built.map.exit;
    let exit = built.map.peers.iter().find(|peer| Some(peer.id) == exit);
    let dns = digest_dns(&tailnet.dns, &built.map.dns, own.iter().chain(&peers));
    Digest {
        state,
        tailnet: tailnet.domain.clone(),
        exit_node: exit.map_or_else(String::new, |peer| peer.stable_id.to_string()),
        exit_wanted: built.exit_wanted,
        own,
        peers,
        dns,
    }
}

fn peer_digest(node: &Node, expired: bool, accept_routes: bool) -> DigestPeer {
    let second = |at: OffsetDateTime| at.replace_nanosecond(0).unwrap_or(at);
    let half = time::Duration::milliseconds(500);
    let mut peer = DigestPeer {
        id: node.stable_id.clone(),
        name: node.hostinfo.hostname.clone(),
        dns_name: node.name.strip_suffix('.').unwrap_or(&node.name).to_owned(),
        addrs: single_addrs(node).filter(|&a| is_tailscale(a)).collect(),
        os: node.hostinfo.os.clone(),
        online: node.online == Some(true),
        exit_option: offers_exit(node),
        last_seen: node.last_seen.map(second),
        key_expiry: node
            .key_expiry
            .map(|at| second(at.checked_add(half).unwrap_or(at))),
        hosted_addrs: Vec::new(),
        routes: Vec::new(),
    };
    if expired {
        return peer;
    }
    let allowed = node.allowed_ips.iter().flatten();
    peer.hosted_addrs = allowed
        .filter(|net| net.is_single_ip() && is_tailscale(net.addr))
        .map(|net| net.addr)
        .filter(|addr| !peer.addrs.contains(addr))
        .collect();
    peer.hosted_addrs.sort();
    if accept_routes {
        peer.routes = node
            .primary_routes
            .iter()
            .filter(|net| net.bits > 0 && !(net.is_single_ip() && is_tailscale(net.addr)))
            .map(|net| net.masked().to_string())
            .collect();
        peer.routes.sort();
    }
    peer
}

/// An empty plan, as for a node whose key has expired, shows nothing.
fn digest_dns<'a>(
    config: &DnsConfig,
    plan: &DnsPlan,
    nodes: impl Iterator<Item = &'a DigestPeer>,
) -> DigestDns {
    if *plan == DnsPlan::default() {
        return DigestDns::default();
    }
    let nodes: BTreeSet<String> = nodes
        .map(|node| node.dns_name.to_ascii_lowercase())
        .collect();
    let suffixes = |local: bool| {
        let routes = plan.routes.iter();
        let mut names: Vec<String> = routes
            .filter(|(name, servers)| !name.is_empty() && servers.is_empty() == local)
            .map(|(name, _)| name.clone())
            .collect();
        names.sort();
        names
    };
    let mut extra: Vec<DigestRecord> = rules::extra_records(config)
        .filter(|(name, _)| !name.is_empty() && !nodes.contains(&name.to_ascii_lowercase()))
        .map(|(name, addr)| DigestRecord {
            name: name.to_owned(),
            kind: if addr.is_ipv4() { "A" } else { "AAAA" }.to_owned(),
            value: addr.to_string(),
        })
        .collect();
    extra.sort_by(|a, b| (&a.name, &a.value, &a.kind).cmp(&(&b.name, &b.value, &b.kind)));
    DigestDns {
        search: plan.search.clone(),
        local: suffixes(true),
        forward: suffixes(false),
        extra,
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use concord_platform::HomeDir;
    use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
    use hickory_proto::rr::{Name, RecordType};
    use serde_json::{Value, json};

    use super::*;
    use crate::dns::{Question, address, resolve};
    use crate::testing::TestEnv;
    use crate::types::{Env as _, Secret};

    const NOW: i64 = 1_800_000_000;

    fn now() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(NOW).unwrap()
    }

    /// Peer `id` at 100.64.0.`id`, with `extra` merged into its wire form.
    fn node(id: u8, extra: Value) -> Node {
        let mut wire = json!({
            "ID": id, "StableID": format!("n{id}"), "Name": format!("host{id}.t.ts.net."),
            "Key": format!("nodekey:{}", format!("{id:02x}").repeat(32)),
            "Addresses": [format!("100.64.0.{id}/32")], "HomeDERP": 1, "Online": true,
        });
        let Value::Object(extra) = extra else {
            panic!("not an object");
        };
        wire.as_object_mut().unwrap().extend(extra);
        let mut node: Node = serde_json::from_value(wire).unwrap();
        node.upgrade();
        node
    }

    fn exit(id: u8, extra: Value) -> Node {
        let mut node = node(id, extra);
        let all = ["0.0.0.0/0", "::/0"].map(|net| net.parse::<Prefix>().unwrap());
        node.allowed_ips.as_mut().unwrap().extend(all);
        node
    }

    fn tailnet(peers: Vec<Node>) -> Tailnet {
        Tailnet {
            own: node(100, json!({})),
            peers: peers.into_iter().map(|node| (node.id, node)).collect(),
            ..Tailnet::default()
        }
    }

    fn config(accept_routes: bool, exit_node: &str) -> NodeConfig {
        NodeConfig {
            hostname: String::new(),
            auth_key: Secret::default(),
            control_url: String::new(),
            home: Arc::new(HomeDir::new(std::env::temp_dir())),
            state_dir: PathBuf::new(),
            ephemeral: false,
            accept_routes,
            exit_node: exit_node.into(),
            exit_node_allow_lan_access: false,
        }
    }

    fn built(tailnet: &Tailnet, config: &NodeConfig, present: Option<i64>) -> Built {
        let report = LocalReport {
            nearest_relay: Some(1),
            ..LocalReport::default()
        };
        built_with(tailnet, config, present, &report)
    }

    fn built_with(
        tailnet: &Tailnet,
        config: &NodeConfig,
        present: Option<i64>,
        report: &LocalReport,
    ) -> Built {
        let (key, none) = (NodeKeyPair::random(), BTreeSet::new());
        let last = LastExit {
            node: present.map(NodeId),
            report,
        };
        build(tailnet, config, &key, &none, &last, now())
    }

    fn texts(nets: &[Prefix]) -> Vec<String> {
        nets.iter().map(Prefix::to_string).collect()
    }

    #[test]
    fn an_expired_peer_is_shown_but_has_no_key_address_or_route() {
        let tailnet = tailnet(vec![
            node(1, json!({"KeyExpiry": "2027-01-15T07:59:59Z"})),
            node(2, json!({"KeyExpiry": "2027-01-15T09:00:00Z"})),
        ]);
        let config = config(true, "");
        let built = built(&tailnet, &config, None);
        assert_eq!(built.map.peers.len(), 1);
        assert_eq!(built.map.peers[0].id, NodeId(2));
        assert_eq!(built.due.unwrap().unix_timestamp(), NOW + 3600);
        assert!(!built.map.dns.hosts.contains_key("host1.t.ts.net"));
        let shown = digest(&tailnet, Some(&built), BackendState::Running);
        assert_eq!(shown.peers.len(), 2);
        assert!(!own_expired(&tailnet, now()));
    }

    #[test]
    fn without_accept_routes_only_its_own_and_hosted_addresses_stay() {
        let allowed = json!([
            "100.64.0.1/32",
            "100.100.1.1/32",
            "10.0.0.0/8",
            "10.0.0.1/8"
        ]);
        let tailnet = tailnet(vec![node(
            1,
            json!({"AllowedIPs": allowed, "PrimaryRoutes": ["10.0.0.0/8"]}),
        )]);
        let off = built(&tailnet, &config(false, ""), None);
        assert_eq!(
            texts(&off.map.peers[0].addrs),
            ["100.64.0.1/32", "100.100.1.1/32"]
        );
        assert!(off.map.peers[0].routes.is_empty());
        let shown = digest(&tailnet, Some(&off), BackendState::Running);
        assert_eq!(shown.peers[0].hosted_addrs.len(), 1);
        assert!(shown.peers[0].routes.is_empty());

        let on = built(&tailnet, &config(true, ""), None);
        assert_eq!(texts(&on.map.peers[0].routes), ["10.0.0.0/8"]);
    }

    #[test]
    fn default_routes_are_the_chosen_exit_nodes_alone() {
        let tailnet = tailnet(vec![exit(1, json!({})), exit(2, json!({}))]);
        for text in [
            "100.64.0.2",
            "n2",
            "HOST2",
            "host2.t.ts.net",
            "host2.t.ts.net.",
        ] {
            let built = built(&tailnet, &config(false, text), None);
            assert_eq!(built.map.exit, Some(NodeId(2)), "{text}");
            assert!(built.map.peers[0].routes.is_empty());
            assert_eq!(built.map.peers[1].routes.len(), 2);
        }
        let kept = built(&tailnet, &config(false, "host2"), Some(1));
        assert_eq!(kept.map.exit, Some(NodeId(1)));
    }

    #[test]
    fn a_missing_exit_node_is_none_and_said_so() {
        let tailnet = tailnet(vec![node(1, json!({}))]);
        for text in ["host9", "100.64.0.9", "host1", "auto:any"] {
            let config = config(false, text);
            let built = built(&tailnet, &config, None);
            assert_eq!(built.map.exit, None, "{text}");
            assert!(built.complaint.is_some());
            let shown = digest(&tailnet, Some(&built), BackendState::Running);
            assert!(shown.exit_wanted && shown.exit_node.is_empty());
        }
    }

    #[test]
    fn auto_keeps_the_exit_node_in_use_while_it_is_online() {
        let suggested = json!({"CapMap": {"suggest-exit-node": null}});
        let mut tailnet = tailnet(vec![exit(1, suggested.clone()), exit(2, suggested)]);
        let auto = config(false, "auto:any");
        assert_eq!(built(&tailnet, &auto, None).map.exit, Some(NodeId(1)));
        assert_eq!(built(&tailnet, &auto, Some(2)).map.exit, Some(NodeId(2)));
        tailnet.peers.get_mut(&2).unwrap().online = Some(false);
        assert_eq!(built(&tailnet, &auto, Some(2)).map.exit, Some(NodeId(1)));
        tailnet.peers.get_mut(&1).unwrap().online = Some(false);
        assert_eq!(built(&tailnet, &auto, Some(2)).map.exit, Some(NodeId(2)));
    }

    #[test]
    fn auto_waits_for_the_relays_and_takes_the_nearest_exit_node() {
        let at = |home: u16| json!({"HomeDERP": home, "CapMap": {"suggest-exit-node": null}});
        let tailnet = tailnet(vec![exit(1, at(1)), exit(2, at(2)), exit(3, at(0))]);
        let auto = config(false, "auto:any");
        let mut alone = tailnet.clone();
        alone.peers.retain(|&id, _| id == 3);
        let mut offline = tailnet.clone();
        offline.peers.get_mut(&1).unwrap().online = Some(false);
        // A check that found no relay leaves a home that was picked for want of a better one.
        let mut report = LocalReport {
            home_relay: Some(1),
            udp: Some(false),
            ..LocalReport::default()
        };
        for (tailnet, last, exit) in [
            (&tailnet, None, None),
            (&alone, None, None),
            (&offline, Some(1), Some(NodeId(1))),
        ] {
            let waiting = built_with(tailnet, &auto, last, &report);
            assert!(waiting.unmeasured);
            assert_eq!((waiting.map.exit, waiting.complaint), (exit, None));
        }
        let named = built_with(&tailnet, &config(false, "host3"), None, &report);
        assert_eq!(named.map.exit, Some(NodeId(3)));
        assert!(!named.unmeasured);

        report.nearest_relay = Some(1);
        let took = [(1, 90), (2, 20)];
        report.recent_latency = took
            .map(|(region, ms)| (region, Duration::from_millis(ms)))
            .into();
        let chosen = built_with(&tailnet, &auto, None, &report);
        assert_eq!(chosen.map.exit, Some(NodeId(2)));
        assert!(!chosen.unmeasured);
        let kept = built_with(&tailnet, &auto, Some(1), &report);
        assert_eq!(kept.map.exit, Some(NodeId(1)));

        let only = built_with(&alone, &auto, None, &report);
        assert_eq!(only.map.exit, Some(NodeId(3)));
        let left = built_with(&offline, &auto, Some(1), &report);
        assert_eq!(left.map.exit, Some(NodeId(2)));
    }

    #[test]
    fn auto_goes_by_the_servers_word_unless_told_not_to() {
        let at = |home: u16| json!({"HomeDERP": home, "CapMap": {"suggest-exit-node": null}});
        let mut tailnet = tailnet(vec![exit(1, at(1)), exit(2, at(2))]);
        tailnet.peers.get_mut(&1).unwrap().online = Some(false);
        let took = [(1, 20), (2, 90)].map(|(region, ms)| (region, Duration::from_millis(ms)));
        let report = LocalReport {
            nearest_relay: Some(1),
            recent_latency: took.into(),
            ..LocalReport::default()
        };
        let auto = config(false, "auto:any");
        for (told, exit) in [
            (&[][..], 2),
            (&[OWN_REACHABILITY], 1),
            (&[OWN_REACHABILITY, ROUTE_CHECK], 2),
            (&[ROUTE_CHECK], 2),
        ] {
            let mut tailnet = tailnet.clone();
            let granted = told.iter().map(|&name| (name.into(), Vec::new()));
            tailnet.own.cap_map.extend(granted);
            for last in [None, Some(1)] {
                let built = built_with(&tailnet, &auto, last, &report);
                assert_eq!(built.map.exit, Some(NodeId(exit)), "{told:?} {last:?}");
            }
        }
    }

    #[test]
    fn capability_sources_become_addresses_and_unsigned_access_voids_all() {
        let mut tailnet = tailnet(vec![
            node(1, json!({"CapMap": {"cap/x": []}})),
            node(2, json!({})),
        ]);
        let rule = json!([{"SrcIPs": ["cap:cap/x"],
            "DstPorts": [{"IP": "*", "Ports": {"Last": 65535}}]}]);
        tailnet
            .filters
            .insert("base".into(), serde_json::from_value(rule).unwrap());
        let config = config(false, "");
        let rules = built(&tailnet, &config, None).map.rules;
        assert_eq!(texts(&rules[0].sources), ["100.64.0.1/32"]);

        let unsigned = node(3, json!({"UnsignedPeerAPIOnly": true}));
        tailnet.peers.insert(3, unsigned);
        assert!(!built(&tailnet, &config, None).map.rules.is_empty());
        let any = json!([{"SrcIPs": ["*"], "DstPorts": [{"IP": "*", "Ports": {}}]}]);
        tailnet
            .filters
            .insert("z".into(), serde_json::from_value(any).unwrap());
        let refused = built(&tailnet, &config, None);
        assert!(refused.map.rules.is_empty() && refused.complaint.is_some());
    }

    #[test]
    fn the_server_can_limit_the_transport() {
        for (capabilities, expected) in [
            (&[][..], Transport::Any),
            (&[NO_UPNP], Transport::WithoutUpnp),
            (&[NO_UPNP, ONLY_TCP_443], Transport::RelayOnly),
        ] {
            let mut tailnet = tailnet(Vec::new());
            let granted = capabilities.iter().map(|&name| (name.into(), Vec::new()));
            tailnet.own.cap_map.extend(granted);
            let map = built(&tailnet, &config(false, ""), None).map;
            assert_eq!(map.transport, expected);
        }
    }

    #[test]
    fn a_peer_lock_refuses_is_nowhere_and_services_are_local() {
        let mut tailnet = tailnet(vec![node(1, json!({})), node(2, json!({}))]);
        let hosted = json!({"svc:web": ["100.100.0.1"]});
        tailnet
            .own
            .cap_map
            .insert(SERVICE_HOST.into(), vec![hosted]);
        let config = config(false, "");
        let key = NodeKeyPair::random();
        let refused = BTreeSet::from([1]);
        let last = LastExit {
            node: None,
            report: &LocalReport::default(),
        };
        let built = build(&tailnet, &config, &key, &refused, &last, now());
        assert_eq!(built.map.peers.len(), 1);
        assert_eq!(
            texts(&built.map.own.local),
            ["100.64.0.100/32", "100.100.0.1/32"]
        );
        assert_eq!(built.map.own.addrs.len(), 1);
        let shown = digest(&tailnet, Some(&built), BackendState::Running);
        assert_eq!(shown.peers.len(), 1);
    }

    fn dns(config: Value) -> DnsConfig {
        serde_json::from_value(config).unwrap()
    }

    fn shown(tailnet: &Tailnet, config: &NodeConfig) -> Digest {
        let built = built(tailnet, config, None);
        digest(tailnet, Some(&built), BackendState::Running)
    }

    #[test]
    fn a_digest_lists_peers_by_stable_id_with_their_routes_and_the_tailnets_names() {
        const SEEN: &str = "2030-01-02T03:04:05Z";
        let router = exit(
            1,
            json!({
                "StableID": "b", "Name": "router.t.ts.net.",
                "Hostinfo": {"Hostname": "router", "OS": "linux"},
                "AllowedIPs": ["100.64.0.1/32", "10.1.0.0/16"],
                "PrimaryRoutes": ["10.1.0.0/16", "0.0.0.0/0", "::/0", "100.64.0.1/32"],
            }),
        );
        let phone = node(
            2,
            json!({
                "StableID": "a", "Name": "phone.t.ts.net.",
                "Hostinfo": {"Hostname": "phone", "OS": "android"},
                "Addresses": ["100.64.0.2/32", "fd7a:115c:a1e0::2/128"],
                "Online": false, "LastSeen": SEEN, "KeyExpiry": SEEN,
            }),
        );
        let mut tailnet = tailnet(vec![router, phone]);
        tailnet.own = node(
            100,
            json!({
                "StableID": "self", "Name": "laptop.t.ts.net.",
                "Hostinfo": {"Hostname": "laptop"},
            }),
        );
        tailnet.domain = "example.com".into();
        let mut network = json!({
            "MagicDNSName": "t.ts.net", "DomainName": "example.com", "DisplayName": "",
        });
        assert_eq!(network_profile(&tailnet), network);
        let named = (TAILNET_NAME.to_owned(), vec![json!("Example")]);
        tailnet.own.cap_map.extend([named]);
        network["DisplayName"] = json!("Example");
        assert_eq!(network_profile(&tailnet), network);
        tailnet.dns = dns(json!({
            "Proxied": true,
            "Domains": ["t.ts.net."],
            "Routes": {
                "corp.example.": [{"Addr": "10.1.0.53"}],
                "alpha.example.": [{"Addr": "10.1.0.54"}],
            },
            "ExtraRecords": [
                {"Name": "web.corp.example", "Value": "10.1.0.9"},
                {"Name": "phone.t.ts.net", "Value": "100.64.0.2"},
                {"Name": "db.corp.example", "Value": "10.1.0.8"},
            ],
        }));

        let shown = shown(&tailnet, &config(true, "b"));

        assert_eq!(shown.state, BackendState::Running);
        assert_eq!(shown.tailnet, "example.com");
        let own = shown.own.unwrap();
        assert_eq!(own.dns_name, "laptop.t.ts.net");
        assert_eq!(own.name, "laptop");
        assert_eq!(own.addrs, ["100.64.0.100".parse::<IpAddr>().unwrap()]);

        let ids: Vec<&str> = shown.peers.iter().map(|peer| peer.id.as_str()).collect();
        assert_eq!(ids, ["a", "b"]);
        let (phone, router) = (&shown.peers[0], &shown.peers[1]);
        assert!(!phone.online);
        assert_eq!(phone.os, "android");
        assert_eq!(phone.addrs.len(), 2);
        let seen = phone.last_seen.map(OffsetDateTime::unix_timestamp);
        assert_eq!(seen, Some(1_893_553_445));
        assert_eq!(phone.key_expiry, phone.last_seen);
        assert_eq!(router.routes, ["10.1.0.0/16"]);
        assert!(router.exit_option && !phone.exit_option);
        assert_eq!(shown.exit_node, "b");

        let local = &shown.dns.local;
        assert!(local.is_sorted(), "{local:?}");
        let named: Vec<&str> = local
            .iter()
            .map(String::as_str)
            .filter(|name| !name.ends_with(".arpa"))
            .collect();
        assert_eq!(named, ["t.ts.net"]);
        assert_eq!(shown.dns.forward, ["alpha.example", "corp.example"]);
        assert_eq!(shown.dns.search, ["t.ts.net"]);
        let extra: Vec<(&str, &str, &str)> = shown
            .dns
            .extra
            .iter()
            .map(|record| (&*record.name, &*record.kind, &*record.value))
            .collect();
        let db = ("db.corp.example", "A", "10.1.0.8");
        let web = ("web.corp.example", "A", "10.1.0.9");
        assert_eq!(extra, [db, web]);
    }

    #[test]
    fn a_digest_names_only_the_suffixes_in_force() {
        let mut tailnet = tailnet(Vec::new());
        let with = |proxied: bool| {
            dns(json!({
                "Proxied": proxied,
                "Domains": ["t.ts.net.", "corp.example."],
                "Routes": {"corp.example.": [{"Addr": "10.1.0.53"}]},
                "ExtraRecords": [{"Name": "db.corp.example", "Value": "10.1.0.9"}],
            }))
        };
        let config = config(true, "");

        tailnet.dns = with(false);
        let off = shown(&tailnet, &config);
        assert!(off.dns.local.is_empty(), "{:?}", off.dns.local);
        assert_eq!(off.dns.forward, ["corp.example"]);

        tailnet.dns = with(true);
        let on = shown(&tailnet, &config);
        assert!(on.dns.local.contains(&"t.ts.net".to_owned()));
        assert_eq!(on.dns.forward, ["corp.example"]);
    }

    #[test]
    fn a_digest_lists_nothing_an_expired_peer_routes_or_answers_for() {
        let routing = |id: u8, expiry: &str| {
            node(
                id,
                json!({
                    "AllowedIPs": ["100.100.20.5/32", "10.1.0.0/16"],
                    "PrimaryRoutes": ["10.1.0.0/16"],
                    "KeyExpiry": expiry,
                }),
            )
        };
        let tailnet = tailnet(vec![
            routing(1, "2027-01-15T07:59:59Z"),
            routing(2, "2027-01-15T09:00:00Z"),
        ]);

        let shown = shown(&tailnet, &config(true, ""));

        let (expired, live) = (&shown.peers[0], &shown.peers[1]);
        assert!(expired.routes.is_empty(), "{expired:?}");
        assert!(expired.hosted_addrs.is_empty(), "{expired:?}");
        assert_eq!(live.routes, ["10.1.0.0/16"]);
        let service = "100.100.20.5".parse::<IpAddr>().unwrap();
        assert_eq!(live.hosted_addrs, [service]);
    }

    /// A server that answers every query with 10.3.0.8, and reports each one.
    async fn nameserver() -> (String, tokio::sync::mpsc::UnboundedReceiver<()>) {
        let socket = TestEnv::new().bind_udp(false, 0).await.unwrap();
        let at = socket.local_addr().unwrap().to_string();
        let (asked, heard) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut buf = [0; 4096];
            loop {
                let (len, from) = socket.recv_from(&mut buf).await.unwrap();
                let question = Question::read(&buf[..len]).unwrap();
                let record = address("10.3.0.8".parse().unwrap());
                let reply = question.reply(ResponseCode::NoError, [record], None);
                let _ = asked.send(());
                socket.send_to(&reply.unwrap(), from).await.unwrap();
            }
        });
        (at, heard)
    }

    /// The code `built` answers `name` with.
    async fn code_of(built: &Built, name: &str) -> ResponseCode {
        let mut query = Message::new(7, MessageType::Query, OpCode::Query);
        let name = Name::from_ascii(name).unwrap();
        query.add_query(Query::query(name, RecordType::A));
        let query = query.to_vec().unwrap();
        let reply = resolve(&built.map.dns, &TestEnv::new(), &query, &|_| false).await;
        Message::from_vec(&reply.unwrap())
            .unwrap()
            .metadata
            .response_code
    }

    #[tokio::test]
    async fn an_exit_node_takes_unmarked_split_routes_from_the_digest_and_from_queries() {
        let (dropped, mut dropped_asked) = nameserver().await;
        let (kept, mut kept_asked) = nameserver().await;
        let mut tailnet = tailnet(vec![exit(1, json!({"Cap": 100}))]);
        tailnet.dns = dns(json!({
            "Proxied": true,
            "Routes": {
                "corp.example.": [{"Addr": dropped}],
                "keep.example.": [{"Addr": kept, "UseWithExitNode": true}],
            },
        }));

        let without = config(false, "");
        assert_eq!(
            shown(&tailnet, &without).dns.forward,
            ["corp.example", "keep.example"]
        );
        let before = built(&tailnet, &without, None);
        let code = code_of(&before, "db.corp.example").await;
        assert_eq!(code, ResponseCode::NoError);
        assert!(dropped_asked.try_recv().is_ok());

        let through = config(false, "n1");
        assert_eq!(shown(&tailnet, &through).dns.forward, ["keep.example"]);
        let after = built(&tailnet, &through, None);
        let code = code_of(&after, "db.corp.example").await;
        assert_eq!(code, ResponseCode::NXDomain);
        assert!(dropped_asked.try_recv().is_err());
        let code = code_of(&after, "db.keep.example").await;
        assert_eq!(code, ResponseCode::NoError);
        assert!(kept_asked.try_recv().is_ok());
    }
}
