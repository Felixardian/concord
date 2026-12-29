//! Which peer an address belongs to, and which addresses a peer may send from.

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;

use crate::types::{NodeId, Peer};
use crate::wire::Prefix;

#[derive(Default)]
pub(crate) struct Routes {
    tables: BTreeMap<Reverse<u8>, HashMap<IpAddr, NodeId>>,
    hosts: HashSet<(NodeId, IpAddr)>,
    nets: HashMap<NodeId, Vec<Prefix>>,
}

impl Routes {
    pub(crate) fn new<'p>(peers: impl IntoIterator<Item = &'p Peer>, exit: Option<NodeId>) -> Self {
        let mut peers: Vec<&Peer> = peers
            .into_iter()
            .filter(|peer| peer.disco.is_some() || peer.home_relay.is_some() || peer.wireguard_only)
            .collect();
        // Equal prefixes go to an address's owner, then to the lowest ID: Go's scores are all unset.
        peers.sort_unstable_by_key(|peer| peer.id);
        let mut routes = Self::default();
        for peer in &peers {
            peer.addrs
                .iter()
                .for_each(|&net| routes.add(peer.id, net, exit));
        }
        for peer in &peers {
            peer.routes
                .iter()
                .for_each(|&net| routes.add(peer.id, net, exit));
        }
        routes
    }

    fn add(&mut self, peer: NodeId, net: Prefix, exit: Option<NodeId>) {
        if net != net.masked() || (net.bits == 0 && exit != Some(peer)) {
            return;
        }
        let table = self.tables.entry(Reverse(net.bits)).or_default();
        table.entry(net.addr).or_insert(peer);
        if net.is_single_ip() {
            self.hosts.insert((peer, net.addr));
        } else {
            self.nets.entry(peer).or_default().push(net);
        }
    }

    pub(crate) fn to(&self, target: IpAddr) -> Option<NodeId> {
        if is_mapped(target) {
            return None;
        }
        self.tables.iter().find_map(|(&Reverse(bits), table)| {
            let net = Prefix { addr: target, bits }.masked();
            table.get(&net.addr).copied()
        })
    }

    pub(crate) fn owns(&self, peer: NodeId, source: IpAddr) -> bool {
        !is_mapped(source)
            && (self.hosts.contains(&(peer, source))
                || self
                    .nets
                    .get(&peer)
                    .is_some_and(|nets| nets.iter().any(|net| net.contains(source))))
    }
}

/// Never on a wire, and read as IPv6 an exit's `::/0` would let it past every IPv4 rule.
fn is_mapped(addr: IpAddr) -> bool {
    matches!(addr, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some())
}

#[cfg(test)]
mod tests {
    use ts_keys::NodePublicKey;

    use super::*;

    fn nets(texts: &[&str]) -> Vec<Prefix> {
        texts.iter().map(|text| text.parse().unwrap()).collect()
    }

    fn peer(id: i64, addrs: &[&str], routes: &[&str]) -> Peer {
        Peer {
            id: NodeId(id),
            stable_id: "".into(),
            key: NodePublicKey::default(),
            disco: None,
            addrs: nets(addrs),
            routes: nets(routes),
            endpoints: Vec::new(),
            home_relay: Some(1),
            masquerade_v4: None,
            masquerade_v6: None,
            jailed: false,
            wireguard_only: false,
            owner: false,
        }
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn the_longest_prefix_wins_and_an_equal_one_goes_to_the_lowest_id() {
        let routes = Routes::new(
            &[
                peer(3, &["100.64.0.3/32"], &["10.0.0.0/8", "10.1.0.0/16"]),
                peer(2, &["100.64.0.2/32"], &["10.1.0.0/16", "100.64.0.3/32"]),
                peer(4, &["100.64.0.4/32"], &["10.1.2.0/24"]),
            ],
            None,
        );
        assert_eq!(routes.to(ip("10.9.0.1")), Some(NodeId(3)));
        assert_eq!(routes.to(ip("10.1.9.1")), Some(NodeId(2)));
        assert_eq!(routes.to(ip("10.1.2.1")), Some(NodeId(4)));
        assert_eq!(routes.to(ip("100.64.0.3")), Some(NodeId(3)));
        assert_eq!(routes.to(ip("192.0.2.1")), None);
    }

    #[test]
    fn a_default_route_serves_the_exit_node_alone() {
        let peers = [
            peer(1, &["100.64.0.1/32"], &["0.0.0.0/0", "::/0"]),
            peer(2, &["100.64.0.2/32"], &["0.0.0.0/0"]),
        ];
        let none = Routes::new(&peers, None);
        assert_eq!(none.to(ip("192.0.2.1")), None);
        assert_eq!(none.to(ip("2001:db8::1")), None);
        assert!(!none.owns(NodeId(1), ip("192.0.2.1")));

        let exit = Routes::new(&peers, Some(NodeId(2)));
        assert_eq!(exit.to(ip("192.0.2.1")), Some(NodeId(2)));
        assert_eq!(exit.to(ip("2001:db8::1")), None);
        assert!(exit.owns(NodeId(2), ip("192.0.2.1")));
        assert!(!exit.owns(NodeId(1), ip("192.0.2.1")));
    }

    #[test]
    fn overlapping_subnets_stay_each_peers_own() {
        let routes = Routes::new(
            &[
                peer(1, &["100.64.0.1/32"], &["10.0.0.0/8"]),
                peer(2, &["100.64.0.2/32"], &["10.1.0.0/16"]),
            ],
            None,
        );
        assert!(routes.owns(NodeId(1), ip("10.1.0.1")));
        assert!(routes.owns(NodeId(2), ip("10.1.0.1")));
        assert!(!routes.owns(NodeId(2), ip("10.2.0.1")));
    }

    #[test]
    fn a_peer_cannot_send_from_anothers_address_nor_as_mapped() {
        let routes = Routes::new(
            &[
                peer(1, &["100.64.0.1/32", "fd7a:115c:a1e0::1/128"], &[]),
                peer(2, &["100.64.0.2/32"], &["::/0"]),
            ],
            Some(NodeId(2)),
        );
        assert!(routes.owns(NodeId(1), ip("fd7a:115c:a1e0::1")));
        assert!(!routes.owns(NodeId(1), ip("100.64.0.2")));
        assert!(!routes.owns(NodeId(2), ip("100.64.0.1")));
        assert!(!routes.owns(NodeId(2), ip("::ffff:100.64.0.1")));
        assert_eq!(routes.to(ip("::ffff:100.64.0.1")), None);
    }

    #[test]
    fn a_peer_with_no_way_to_it_holds_nothing() {
        let mut lost = peer(1, &["100.64.0.1/32"], &[]);
        lost.home_relay = None;
        let routes = Routes::new(&[lost], None);
        assert_eq!(routes.to(ip("100.64.0.1")), None);
        assert!(!routes.owns(NodeId(1), ip("100.64.0.1")));
    }
}
