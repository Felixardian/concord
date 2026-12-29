use std::net::{IpAddr, Ipv4Addr};
#[cfg(any(windows, test))]
use std::{net::SocketAddr, sync::Arc};

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    linux_host,
    target_os = "android",
    windows,
    test
))]
pub struct Candidate {
    pub name: String,
    /// Of an IPv4 route, unspecified where the network is on the link itself.
    pub gateway: Option<Ipv4Addr>,
    pub metric: u32,
    pub scoped: bool,
}

/// The interface and the router of the route [`pick`] prefers among those by a private one.
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    linux_host,
    target_os = "android",
    test
))]
pub fn pick_gateway(
    mut candidates: Vec<Candidate>,
    excluded: &[String],
) -> Option<(String, Ipv4Addr)> {
    candidates.retain(|candidate| candidate.gateway.is_some_and(|router| router.is_private()));
    let best = pick(&candidates, excluded)?;
    Some((best.name.clone(), best.gateway?))
}

/// As Go on Windows: of the best route, or none if its router is not a private one.
#[cfg(any(windows, test))]
pub fn pick_gateway_windows(
    mut candidates: Vec<Candidate>,
    excluded: &[String],
) -> Option<(String, Ipv4Addr)> {
    candidates.sort_by_key(|candidate| candidate.gateway);
    let best = pick(&candidates, excluded)?;
    let router = best.gateway.filter(Ipv4Addr::is_private)?;
    Some((best.name.clone(), router))
}

/// Unscoped routes win over per-interface scoped fallbacks, then the lowest metric,
/// then table order. Excluded names (the TUN device) and loopback never qualify.
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    linux_host,
    target_os = "android",
    windows,
    test
))]
pub fn pick<'a>(candidates: &'a [Candidate], excluded: &[String]) -> Option<&'a Candidate> {
    candidates
        .iter()
        .filter(|candidate| {
            !excluded.iter().any(|name| name == &candidate.name)
                && !matches!(candidate.name.as_str(), "lo" | "lo0")
        })
        .min_by_key(|candidate| (candidate.scoped, candidate.metric))
}

/// An IPv4 socket cannot leave by an interface that has only IPv6.
#[cfg(any(windows, test))]
pub fn pick_v4_first<'a>(
    v4: &'a [Candidate],
    v6: &'a [Candidate],
    excluded: &[String],
) -> Option<&'a Candidate> {
    pick(v4, excluded).or_else(|| pick(v6, excluded))
}

/// The DNS servers of the adapters that are not `excluded`, each once. `None` when only the
/// excluded ones name any.
#[cfg(any(windows, test))]
pub fn dns_of_others(
    adapters: impl IntoIterator<Item = (Arc<str>, Vec<SocketAddr>)>,
    excluded: &[String],
) -> Option<Vec<SocketAddr>> {
    let mut servers: Vec<SocketAddr> = Vec::new();
    let mut left_out = false;
    for (name, dns) in adapters {
        if excluded.iter().any(|own| **own == *name) {
            left_out |= !dns.is_empty();
            continue;
        }
        for server in dns {
            if !servers.iter().any(|known| known.ip() == server.ip()) {
                servers.push(server);
            }
        }
    }
    (!left_out || !servers.is_empty()).then_some(servers)
}

pub struct Subnet {
    pub name: String,
    pub addr: IpAddr,
    pub prefix: u8,
}

impl Subnet {
    fn contains(&self, ip: IpAddr) -> bool {
        let (net, ip, width) = match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => (
                u128::from(u32::from(net)) << 96,
                u128::from(u32::from(ip)) << 96,
                32,
            ),
            (IpAddr::V6(net), IpAddr::V6(ip)) => (u128::from(net), u128::from(ip), 128),
            _ => return false,
        };
        let prefix = u32::from(self.prefix).min(width);
        let mask = u128::MAX.checked_shl(128 - prefix).unwrap_or(0);
        net & mask == ip & mask
    }
}

/// This device's address on `interface`, or else its private one on any network of `gateway`'s.
pub fn own_beside(
    subnets: &[Subnet],
    gateway: Ipv4Addr,
    interface: Option<&str>,
) -> Option<Ipv4Addr> {
    let v4 = |subnet: &Subnet| match subnet.addr {
        IpAddr::V4(own) => Some(own),
        IpAddr::V6(_) => None,
    };
    let on = |subnet: &&Subnet| Some(subnet.name.as_str()) == interface;
    let around = |subnet: &&Subnet| subnet.contains(gateway.into());
    let own = subnets.iter().filter(on);
    own.clone()
        .filter(around)
        .chain(own)
        .find_map(v4)
        .or_else(|| {
            let mut beside = subnets.iter().filter(around).filter_map(v4);
            beside.find(Ipv4Addr::is_private)
        })
}

/// mihomo's `ResolveInterfaceByAddr`: the interface holding `dest` itself, else the
/// narrowest subnet around it.
pub fn by_addr(subnets: &[Subnet], dest: IpAddr) -> Option<&Subnet> {
    let dest = dest.to_canonical();
    subnets
        .iter()
        .find(|subnet| subnet.addr == dest)
        .or_else(|| {
            subnets
                .iter()
                .filter(|subnet| subnet.contains(dest))
                .rev()
                .max_by_key(|subnet| subnet.prefix)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(name: &str, metric: u32, scoped: bool) -> Candidate {
        Candidate {
            name: name.to_string(),
            gateway: None,
            metric,
            scoped,
        }
    }

    #[test]
    fn excluded_and_loopback_routes_are_skipped() {
        let all = [
            candidate("utun4", 0, false),
            candidate("lo0", 0, false),
            candidate("en1", 200, true),
            candidate("en0", 100, true),
        ];
        let excluded = vec!["utun4".to_string()];
        assert_eq!(pick(&all, &excluded).map(|c| c.name.as_str()), Some("en0"));
        assert!(pick(&all[..2], &excluded).is_none());
    }

    fn named(adapters: &[(&str, &[&str])], excluded: &[&str]) -> Option<Vec<String>> {
        let adapters = adapters.iter().map(|(name, dns)| {
            let dns = dns
                .iter()
                .map(|ip| SocketAddr::new(ip.parse().unwrap(), 53));
            (Arc::from(*name), dns.collect())
        });
        let excluded: Vec<String> = excluded.iter().map(ToString::to_string).collect();
        let servers = dns_of_others(adapters, &excluded)?;
        Some(
            servers
                .iter()
                .map(|server| server.ip().to_string())
                .collect(),
        )
    }

    #[test]
    fn only_the_dns_of_the_cores_own_tun_is_left_out() {
        let adapters: [(&str, &[&str]); 3] = [
            ("Concord", &["fdfe:dcba:9876::2", "198.18.0.2"]),
            ("Other VPN", &["198.18.0.2", "10.8.0.1"]),
            ("Ethernet", &["192.168.1.1", "10.8.0.1"]),
        ];
        let others = ["198.18.0.2", "10.8.0.1", "192.168.1.1"].map(String::from);
        assert_eq!(named(&adapters, &["Concord"]), Some(others.to_vec()));
        assert_eq!(named(&adapters, &[]).unwrap().len(), 4);
    }

    #[test]
    fn a_system_that_names_only_the_cores_own_tun_is_told_from_one_that_names_none() {
        let tun: (&str, &[&str]) = ("Concord", &["198.18.0.2"]);
        assert_eq!(named(&[tun, ("Ethernet", &[])], &["Concord"]), None);
        assert_eq!(named(&[("Ethernet", &[])], &["Concord"]), Some(Vec::new()));
        assert_eq!(named(&[("Concord", &[])], &["Concord"]), Some(Vec::new()));
    }

    #[test]
    fn the_router_is_that_of_the_best_route_by_a_private_one() {
        let by = |name: &str, metric, router: &str| Candidate {
            gateway: Some(router.parse().unwrap()),
            ..candidate(name, metric, false)
        };
        let all = || {
            vec![
                by("tun0", 0, "10.0.0.1"),
                by("ppp0", 1, "0.0.0.0"),
                by("eth1", 2, "203.0.113.1"),
                by("wlan0", 600, "192.168.2.1"),
                by("eth0", 100, "192.168.1.1"),
                candidate("eth2", 3, false),
            ]
        };
        let excluded = ["tun0".to_owned()];
        let router = Ipv4Addr::new(192, 168, 1, 1);
        let of = |name: &str, router| Some((name.to_owned(), router));
        assert_eq!(pick_gateway(all(), &excluded), of("eth0", router));
        // Go on Windows looks no further than the best route, the lower router first.
        assert_eq!(pick_gateway_windows(all(), &excluded), None);
        let two = vec![by("a", 5, "192.168.2.1"), by("b", 5, "192.168.1.1")];
        assert_eq!(pick_gateway_windows(two, &[]), of("b", router));

        let subnets = [
            subnet("eth0", "fe80::1", 64),
            subnet("wlan0", "192.168.2.7", 24),
            subnet("eth0", "192.168.1.7", 24),
        ];
        let own = Ipv4Addr::new(192, 168, 1, 7);
        assert_eq!(own_beside(&subnets, router, None), Some(own));
        assert_eq!(own_beside(&subnets[..2], router, None), None);
        let overlapping = [
            subnet("docker0", "192.168.1.200", 16),
            subnet("eth0", "192.168.1.7", 24),
        ];
        assert_eq!(own_beside(&overlapping, router, Some("eth0")), Some(own));
        let other = Ipv4Addr::new(192, 168, 2, 7);
        assert_eq!(own_beside(&subnets, router, Some("wlan0")), Some(other));
        assert_eq!(own_beside(&subnets, router, Some("eth7")), Some(own));
    }

    fn subnet(name: &str, addr: &str, prefix: u8) -> Subnet {
        Subnet {
            name: name.to_string(),
            addr: addr.parse().unwrap(),
            prefix,
        }
    }

    fn on<'a>(subnets: &'a [Subnet], dest: &str) -> Option<&'a str> {
        by_addr(subnets, dest.parse().unwrap()).map(|subnet| subnet.name.as_str())
    }

    #[test]
    fn a_destination_goes_to_the_interface_it_is_on() {
        let all = [
            subnet("en0", "192.168.1.20", 16),
            subnet("en1", "192.168.5.7", 24),
            subnet("utun4", "198.18.0.1", 30),
            subnet("en0", "2001:db8::20", 64),
        ];
        assert_eq!(on(&all, "192.168.5.9"), Some("en1"));
        assert_eq!(on(&all, "192.168.9.9"), Some("en0"));
        assert_eq!(on(&all, "::ffff:192.168.9.9"), Some("en0"));
        assert_eq!(on(&all, "198.18.0.2"), Some("utun4"));
        assert_eq!(on(&all, "2001:db8::1"), Some("en0"));
        assert_eq!(on(&all, "8.8.8.8"), None);
        assert_eq!(on(&all, "2001:db9::1"), None);
    }

    #[test]
    fn an_assigned_address_wins_over_a_narrower_subnet() {
        let all = [
            subnet("en1", "10.0.0.0", 32),
            subnet("en0", "10.0.0.9", 8),
            subnet("all", "0.0.0.0", 0),
        ];
        assert_eq!(on(&all, "10.0.0.9"), Some("en0"));
        assert_eq!(on(&all, "10.0.0.0"), Some("en1"));
        assert_eq!(on(&all, "11.0.0.1"), Some("all"));
    }

    #[test]
    fn unscoped_beats_scoped_and_lower_metric_beats_higher() {
        let all = [
            candidate("en1", 5, true),
            candidate("wlan0", 600, false),
            candidate("eth0", 100, false),
        ];
        assert_eq!(pick(&all, &[]).map(|c| c.name.as_str()), Some("eth0"));
    }

    #[test]
    fn an_interface_with_only_ipv6_is_the_default_only_without_an_ipv4_one() {
        let v4 = [candidate("Ethernet", 50, false)];
        let v6 = [candidate("Tunnel", 5, false)];
        let name = |found: Option<&Candidate>| found.map(|c| c.name.clone());
        assert_eq!(
            name(pick_v4_first(&v4, &v6, &[])).as_deref(),
            Some("Ethernet")
        );
        assert_eq!(
            name(pick_v4_first(&[], &v6, &[])).as_deref(),
            Some("Tunnel")
        );
        let excluded = ["Ethernet".to_owned()];
        assert_eq!(
            name(pick_v4_first(&v4, &v6, &excluded)).as_deref(),
            Some("Tunnel")
        );
    }
}
