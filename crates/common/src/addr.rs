use std::fmt;
use std::net::{IpAddr, SocketAddr};

use compact_str::CompactString;

/// Inline up to 24 bytes, so most domain names do not touch the heap.
pub type Host = CompactString;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Address {
    Socket(SocketAddr),
    Domain(Host, u16),
}

impl Address {
    /// An IP literal becomes `Socket` and an IPv4-mapped address is unmapped,
    /// so one destination has one spelling in the NAT and DNS tables.
    pub fn new(host: &str, port: u16) -> Self {
        let bare = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);
        match bare.parse::<IpAddr>() {
            Ok(ip) => Address::Socket(SocketAddr::new(unmap(ip), port)),
            Err(_) => Address::Domain(CompactString::from(host), port),
        }
    }

    /// The destination a client names, without the trailing dot, as the Go inbound does (`#737`).
    pub fn requested(host: &str, port: u16) -> Self {
        Address::new(host.trim_end_matches('.'), port)
    }

    /// Reads `host:port` and `[v6]:port`.
    pub fn parse(text: &str) -> Option<Self> {
        let (host, port) = split_host_port(text)?;
        Some(Address::new(host, port))
    }

    pub fn port(&self) -> u16 {
        match self {
            Address::Socket(addr) => addr.port(),
            Address::Domain(_, port) => *port,
        }
    }

    pub fn ip(&self) -> Option<IpAddr> {
        match self {
            Address::Socket(addr) => Some(addr.ip()),
            Address::Domain(..) => None,
        }
    }

    pub fn domain(&self) -> Option<&str> {
        match self {
            Address::Socket(_) => None,
            Address::Domain(host, _) => Some(host),
        }
    }

    /// The host without the port, in the spelling a user would type.
    pub fn host_string(&self) -> String {
        match self {
            Address::Socket(addr) => addr.ip().to_string(),
            Address::Domain(host, _) => host.to_string(),
        }
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Address::Socket(addr) => write!(f, "{addr}"),
            Address::Domain(host, port) => write!(f, "{host}:{port}"),
        }
    }
}

impl From<SocketAddr> for Address {
    fn from(addr: SocketAddr) -> Self {
        Address::Socket(SocketAddr::new(unmap(addr.ip()), addr.port()))
    }
}

pub fn unmap(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

/// `unmap` on the address of a socket address; a native IPv6 address keeps its flow label and scope.
pub fn unmap_socket(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(ip) => SocketAddr::new(IpAddr::V4(ip), v6.port()),
            None => addr,
        },
        v4 => v4,
    }
}

/// An IP4P record keeps an IPv4 address and port in `2001:0::/32`: the port is bytes 10 and 11, the
/// address bytes 12 to 15.
pub fn ip4p_target(addr: SocketAddr) -> Option<SocketAddr> {
    let IpAddr::V6(v6) = addr.ip() else {
        return None;
    };
    let octets = v6.octets();
    let [0x20, 0x01, 0x00, 0x00, _, _, _, _, _, _, p0, p1, a, b, c, d] = octets else {
        return None;
    };
    Some(SocketAddr::new(
        IpAddr::V4(std::net::Ipv4Addr::new(a, b, c, d)),
        u16::from_be_bytes([p0, p1]),
    ))
}

pub fn bracketed(host: &str) -> impl fmt::Display {
    fmt::from_fn(move |f| {
        if host.contains(':') {
            write!(f, "[{host}]")
        } else {
            f.write_str(host)
        }
    })
}

pub fn join_host_port(host: &str, port: u16) -> String {
    format!("{}:{port}", bracketed(host))
}

pub fn authority(host: &str, port: u16, default: u16) -> String {
    if port == default {
        bracketed(host).to_string()
    } else {
        join_host_port(host, port)
    }
}

/// Splits `host:port` the way Go's `net.SplitHostPort` does: a bare IPv6 address
/// without brackets is not a host and port.
pub fn split_host_port(text: &str) -> Option<(&str, u16)> {
    let (host, port) = split_host_service(text)?;
    Some((host, port.parse().ok()?))
}

/// mihomo's INNER metadata leaves the port at zero if unsigned 16-bit parsing fails
/// (`constant/metadata.go:341-359`). A malformed host/port split is still an error.
pub fn split_inner_host_port(text: &str) -> Option<(&str, u16)> {
    let (host, port) = split_host_service(text)?;
    if host.contains(['[', ']']) || port.contains(['[', ']', ':']) {
        return None;
    }
    let number = port
        .bytes()
        .all(|ch| ch.is_ascii_digit())
        .then(|| port.parse::<u16>().ok())
        .flatten()
        .unwrap_or_default();
    Some((host, number))
}

fn split_host_service(text: &str) -> Option<(&str, &str)> {
    if let Some(rest) = text.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        return Some((host, tail.strip_prefix(':')?));
    }
    let (host, port) = text.rsplit_once(':')?;
    (!host.contains(':')).then_some((host, port))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Network {
    Tcp,
    Udp,
}

impl Network {
    pub fn as_str(self) -> &'static str {
        match self {
            Network::Tcp => "tcp",
            Network::Udp => "udp",
        }
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `ip-version` of a proxy, which decides the families its server resolves to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum IpVersion {
    #[default]
    Dual,
    Ipv4,
    Ipv6,
    Ipv4Prefer,
    Ipv6Prefer,
}

impl IpVersion {
    pub fn parse(text: &str) -> Self {
        match text.to_ascii_lowercase().as_str() {
            "ipv4" => IpVersion::Ipv4,
            "ipv6" => IpVersion::Ipv6,
            "ipv4-prefer" => IpVersion::Ipv4Prefer,
            "ipv6-prefer" => IpVersion::Ipv6Prefer,
            _ => IpVersion::Dual,
        }
    }
}

/// `to` as a socket reaches it: an IPv6 one takes IPv4 in its mapped form.
pub fn destination_for(v6_socket: bool, to: SocketAddr) -> SocketAddr {
    match to {
        SocketAddr::V4(v4) if v6_socket => {
            SocketAddr::new(v4.ip().to_ipv6_mapped().into(), v4.port())
        }
        to => to,
    }
}

/// An IPv4-mapped address is judged as its IPv4 form, except that it is never "unspecified".
pub fn is_lan(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            ip.is_private()
                || ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_multicast()
                || ip.is_link_local()
        }
        IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
            Some(v4) => {
                v4.is_private() || v4.is_loopback() || v4.is_multicast() || v4.is_link_local()
            }
            None => {
                let first = ip.segments().first().copied().unwrap_or(0);
                first & 0xfe00 == 0xfc00
                    || ip.is_unspecified()
                    || ip.is_loopback()
                    || ip.is_multicast()
                    || first & 0xffc0 == 0xfe80
            }
        },
    }
}

/// Whether the internet can hold `ip`: neither a LAN's, nor a carrier's (RFC 6598), nor the
/// broadcast address.
pub fn is_public(ip: IpAddr) -> bool {
    let ip = unmap(ip);
    !is_lan(ip)
        && !matches!(ip, IpAddr::V4(ip) if matches!(ip.octets(), [100, 64..=127, ..] | [255, 255, 255, 255]))
}

/// Whether `text`, the answer of a service that tells a client its address, holds a public one.
pub fn mentions_public_ip(text: &str) -> bool {
    text.split(|ch: char| !(ch == '.' || ch == ':' || ch.is_ascii_alphanumeric()))
        .filter_map(|word| word.parse().ok())
        .any(is_public)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lan_covers_the_go_helper_set() {
        for lan in [
            "10.1.1.1",
            "172.16.0.1",
            "192.168.0.1",
            "127.0.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "169.254.1.1",
            "::1",
            "fc00::1",
            "fe80::1",
            "ff02::1",
            "::",
            "::ffff:10.0.0.1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.0.1",
        ] {
            assert!(is_lan(lan.parse().unwrap()), "{lan}");
        }
        for wan in [
            "8.8.8.8",
            "172.32.0.1",
            "2001:db8::1",
            "1.1.1.1",
            "::ffff:0.0.0.0",
            "::ffff:8.8.8.8",
        ] {
            assert!(!is_lan(wan.parse().unwrap()), "{wan}");
        }
    }

    #[test]
    fn literals_become_socket_addresses_and_unmap() {
        assert_eq!(
            Address::new("::ffff:1.2.3.4", 80),
            Address::Socket("1.2.3.4:80".parse().unwrap())
        );
        assert_eq!(
            Address::new("[::1]", 80),
            Address::Socket("[::1]:80".parse().unwrap())
        );
        assert_eq!(
            Address::new("example.com", 80).domain(),
            Some("example.com")
        );
    }

    #[test]
    fn a_mapped_socket_address_becomes_ipv4_and_a_native_one_is_kept_whole() {
        let mapped = SocketAddr::V6(std::net::SocketAddrV6::new(
            std::net::Ipv4Addr::new(203, 0, 113, 9).to_ipv6_mapped(),
            443,
            0,
            0,
        ));
        assert_eq!(unmap_socket(mapped), "203.0.113.9:443".parse().unwrap());
        let scoped = SocketAddr::V6(std::net::SocketAddrV6::new(
            "fe80::1".parse().unwrap(),
            11010,
            7,
            3,
        ));
        assert_eq!(unmap_socket(scoped), scoped);
        let v4: SocketAddr = "192.0.2.1:80".parse().unwrap();
        assert_eq!(unmap_socket(v4), v4);
    }

    #[test]
    fn split_host_port_rejects_a_bare_ipv6_address() {
        assert_eq!(split_host_port("::1:80"), None);
        assert_eq!(split_host_port("[::1]:80"), Some(("::1", 80)));
        assert_eq!(split_host_port("a.b:80"), Some(("a.b", 80)));
        assert_eq!(split_host_port("a.b"), None);
    }

    #[test]
    fn display_brackets_ipv6() {
        assert_eq!(Address::new("::1", 80).to_string(), "[::1]:80");
        assert_eq!(Address::new("a.b", 443).to_string(), "a.b:443");
    }
}

#[cfg(test)]
mod ip4p_tests {
    use super::*;

    fn target(text: &str) -> Option<String> {
        ip4p_target(text.parse().unwrap()).map(|addr| addr.to_string())
    }

    #[test]
    fn a_2001_0_record_carries_an_ipv4_address_and_port() {
        assert_eq!(
            target("[2001:0:0:0:0:1bb:cb00:7101]:9").as_deref(),
            Some("203.0.113.1:443")
        );
        assert_eq!(
            target("[2001::1f90:c0a8:1]:1").as_deref(),
            Some("192.168.0.1:8080")
        );
    }

    #[test]
    fn other_addresses_are_left_alone() {
        assert_eq!(target("[2001:db8::1]:9"), None);
        assert_eq!(target("[2001:1::1]:9"), None);
        assert_eq!(target("32.1.0.0:9"), None);
        assert_eq!(target("[::ffff:32.1.0.0]:9"), None);
    }

    #[test]
    fn an_address_has_to_be_whole() {
        let cases = [
            ("fl=12f\nip=203.0.113.7\nts=1700000000.1", true),
            (r#"{"ip":"2001:db8::7","country":"JP"}"#, true),
            (r#"{"ip":"::ffff:203.0.113.7"}"#, true),
            (r#"a::after{content:""}"#, false),
            ("div::before,li::marker{color:#fff}", false),
            ("::-webkit-scrollbar{width:0}", false),
            (r#"<a href="http://127.0.0.1/login">"#, false),
        ];
        for (body, want) in cases {
            assert_eq!(
                mentions_public_ip(body),
                want,
                "mentions_public_ip({body:?})"
            );
        }
    }

    #[test]
    fn local_addresses_do_not_count() {
        for body in [
            "ip=192.168.1.1",
            r#"{"ip":"10.20.30.40"}"#,
            "ip=172.16.0.9",
            "ip=100.64.12.34",
            "ip=100.127.255.254",
            r#"{"ip":"fd00::1"}"#,
            r#"{"ip":"::ffff:192.168.1.1"}"#,
            "ip=169.254.1.1",
            "ip=0.0.0.0",
            "ip=255.255.255.255",
        ] {
            assert!(!mentions_public_ip(body), "mentions_public_ip({body:?})");
        }
        assert!(mentions_public_ip("ip=100.128.0.1"));
    }
}
