//! A set of IP ranges with the merge semantics of mihomo's `IpCidrSet`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Go's `netip.ParsePrefix`: `addr/bits`, decimal bits without sign or leading zero.
pub fn parse_prefix(text: &str) -> Option<(IpAddr, u8)> {
    let (addr, bits) = text.split_once('/')?;
    let addr: IpAddr = addr.parse().ok()?;
    if bits.is_empty()
        || !bits.bytes().all(|b| b.is_ascii_digit())
        || (bits.len() > 1 && bits.starts_with('0'))
    {
        return None;
    }
    let bits: u8 = bits.parse().ok()?;
    (bits <= width(addr)).then_some((addr, bits))
}

pub fn width(ip: IpAddr) -> u8 {
    if ip.is_ipv4() { 32 } else { 128 }
}

#[inline]
pub fn same_net(a: IpAddr, b: IpAddr, bits: u8) -> bool {
    match (a, b) {
        (IpAddr::V4(a), IpAddr::V4(b)) => (u32::from(a) ^ u32::from(b)) & mask_v4(bits) == 0,
        (IpAddr::V6(a), IpAddr::V6(b)) => (u128::from(a) ^ u128::from(b)) & mask_v6(bits) == 0,
        _ => false,
    }
}

pub fn to_bits(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => u128::from(u32::from(v4)),
        IpAddr::V6(v6) => u128::from(v6),
    }
}

pub fn from_bits(v4: bool, bits: u128) -> IpAddr {
    if v4 {
        IpAddr::V4(Ipv4Addr::from(bits as u32))
    } else {
        IpAddr::V6(Ipv6Addr::from(bits))
    }
}

/// The fewest prefixes that cover `start` to `end`, lowest first.
pub fn cover(v4: bool, start: u128, end: u128) -> impl Iterator<Item = IpCidr> {
    let width: u32 = if v4 { 32 } else { 128 };
    let mut next = (start <= end).then_some(start);
    std::iter::from_fn(move || {
        let at = next?;
        let fits = (end - at).checked_add(1).map_or(width, u128::ilog2);
        let host = at.trailing_zeros().min(width).min(fits);
        let last = at | !mask_v6((128 - host) as u8);
        next = (last < end).then(|| last + 1);
        Some(IpCidr {
            addr: from_bits(v4, at),
            prefix: (width - host) as u8,
        })
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IpCidr {
    pub addr: IpAddr,
    pub prefix: u8,
}

impl IpCidr {
    pub fn new(addr: IpAddr, prefix: u8) -> Option<IpCidr> {
        (prefix <= width(addr)).then_some(IpCidr { addr, prefix })
    }

    pub fn host(addr: IpAddr) -> IpCidr {
        IpCidr {
            addr,
            prefix: width(addr),
        }
    }

    pub fn parse(text: &str) -> Option<IpCidr> {
        parse_prefix(text).map(|(addr, prefix)| IpCidr { addr, prefix })
    }

    pub fn is_ipv4(&self) -> bool {
        self.addr.is_ipv4()
    }

    /// An address of the other family is never inside; an IPv4-mapped one is not unmapped here.
    pub fn contains(&self, ip: IpAddr) -> bool {
        same_net(self.addr, ip, self.prefix)
    }

    /// The first and last address as numbers, an IPv4 one below `2^32`.
    pub fn range(&self) -> (u128, u128) {
        let host_bits = width(self.addr).saturating_sub(self.prefix);
        let host = !mask_v6(128 - host_bits);
        let start = to_bits(self.addr) & !host;
        (start, start | host)
    }

    #[must_use]
    pub fn masked(&self) -> IpCidr {
        IpCidr {
            addr: from_bits(self.is_ipv4(), self.range().0),
            prefix: self.prefix,
        }
    }
}

impl std::fmt::Display for IpCidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidCidr;

impl std::fmt::Display for InvalidCidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("invalid prefix")
    }
}

impl std::error::Error for InvalidCidr {}

impl std::str::FromStr for IpCidr {
    type Err = InvalidCidr;

    fn from_str(text: &str) -> Result<Self, InvalidCidr> {
        IpCidr::parse(text).ok_or(InvalidCidr)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IpCidrSet {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

#[inline]
pub fn mask_v4(bits: u8) -> u32 {
    match bits {
        0 => 0,
        b => u32::MAX << (32 - u32::from(b.min(32))),
    }
}

#[inline]
pub fn mask_v6(bits: u8) -> u128 {
    match bits {
        0 => 0,
        b => u128::MAX << (128 - u32::from(b.min(128))),
    }
}

impl IpCidrSet {
    pub fn new() -> Self {
        IpCidrSet::default()
    }

    pub fn from_ranges(v4: Vec<(u32, u32)>, v6: Vec<(u128, u128)>) -> Self {
        let mut set = IpCidrSet { v4, v6 };
        set.merge();
        set
    }

    pub fn v4_ranges(&self) -> &[(u32, u32)] {
        &self.v4
    }

    pub fn v6_ranges(&self) -> &[(u128, u128)] {
        &self.v6
    }

    pub fn add_prefix(&mut self, ip: IpAddr, bits: u8) {
        match ip {
            IpAddr::V4(ip) => {
                let mask = mask_v4(bits);
                let start = u32::from(ip) & mask;
                self.v4.push((start, start | !mask));
            }
            IpAddr::V6(ip) => {
                let mask = mask_v6(bits);
                let start = u128::from(ip) & mask;
                self.v6.push((start, start | !mask));
            }
        }
    }

    pub fn add_str(&mut self, text: &str) -> bool {
        match parse_prefix(text) {
            Some((ip, bits)) => {
                self.add_prefix(ip, bits);
                true
            }
            None => false,
        }
    }

    pub fn merge(&mut self) {
        merge_ranges(&mut self.v4, |last| last.saturating_add(1));
        merge_ranges(&mut self.v6, |last| last.saturating_add(1));
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(ip) => range_contains(&self.v4, u32::from(ip)),
            IpAddr::V6(ip) => range_contains(&self.v6, u128::from(ip)),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    pub fn range_count(&self) -> usize {
        self.v4.len() + self.v6.len()
    }
}

impl FromIterator<(IpAddr, u8)> for IpCidrSet {
    fn from_iter<T: IntoIterator<Item = (IpAddr, u8)>>(iter: T) -> Self {
        let mut set = IpCidrSet::new();
        set.extend(iter);
        set
    }
}

impl Extend<(IpAddr, u8)> for IpCidrSet {
    fn extend<T: IntoIterator<Item = (IpAddr, u8)>>(&mut self, iter: T) {
        for (ip, bits) in iter {
            self.add_prefix(ip, bits);
        }
        self.merge();
    }
}

impl IpCidrSet {
    /// Call `merge` first when global ascending order and coalescing are needed.
    pub fn prefixes(&self) -> impl Iterator<Item = IpCidr> {
        let v4 = self.v4.iter();
        let v4 = v4.flat_map(|&(from, to)| cover(true, from.into(), to.into()));
        v4.chain(
            self.v6
                .iter()
                .flat_map(|&(from, to)| cover(false, from, to)),
        )
    }
}

/// Sorts and coalesces overlapping and adjacent ranges; `next` saturates at the last value.
pub fn merge_ranges<T: Copy + Ord>(ranges: &mut Vec<(T, T)>, next: impl Fn(T) -> T) {
    ranges.sort_unstable();
    ranges.dedup_by(|later, kept| {
        let joins = next(kept.1) >= later.0;
        if joins {
            kept.1 = kept.1.max(later.1);
        }
        joins
    });
}

fn range_contains<T: Copy + Ord>(ranges: &[(T, T)], value: T) -> bool {
    let at = ranges.partition_point(|r| r.0 <= value);
    at.checked_sub(1)
        .and_then(|i| ranges.get(i))
        .is_some_and(|r| value <= r.1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn set(entries: &[&str]) -> IpCidrSet {
        let mut set = IpCidrSet::new();
        for entry in entries {
            assert!(set.add_str(entry), "{entry}");
        }
        set.merge();
        set
    }

    #[test]
    fn parse_prefix_is_as_strict_as_go() {
        assert!(parse_prefix("10.0.0.0/8").is_some());
        assert!(parse_prefix("2001:db8::/32").is_some());
        assert!(parse_prefix("10.0.0.0/08").is_none());
        assert!(parse_prefix("10.0.0.0/+8").is_none());
        assert!(parse_prefix("10.0.0.0/33").is_none());
        assert!(parse_prefix("10.0.0.0").is_none());
        assert!(parse_prefix("fe80::1%eth0/64").is_none());
    }

    #[test]
    fn contains_follows_merged_ranges() {
        let set = set(&[
            "10.0.0.0/8",
            "192.168.0.0/16",
            "2001:db8::/32",
            "10.1.0.0/16",
        ]);
        assert!(set.contains(ip("10.255.255.255")));
        assert!(set.contains(ip("192.168.3.4")));
        assert!(!set.contains(ip("11.0.0.0")));
        assert!(set.contains(ip("2001:db8:1::1")));
        assert!(!set.contains(ip("2001:db9::1")));
        assert_eq!(set.range_count(), 3);
    }

    fn prefixes(set: &IpCidrSet) -> Vec<(IpAddr, u8)> {
        set.prefixes().map(|net| (net.addr, net.prefix)).collect()
    }

    #[test]
    fn adjacent_ranges_coalesce() {
        let set = set(&["10.0.0.0/25", "10.0.0.128/25"]);
        assert_eq!(prefixes(&set), vec![(ip("10.0.0.0"), 24)]);
    }

    #[test]
    fn prefixes_cover_an_unaligned_range() {
        let set = IpCidrSet::from_ranges(
            vec![(
                u32::from(Ipv4Addr::new(10, 0, 0, 1)),
                u32::from(Ipv4Addr::new(10, 0, 0, 6)),
            )],
            Vec::new(),
        );
        let prefixes = prefixes(&set);
        assert_eq!(
            prefixes,
            vec![
                (ip("10.0.0.1"), 32),
                (ip("10.0.0.2"), 31),
                (ip("10.0.0.4"), 31),
                (ip("10.0.0.6"), 32)
            ]
        );
    }

    #[test]
    fn everything_is_one_prefix() {
        let set = set(&["0.0.0.0/0", "::/0"]);
        assert_eq!(prefixes(&set), vec![(ip("0.0.0.0"), 0), (ip("::"), 0)]);
        assert!(set.contains(ip("8.8.8.8")));
    }
}
