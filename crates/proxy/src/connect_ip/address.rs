use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnetwork::IpNetwork;
use quinn_proto::VarInt;
use quinn_proto::coding::Codec;

use super::capsule::{ADDRESS_ASSIGN, ADDRESS_REQUEST, ROUTE_ADVERTISEMENT};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub(crate) enum Malformed {
    #[error("truncated capsule")]
    Truncated,
    #[error("invalid IP version {0}")]
    Version(u8),
    #[error("invalid prefix {0}/{1}")]
    Prefix(IpAddr, u8),
    #[error("invalid address range {0}-{1}")]
    Range(IpAddr, IpAddr),
    #[error("address ranges are out of order or overlap")]
    Order,
    #[error("an address request asks for nothing")]
    EmptyRequest,
    #[error("an address request has the request ID 0")]
    ZeroRequest,
}

impl From<Malformed> for io::Error {
    fn from(err: Malformed) -> Self {
        io::Error::new(io::ErrorKind::InvalidData, err)
    }
}

/// An entry of ADDRESS_ASSIGN or ADDRESS_REQUEST. Assigned without a request, its `id` is 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Assigned {
    pub(crate) id: u64,
    pub(crate) prefix: IpNetwork,
}

impl Assigned {
    /// The unspecified address alone: any address in a request, none in the answer to one.
    pub(crate) fn unspecified(id: u64, v4: bool) -> Self {
        let addr = if v4 {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        };
        Assigned {
            id,
            prefix: addr.into(),
        }
    }

    pub(crate) fn is_refusal(&self) -> bool {
        self.id != 0 && self.prefix == IpNetwork::from(self.prefix.ip()) && {
            self.prefix.ip().is_unspecified()
        }
    }
}

/// An entry of ROUTE_ADVERTISEMENT. The `protocol` 0 is every protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Route {
    pub(crate) start: IpAddr,
    pub(crate) end: IpAddr,
    pub(crate) protocol: u8,
}

impl Route {
    pub(crate) fn contains(&self, addr: IpAddr) -> bool {
        addr.is_ipv4() == self.start.is_ipv4() && (self.start..=self.end).contains(&addr)
    }

    /// Whether it takes a packet for `addr`. ICMP passes whatever the protocol asked for
    /// (RFC 9484 §4.7.3).
    pub(crate) fn takes(&self, addr: IpAddr, protocol: u8) -> bool {
        let icmp = if addr.is_ipv4() {
            concord_netstack::wire::PROTO_ICMP
        } else {
            concord_netstack::wire::PROTO_ICMPV6
        };
        self.contains(addr) && (self.protocol == 0 || self.protocol == protocol || protocol == icmp)
    }
}

/// Every address of both versions.
pub(crate) fn everywhere() -> [IpNetwork; 2] {
    [(true, 0), (false, 0)].map(|(v4, bits)| {
        let any = Assigned::unspecified(0, v4).prefix.ip();
        IpNetwork::new(any, bits).unwrap_or_else(|_| any.into())
    })
}

fn number(addr: IpAddr) -> u128 {
    match addr {
        IpAddr::V4(addr) => u32::from(addr).into(),
        IpAddr::V6(addr) => addr.into(),
    }
}

/// The fewest ranges that cover `prefixes`, in the order an advertisement has them.
pub(crate) fn ranges(prefixes: &[IpNetwork], protocol: u8) -> Vec<Route> {
    let mut found: Vec<Route> = prefixes
        .iter()
        .map(|prefix| Route {
            start: prefix.network(),
            end: prefix.broadcast(),
            protocol,
        })
        .collect();
    found.sort_by_key(|route| (route.start, route.end));
    let mut merged: Vec<Route> = Vec::with_capacity(found.len());
    for route in found {
        match merged.last_mut() {
            Some(last)
                if last.start.is_ipv4() == route.start.is_ipv4()
                    && number(route.start) <= number(last.end).saturating_add(1) =>
            {
                last.end = last.end.max(route.end);
            }
            _ => merged.push(route),
        }
    }
    merged
}

/// What of `routes` lies within `prefix`.
pub(crate) fn within(routes: &[Route], prefix: IpNetwork) -> Vec<Route> {
    let (first, last) = (prefix.network(), prefix.broadcast());
    routes
        .iter()
        .filter(|route| route.start.is_ipv4() == first.is_ipv4())
        .map(|route| Route {
            start: route.start.max(first),
            end: route.end.min(last),
            protocol: route.protocol,
        })
        .filter(|route| route.start <= route.end)
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Control {
    Assign(Vec<Assigned>),
    Request(Vec<Assigned>),
    Routes(Vec<Route>),
}

impl Control {
    /// `None` for a capsule of another `kind`.
    pub(crate) fn decode(kind: u32, payload: &[u8]) -> Result<Option<Self>, Malformed> {
        Ok(Some(match kind {
            ADDRESS_ASSIGN => Control::Assign(addresses(payload)?),
            ADDRESS_REQUEST => {
                let asked = addresses(payload)?;
                if asked.is_empty() {
                    return Err(Malformed::EmptyRequest);
                }
                if asked.iter().any(|entry| entry.id == 0) {
                    return Err(Malformed::ZeroRequest);
                }
                Control::Request(asked)
            }
            ROUTE_ADVERTISEMENT => Control::Routes(routes(payload)?),
            _ => return Ok(None),
        }))
    }

    pub(crate) fn encode(&self) -> io::Result<(u32, Vec<u8>)> {
        let mut out = Vec::new();
        let kind = match self {
            Control::Assign(entries) | Control::Request(entries) => {
                for entry in entries {
                    VarInt::from_u64(entry.id)
                        .map_err(io::Error::other)?
                        .encode(&mut out);
                    version(&mut out, entry.prefix.ip());
                    octets(&mut out, entry.prefix.ip());
                    out.push(entry.prefix.prefix());
                }
                match self {
                    Control::Assign(_) => ADDRESS_ASSIGN,
                    _ => ADDRESS_REQUEST,
                }
            }
            Control::Routes(entries) => {
                for entry in entries {
                    version(&mut out, entry.start);
                    octets(&mut out, entry.start);
                    octets(&mut out, entry.end);
                    out.push(entry.protocol);
                }
                ROUTE_ADVERTISEMENT
            }
        };
        Ok((kind, out))
    }
}

fn version(out: &mut Vec<u8>, addr: IpAddr) {
    out.push(if addr.is_ipv4() { 4 } else { 6 });
}

fn octets(out: &mut Vec<u8>, addr: IpAddr) {
    match addr {
        IpAddr::V4(addr) => out.extend_from_slice(&addr.octets()),
        IpAddr::V6(addr) => out.extend_from_slice(&addr.octets()),
    }
}

fn byte(payload: &mut &[u8]) -> Result<u8, Malformed> {
    let (first, rest) = payload.split_first().ok_or(Malformed::Truncated)?;
    *payload = rest;
    Ok(*first)
}

fn address(payload: &mut &[u8], version: u8) -> Result<IpAddr, Malformed> {
    fn take<const N: usize>(payload: &mut &[u8]) -> Result<[u8; N], Malformed> {
        let (octets, rest) = payload.split_first_chunk().ok_or(Malformed::Truncated)?;
        *payload = rest;
        Ok(*octets)
    }
    match version {
        4 => Ok(IpAddr::from(take::<4>(payload)?)),
        6 => Ok(IpAddr::from(take::<16>(payload)?)),
        other => Err(Malformed::Version(other)),
    }
}

fn addresses(mut payload: &[u8]) -> Result<Vec<Assigned>, Malformed> {
    let mut found = Vec::new();
    while !payload.is_empty() {
        let id = VarInt::decode(&mut payload)
            .map_err(|_| Malformed::Truncated)?
            .into_inner();
        let version = byte(&mut payload)?;
        let addr = address(&mut payload, version)?;
        let bits = byte(&mut payload)?;
        let prefix = IpNetwork::new(addr, bits)
            .ok()
            .filter(|prefix| prefix.network() == addr)
            .ok_or(Malformed::Prefix(addr, bits))?;
        found.push(Assigned { id, prefix });
    }
    Ok(found)
}

fn routes(mut payload: &[u8]) -> Result<Vec<Route>, Malformed> {
    let mut found: Vec<Route> = Vec::new();
    while !payload.is_empty() {
        let version = byte(&mut payload)?;
        let route = Route {
            start: address(&mut payload, version)?,
            end: address(&mut payload, version)?,
            protocol: byte(&mut payload)?,
        };
        if route.start > route.end {
            return Err(Malformed::Range(route.start, route.end));
        }
        if let Some(last) = found.last() {
            let key = |route: &Route| (route.start.is_ipv6(), route.protocol);
            let ordered = match key(last).cmp(&key(&route)) {
                std::cmp::Ordering::Less => true,
                std::cmp::Ordering::Equal => last.end < route.start,
                std::cmp::Ordering::Greater => false,
            };
            if !ordered {
                return Err(Malformed::Order);
            }
        }
        found.push(route);
    }
    Ok(found)
}
