//! The DNS, hosts, TUN routes and proxy bypass a module asks for, from Surge's and Loon's
//! `[General]` and `[Host]`, in the profile's own syntax.

use std::net::IpAddr;

use indexmap::IndexMap;
use ipnetwork::IpNetwork;
use serde::Serialize;

use super::source::{ListMark, list_mark};
use crate::dns::{UpstreamScheme, parse_upstream};
use crate::hosts::SCRIPT_PREFIX;
use crate::mitm::text::quote;

/// How a module changes one of the profile's lists: `before` goes ahead of it, `after` behind
/// it, and with `replace` the profile's own entries are dropped.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ListEdit {
    pub replace: bool,
    pub before: Vec<String>,
    pub after: Vec<String>,
}

impl ListEdit {
    pub(super) fn of(mark: ListMark, loon: bool, values: Vec<String>) -> ListEdit {
        match mark {
            ListMark::Insert => ListEdit {
                before: values,
                ..ListEdit::default()
            },
            ListMark::Append => ListEdit {
                after: values,
                ..ListEdit::default()
            },
            ListMark::Plain if loon => ListEdit {
                after: values,
                ..ListEdit::default()
            },
            ListMark::Plain => ListEdit {
                replace: true,
                before: values,
                after: Vec::new(),
            },
        }
    }

    /// `edits` as one, each made over the result of those ahead of it.
    pub fn merged(edits: impl IntoIterator<Item = ListEdit>) -> Option<ListEdit> {
        let mut edits: Vec<ListEdit> = edits.into_iter().collect();
        let kept = edits.split_off(edits.iter().rposition(|edit| edit.replace).unwrap_or(0));
        let replace = kept.first()?.replace;
        let (before, after): (Vec<_>, Vec<_>) = kept
            .into_iter()
            .map(|edit| (edit.before, edit.after))
            .unzip();
        Some(ListEdit {
            replace,
            before: before.into_iter().rev().flatten().collect(),
            after: after.into_iter().flatten().collect(),
        })
    }
}

/// In mihomo's keys: `dns.nameserver`, `dns.default-nameserver`, `dns.fake-ip-filter`,
/// `dns.nameserver-policy`, `hosts`, `tun.route-address`, `tun.route-exclude-address` and
/// the host's proxy bypass list.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkDef {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nameserver: Option<ListEdit>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_nameserver: Option<ListEdit>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fake_ip_filter: Option<ListEdit>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub nameserver_policy: Vec<DomainEntry>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<DomainEntry>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub route_address: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route_exclude_address: Option<ListEdit>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bypass_domain: Option<ListEdit>,
    /// The lines that ask for any of it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub lines: Vec<u32>,
}

/// A domain and what it maps to: DNS servers, or addresses and aliases.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DomainEntry {
    pub domain: String,
    pub values: Vec<String>,
    #[serde(skip)]
    pub line: u32,
}

impl NetworkDef {
    pub fn is_empty(&self) -> bool {
        self.lines.is_empty()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Key {
    PlainDns,
    EncryptedDns,
    FakeIpFilter,
    RouteExclude,
    Bypass,
}

/// By domain, what it maps to and its line. A later line replaces an earlier one's in place.
type Domains = IndexMap<String, (Vec<String>, u32)>;

/// What a module's lines ask for, before Loon's and Surge's readings of an unmarked list are
/// told apart.
#[derive(Debug, Default)]
pub(super) struct NetworkEdits {
    edits: Vec<(Key, ListMark, Vec<String>)>,
    policy: Domains,
    hosts: Domains,
    def: NetworkDef,
    /// A key only Loon writes.
    pub(super) loon: bool,
}

/// Why a `[General]` or `[Host]` line was not taken.
pub(super) enum Refused {
    Setting,
    Unreadable(String),
}

impl NetworkEdits {
    /// A `[General]` line other than `force-http-engine-hosts`.
    pub(super) fn read_general(
        &mut self,
        key: &str,
        value: &str,
        line: u32,
    ) -> Result<(), Refused> {
        let (mark, value) = list_mark(value);
        let items: Vec<&str> = value
            .split(',')
            .map(str::trim)
            .filter(|item| !item.is_empty())
            .collect();
        let read = |parse: fn(&str) -> Option<String>| -> Result<Vec<String>, Refused> {
            items
                .iter()
                .map(|item| parse(item).ok_or_else(|| Refused::Unreadable(quote(item))))
                .collect()
        };
        let plain = |items: &[&str]| items.iter().map(|item| item.to_string()).collect();
        if matches!(
            key,
            "doh-server" | "doh3-server" | "doq-server" | "bypass-tun" | "include-tun" | "real-ip"
        ) {
            self.loon = true;
        }
        match key {
            "dns-server" => self.edit(Key::PlainDns, mark, read(dns_server)?)?,
            "encrypted-dns-server" | "doh-server" | "doh3-server" | "doq-server" => {
                self.edit(Key::EncryptedDns, mark, read(dns_server)?)?
            }
            "skip-proxy" => self.edit(Key::Bypass, mark, plain(&items))?,
            "tun-excluded-routes" | "bypass-tun" => {
                self.edit(Key::RouteExclude, mark, read(route)?)?
            }
            "tun-included-routes" | "include-tun" => {
                let routes = read(route)?;
                self.def.route_address.extend(routes);
            }
            "always-real-ip" | "real-ip" => self.edit(Key::FakeIpFilter, mark, plain(&items))?,
            _ => return Err(Refused::Setting),
        }
        self.def.lines.push(line);
        Ok(())
    }

    /// An empty list, as an argument left empty makes one, would clear the profile's.
    fn edit(&mut self, key: Key, mark: ListMark, values: Vec<String>) -> Result<(), Refused> {
        if values.is_empty() {
            return Err(Refused::Unreadable("no value".to_string()));
        }
        self.edits.push((key, mark, values));
        Ok(())
    }

    /// `domain = address[, address]`, `domain = alias` or `domain = server:<dns server>`.
    pub(super) fn read_host(&mut self, text: &str, line: u32) -> Result<(), Refused> {
        let (host, value) = text
            .split_once('=')
            .map(|(host, value)| (host.trim(), value.trim()))
            .filter(|(host, value)| is_host(host) && !value.is_empty())
            .ok_or_else(|| Refused::Unreadable("expected domain = address".to_string()))?;
        if let Some(server) = value
            .get(..7)
            .filter(|head| head.eq_ignore_ascii_case("server:"))
            .and_then(|_| value.get(7..))
        {
            let server = dns_server(server).ok_or_else(|| Refused::Unreadable(quote(server)))?;
            self.policy.insert(host.to_string(), (vec![server], line));
        } else if value.starts_with(SCRIPT_PREFIX) {
            let script = vec![value.to_string()];
            self.hosts.insert(host.to_string(), (script, line));
        } else {
            let targets: Vec<String> = value
                .split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(String::from)
                .collect();
            if let Some(bad) = targets
                .iter()
                .find(|target| target.parse::<IpAddr>().is_err() && !is_host(target))
            {
                return Err(Refused::Unreadable(quote(bad)));
            }
            self.hosts.insert(host.to_string(), (targets, line));
        }
        self.def.lines.push(line);
        Ok(())
    }

    /// Surge reads its plain servers only for the encrypted ones' domains once any encrypted
    /// one is set, which is mihomo's `default-nameserver`; Loon uses both.
    pub(super) fn finish(self, loon: bool) -> NetworkDef {
        let NetworkEdits {
            edits,
            policy,
            hosts,
            mut def,
            loon: loon_key,
        } = self;
        let loon = loon || loon_key;
        let fold = |key: Key| {
            let of_key = edits.iter().filter(|(each, ..)| *each == key);
            ListEdit::merged(
                of_key.map(|(_, mark, values)| ListEdit::of(*mark, loon, values.clone())),
            )
        };
        let plain = fold(Key::PlainDns);
        let encrypted = fold(Key::EncryptedDns);
        def.default_nameserver = match (&plain, &encrypted) {
            (Some(plain), Some(_)) if !loon => {
                let kept = |servers: &[String]| -> Vec<String> {
                    let usable = servers.iter().filter(|server| needs_no_lookup(server));
                    usable.cloned().collect()
                };
                let (before, after) = (kept(&plain.before), kept(&plain.after));
                (!before.is_empty() || !after.is_empty()).then_some(ListEdit {
                    replace: plain.replace,
                    before,
                    after,
                })
            }
            _ => None,
        };
        def.nameserver = match (plain, encrypted) {
            (Some(plain), Some(encrypted)) if loon => ListEdit::merged([plain, encrypted]),
            (_, Some(encrypted)) => Some(encrypted),
            (plain, None) => plain,
        };
        def.fake_ip_filter = fold(Key::FakeIpFilter);
        def.route_exclude_address = fold(Key::RouteExclude);
        def.bypass_domain = fold(Key::Bypass);
        def.nameserver_policy = entries(policy);
        def.hosts = entries(hosts);
        def
    }
}

fn entries(domains: Domains) -> Vec<DomainEntry> {
    domains
        .into_iter()
        .map(|(domain, (values, line))| DomainEntry {
            domain,
            values,
            line,
        })
        .collect()
}

fn is_host(text: &str) -> bool {
    !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "*+._-".contains(c))
}

/// A DNS server as mihomo writes one: Surge's `system` and Loon's `h3://` read as
/// `system://` and DoH over HTTP/3.
pub(super) fn dns_server(server: &str) -> Option<String> {
    let value = server.trim();
    if value == "system" || value == "syslib" {
        return Some("system://".to_string());
    }
    let written = match value.strip_prefix("h3://") {
        Some(rest) => {
            let mark = if rest.contains('#') { '&' } else { '#' };
            format!("https://{rest}{mark}h3=true")
        }
        None => value.to_string(),
    };
    let upstream = parse_upstream(&written).ok()?;
    let taken = match value.split_once("://") {
        // An `easytier` server names a node of the profile, which no module can know.
        Some((_, rest)) => {
            upstream.scheme != UpstreamScheme::EasyTier
                && !rest.is_empty()
                && !rest.contains(char::is_whitespace)
        }
        None => plain_address(value).is_some(),
    };
    taken.then_some(written)
}

pub(super) fn bootstrap_server(server: &str) -> Option<String> {
    dns_server(server).filter(|server| needs_no_lookup(server))
}

fn needs_no_lookup(server: &str) -> bool {
    parse_upstream(server).is_ok_and(|upstream| upstream.is_pure_ip())
}

fn plain_address(value: &str) -> Option<IpAddr> {
    if let Some(rest) = value.strip_prefix('[') {
        let (address, port) = rest.split_once(']')?;
        return (port.is_empty() || port.strip_prefix(':').is_some_and(is_port))
            .then(|| address.parse().ok())
            .flatten();
    }
    if let Ok(address) = value.parse() {
        return Some(address);
    }
    let (address, port) = value.rsplit_once(':')?;
    if is_port(port) {
        address.parse::<std::net::Ipv4Addr>().ok().map(IpAddr::V4)
    } else {
        None
    }
}

fn is_port(text: &str) -> bool {
    !text.is_empty() && text.len() <= 5 && text.bytes().all(|b| b.is_ascii_digit())
}

/// A route as a CIDR; an address alone covers that host.
fn route(text: &str) -> Option<String> {
    let value = text.trim();
    if value.contains('/') {
        return value.parse::<IpNetwork>().ok().map(|_| value.to_string());
    }
    let address: IpAddr = value.parse().ok()?;
    let bits = concord_common::cidr::width(address);
    Some(format!("{value}/{bits}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn surge_moves_plain_servers_to_the_bootstrap_list() {
        let mut edits = NetworkEdits::default();
        assert!(
            edits
                .read_general("dns-server", "223.5.5.5, system", 2)
                .is_ok()
        );
        assert!(
            edits
                .read_general(
                    "encrypted-dns-server",
                    "%INSERT% https://a.test/dns-query",
                    3
                )
                .is_ok()
        );
        assert!(
            edits
                .read_general("skip-proxy", "%APPEND% a.test, b.test", 4)
                .is_ok()
        );
        assert!(matches!(
            edits.read_general("loglevel", "info", 5),
            Err(Refused::Setting)
        ));
        assert!(matches!(
            edits.read_general("dns-server", "nonsense", 6),
            Err(Refused::Unreadable(_))
        ));
        let def = edits.finish(false);
        let servers = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            def.nameserver,
            Some(ListEdit {
                replace: false,
                before: servers(&["https://a.test/dns-query"]),
                after: vec![]
            })
        );
        assert_eq!(
            def.default_nameserver,
            Some(ListEdit {
                replace: true,
                before: servers(&["223.5.5.5", "system://"]),
                after: vec![]
            })
        );
        assert_eq!(
            def.bypass_domain.map(|edit| edit.after),
            Some(servers(&["a.test", "b.test"]))
        );
        assert_eq!(def.lines, [2, 3, 4]);
    }

    #[test]
    fn edits_apply_in_order_over_the_last_that_replaces() {
        let mut edits = NetworkEdits::default();
        for (line, value) in [
            "%APPEND% dropped.test",
            "a.test",
            "%INSERT% b.test",
            "%APPEND% c.test",
            "%INSERT% d.test",
        ]
        .into_iter()
        .enumerate()
        {
            let line = u32::try_from(line).unwrap();
            assert!(edits.read_general("skip-proxy", value, line).is_ok());
        }
        let edit = edits.finish(false).bypass_domain.unwrap();
        assert!(edit.replace);
        assert_eq!(edit.before, ["d.test", "b.test", "a.test"]);
        assert_eq!(edit.after, ["c.test"]);
    }

    #[test]
    fn hosts_map_domains_to_addresses_or_servers() {
        let mut edits = NetworkEdits::default();
        assert!(edits.read_host("a.test = 1.2.3.4, b.test", 1).is_ok());
        assert!(
            edits
                .read_host("*.c.test = server:h3://dns.test/q", 2)
                .is_ok()
        );
        assert!(edits.read_host("d.test = bad host", 3).is_err());
        let def = edits.finish(false);
        let entry = |domain: &str, values: &[&str], line| DomainEntry {
            domain: domain.to_string(),
            values: values.iter().map(|value| value.to_string()).collect(),
            line,
        };
        assert_eq!(def.hosts, [entry("a.test", &["1.2.3.4", "b.test"], 1)]);
        assert_eq!(
            def.nameserver_policy,
            [entry("*.c.test", &["https://dns.test/q#h3=true"], 2)]
        );
    }
}
