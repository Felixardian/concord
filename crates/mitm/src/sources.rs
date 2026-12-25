//! Surge's `client-source-address`: the clients whose connections are decrypted.

use std::net::IpAddr;

use concord_common::cidr::IpCidrSet;
use concord_config::mitm::{Items, SourceEntryDef};

use crate::view::{LineView, SourceEntryView, SourcesView};

/// Every client while it names none, as Surge leaves MITM on for all clients without the key;
/// an entry with `-` leaves its clients out whatever else names them.
#[derive(Debug, Default)]
pub(crate) struct SourceList {
    include: IpCidrSet,
    exclude: IpCidrSet,
}

impl SourceList {
    pub(crate) fn new<'a>(entries: impl Iterator<Item = &'a SourceEntryDef> + Clone) -> Self {
        let networks = |exclude| {
            entries
                .clone()
                .filter(move |entry| entry.exclude == exclude)
                .map(|entry| (entry.network.ip(), entry.network.prefix()))
                .collect()
        };
        SourceList {
            include: networks(false),
            exclude: networks(true),
        }
    }

    pub(crate) fn allows(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        !self.exclude.contains(ip) && (self.include.is_empty() || self.include.contains(ip))
    }
}

pub(crate) fn sources_view(read: &Items<SourceEntryDef>) -> Option<LineView> {
    let entries: Vec<_> = read
        .items
        .iter()
        .map(|entry| SourceEntryView {
            network: entry.network.to_string(),
            exclude: entry.exclude,
        })
        .collect();
    (!entries.is_empty()).then_some(LineView::Sources(SourcesView { entries }))
}

#[cfg(test)]
mod tests {
    use concord_config::mitm::parse_source_line;

    use super::*;

    fn list(lines: &[&str]) -> SourceList {
        let entries: Vec<_> = lines.iter().flat_map(|line| read(line)).collect();
        SourceList::new(entries.iter())
    }

    fn read(line: &str) -> Vec<SourceEntryDef> {
        let (entries, error) = parse_source_line(line);
        assert!(error.is_none(), "{line}: {error:?}");
        entries
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn follows_surge_semantics() {
        assert!(list(&[]).allows(ip("10.0.0.1")));
        let surge = list(&["-192.168.1.2, 0.0.0.0/0"]);
        assert!(surge.allows(ip("192.168.1.3")));
        assert!(!surge.allows(ip("192.168.1.2")));
        assert!(!surge.allows(ip("::ffff:192.168.1.2")));
        assert!(!surge.allows(ip("2001:db8::1")), "only IPv4 is named");
        let skipped = list(&["-192.168.4.50", "-192.168.4.51"]);
        assert!(skipped.allows(ip("192.168.4.52")));
        assert!(!skipped.allows(ip("192.168.4.51")));
        assert!(parse_source_line("192.168.1.0/24, lan").1.is_some());
    }

    #[test]
    fn source_list_agrees_with_linear_scan() {
        let probes: Vec<IpAddr> = [
            "0.0.0.0",
            "10.0.0.1",
            "192.168.1.1",
            "192.168.1.2",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:192.168.1.1",
            "::ffff:192.168.1.2",
            "2001:db8::1",
            "2001:db8::2",
        ]
        .into_iter()
        .map(ip)
        .collect();

        let cases: &[&[&str]] = &[
            &[],
            &["-192.168.1.2/32", "-2001:db8::1/128"],
            &["0.0.0.0/0", "-192.168.1.2/32"],
            &["::/0", "-2001:db8::1/128"],
            &["192.168.1.0/24, 192.168.1.1/32, -192.168.1.2, 2001:db8::/32"],
            &["-192.168.1.0/24", "192.168.1.1/32", "0.0.0.0/0", "::/0"],
        ];

        for lines in cases {
            let sources = list(lines);
            let (raw_exclude, raw_include): (Vec<_>, Vec<_>) = lines
                .iter()
                .flat_map(|line| read(line))
                .partition(|entry| entry.exclude);
            for &addr in &probes {
                let canonical = addr.to_canonical();
                let linear = !raw_exclude
                    .iter()
                    .any(|entry| entry.network.contains(canonical))
                    && (raw_include.is_empty()
                        || raw_include
                            .iter()
                            .any(|entry| entry.network.contains(canonical)));
                assert_eq!(sources.allows(addr), linear, "case={lines:?} ip={addr}");
            }
        }
    }
    #[test]
    fn thousands_of_lines_read_as_one_by_one() {
        let lines: Vec<String> = (0..5000u32)
            .rev()
            .map(|n| {
                let sign = if n % 5 == 0 { "-" } else { "" };
                format!("{sign}10.{}.{}.1", n / 256, n % 256)
            })
            .collect();
        let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
        let sources = list(&lines);
        for n in 0..5001u32 {
            let ip = |last| ip(&format!("10.{}.{}.{last}", n / 256, n % 256));
            assert_eq!(sources.allows(ip(1)), n < 5000 && n % 5 != 0, "{n}");
            assert!(!sources.allows(ip(2)), "{n}");
        }
    }
}
