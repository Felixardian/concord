//! The public DNS services Go knows: which addresses also answer over HTTPS, under what URL, and
//! where such a URL is dialed (`net/dns/publicdns/publicdns.go`).

use std::net::{IpAddr, Ipv6Addr};

const PROVIDERS: &[(&str, &[&str])] = &[
    (
        "cloudflare-dns.com/dns-query",
        &[
            "1.1.1.1",
            "1.0.0.1",
            "2606:4700:4700::1111",
            "2606:4700:4700::1001",
        ],
    ),
    (
        "security.cloudflare-dns.com/dns-query",
        &[
            "1.1.1.2",
            "1.0.0.2",
            "2606:4700:4700::1112",
            "2606:4700:4700::1002",
        ],
    ),
    (
        "family.cloudflare-dns.com/dns-query",
        &[
            "1.1.1.3",
            "1.0.0.3",
            "2606:4700:4700::1113",
            "2606:4700:4700::1003",
        ],
    ),
    (
        "dns.google/dns-query",
        &[
            "8.8.8.8",
            "8.8.4.4",
            "2001:4860:4860::8888",
            "2001:4860:4860::8844",
        ],
    ),
    (
        "dns.quad9.net/dns-query",
        &["9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"],
    ),
    (
        "dns11.quad9.net/dns-query",
        &[
            "9.9.9.11",
            "149.112.112.11",
            "2620:fe::11",
            "2620:fe::fe:11",
        ],
    ),
    (
        "dns10.quad9.net/dns-query",
        &[
            "9.9.9.10",
            "149.112.112.10",
            "2620:fe::10",
            "2620:fe::fe:10",
        ],
    ),
    (
        "dns.mullvad.net/dns-query",
        &["194.242.2.2", "2a07:e340::2"],
    ),
    (
        "adblock.dns.mullvad.net/dns-query",
        &["194.242.2.3", "2a07:e340::3"],
    ),
    (
        "base.dns.mullvad.net/dns-query",
        &["194.242.2.4", "2a07:e340::4"],
    ),
    (
        "extended.dns.mullvad.net/dns-query",
        &["194.242.2.5", "2a07:e340::5"],
    ),
    (
        "family.dns.mullvad.net/dns-query",
        &["194.242.2.6", "2a07:e340::6"],
    ),
    (
        "all.dns.mullvad.net/dns-query",
        &["194.242.2.9", "2a07:e340::9"],
    ),
    (
        "wikimedia-dns.org/dns-query",
        &["185.71.138.138", "2001:67c:930::1"],
    ),
    (
        "freedns.controld.com/p0",
        &["76.76.2.0", "76.76.10.0", "2606:1a40::", "2606:1a40:1::"],
    ),
    (
        "freedns.controld.com/p1",
        &["76.76.2.1", "76.76.10.1", "2606:1a40::1", "2606:1a40:1::1"],
    ),
    (
        "freedns.controld.com/p2",
        &["76.76.2.2", "76.76.10.2", "2606:1a40::2", "2606:1a40:1::2"],
    ),
    (
        "freedns.controld.com/p3",
        &["76.76.2.3", "76.76.10.3", "2606:1a40::3", "2606:1a40:1::3"],
    ),
    (
        "freedns.controld.com/family",
        &["76.76.2.4", "76.76.10.4", "2606:1a40::4", "2606:1a40:1::4"],
    ),
    (
        "private.canadianshield.cira.ca/dns-query",
        &[
            "149.112.121.10",
            "149.112.122.10",
            "2620:10a:80bb::10",
            "2620:10a:80bc::10",
        ],
    ),
    (
        "protected.canadianshield.cira.ca/dns-query",
        &[
            "149.112.121.20",
            "149.112.122.20",
            "2620:10a:80bb::20",
            "2620:10a:80bc::20",
        ],
    ),
    (
        "family.canadianshield.cira.ca/dns-query",
        &[
            "149.112.121.30",
            "149.112.122.30",
            "2620:10a:80bb::30",
            "2620:10a:80bc::30",
        ],
    ),
];
const NEXT_DNS: &str = "https://dns.nextdns.io/";
/// NextDNS's anycast addresses, and its networks of [`NEXT_DNS_BITS`] with a customer's ID in the
/// low 12 bytes.
const NEXT_DNS_V4: [&str; 2] = ["45.90.28.0", "45.90.30.0"];
const NEXT_DNS_V6: [Ipv6Addr; 2] = [
    Ipv6Addr::new(0x2a07, 0xa8c0, 0, 0, 0, 0, 0, 0),
    Ipv6Addr::new(0x2a07, 0xa8c1, 0, 0, 0, 0, 0, 0),
];
const NEXT_DNS_BITS: u32 = 33;
const NEXT_DNS_ID_BYTES: usize = 12;
const CONTROL_D: &str = "https://dns.controld.com/";
const CONTROL_D_ADDRS: [&str; 4] = [
    "76.76.2.22",
    "76.76.10.22",
    "2606:1a40::22",
    "2606:1a40:1::22",
];

/// The service at an address.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Service {
    pub(super) url: String,
    /// It does not answer on port 53.
    pub(super) https_only: bool,
}

pub(super) fn service(ip: IpAddr) -> Option<Service> {
    let known = PROVIDERS
        .iter()
        .find(|(_, addrs)| parsed(addrs).any(|addr| addr == ip));
    if let Some((url, _)) = known {
        return Some(Service {
            url: format!("https://{url}"),
            https_only: false,
        });
    }
    let IpAddr::V6(ip) = ip else { return None };
    let of = |net: Ipv6Addr| (ip.to_bits() ^ net.to_bits()) >> (128 - NEXT_DNS_BITS) == 0;
    let id = ip.octets().into_iter().skip(16 - NEXT_DNS_ID_BYTES);
    let id: Vec<u8> = id.skip_while(|&byte| byte == 0).collect();
    NEXT_DNS_V6.into_iter().any(of).then(|| Service {
        url: format!("{NEXT_DNS}{}", hex::encode(id)),
        https_only: true,
    })
}

/// Where the service with this URL is dialed; empty for one that is not known.
pub(super) fn addresses(url: &str) -> Vec<IpAddr> {
    if let Some(path) = url.strip_prefix(NEXT_DNS) {
        let id = path.split(['/', '?']).next().unwrap_or_default();
        let Some(id) = hex::decode(id).ok().filter(|id| !id.is_empty()) else {
            return Vec::new();
        };
        if id.len() > NEXT_DNS_ID_BYTES {
            return Vec::new();
        }
        let id = id
            .iter()
            .fold(0, |bits, &byte| bits << 8 | u128::from(byte));
        let v6 = NEXT_DNS_V6.map(|net| Ipv6Addr::from_bits(net.to_bits() | id).into());
        return parsed(&NEXT_DNS_V4).chain(v6).collect();
    }
    if url.starts_with(CONTROL_D) {
        return parsed(&CONTROL_D_ADDRS).collect();
    }
    let known = url
        .strip_prefix("https://")
        .and_then(|url| PROVIDERS.iter().find(|(known, _)| *known == url));
    known.map_or_else(Vec::new, |(_, addrs)| parsed(addrs).collect())
}

fn parsed(addrs: &[&str]) -> impl Iterator<Item = IpAddr> {
    addrs.iter().filter_map(|addr| addr.parse().ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_address_leads_to_its_service_and_back() {
        for (url, addrs) in PROVIDERS {
            let url = format!("https://{url}");
            let dialed = addresses(&url);
            assert_eq!(dialed.len(), addrs.len(), "{url}");
            for addr in dialed {
                let service = service(addr).unwrap();
                assert_eq!((service.url, service.https_only), (url.clone(), false));
            }
        }
        for addrs in [&NEXT_DNS_V4[..], &CONTROL_D_ADDRS] {
            assert_eq!(parsed(addrs).count(), addrs.len());
        }
    }

    #[test]
    fn a_customers_url_is_dialed_at_the_services_addresses() {
        let texts =
            |url: &str| -> Vec<String> { addresses(url).iter().map(ToString::to_string).collect() };
        let next = [
            "45.90.28.0",
            "45.90.30.0",
            "2a07:a8c0::c3:a884",
            "2a07:a8c1::c3:a884",
        ];
        assert_eq!(texts("https://dns.nextdns.io/c3a884/phone?x=1"), next);
        assert_eq!(texts("https://dns.controld.com/abc123"), CONTROL_D_ADDRS);
        for unknown in [
            "https://dns.nextdns.io/",
            "https://dns.nextdns.io/xyz",
            "https://a.test/",
        ] {
            assert!(addresses(unknown).is_empty(), "{unknown}");
        }
        let service = service("2a07:a8c0::c3:a884".parse().unwrap()).unwrap();
        assert_eq!(service.url, "https://dns.nextdns.io/c3a884");
        assert!(service.https_only);
        assert_eq!(super::service("2a07:a8c0:8000::1".parse().unwrap()), None);
        // Control D's addresses with a customer's ID speak plain DNS alone.
        assert_eq!(super::service("2606:1a40:0:1::7".parse().unwrap()), None);
    }
}
