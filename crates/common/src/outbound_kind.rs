/// `wire_name` is mihomo's `AdapterType.String()`, which Dart compares literally.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OutboundKind {
    Direct,
    Reject,
    RejectDrop,
    Compatible,
    Pass,
    PassRule,
    Dns,
    Rematch,
    Shadowsocks,
    ShadowsocksR,
    Snell,
    Socks5,
    GostRelay,
    Http,
    Vmess,
    Vless,
    Trojan,
    Hysteria,
    Hysteria2,
    WireGuard,
    Masque,
    OpenVpn,
    Tailscale,
    Tuic,
    Ssh,
    Mieru,
    AnyTls,
    ShadowQuic,
    Naive,
    TrustTunnel,
    EasyTier,
    Cns,
}

impl OutboundKind {
    pub fn wire_name(self) -> &'static str {
        match self {
            OutboundKind::Direct => "Direct",
            OutboundKind::Reject => "Reject",
            OutboundKind::RejectDrop => "RejectDrop",
            OutboundKind::Compatible => "Compatible",
            OutboundKind::Pass => "Pass",
            OutboundKind::PassRule => "PassRule",
            OutboundKind::Dns => "Dns",
            OutboundKind::Rematch => "Rematch",
            OutboundKind::Shadowsocks => "Shadowsocks",
            OutboundKind::ShadowsocksR => "ShadowsocksR",
            OutboundKind::Snell => "Snell",
            OutboundKind::Socks5 => "Socks5",
            OutboundKind::GostRelay => "GostRelay",
            OutboundKind::Http => "Http",
            OutboundKind::Vmess => "Vmess",
            OutboundKind::Vless => "Vless",
            OutboundKind::Trojan => "Trojan",
            OutboundKind::Hysteria => "Hysteria",
            OutboundKind::Hysteria2 => "Hysteria2",
            OutboundKind::WireGuard => "WireGuard",
            OutboundKind::Masque => "Masque",
            OutboundKind::OpenVpn => "OpenVPN",
            OutboundKind::Tailscale => "Tailscale",
            OutboundKind::Tuic => "Tuic",
            OutboundKind::Ssh => "Ssh",
            OutboundKind::Mieru => "Mieru",
            OutboundKind::AnyTls => "AnyTLS",
            OutboundKind::ShadowQuic => "ShadowQuic",
            OutboundKind::Naive => "Naive",
            OutboundKind::TrustTunnel => "TrustTunnel",
            OutboundKind::EasyTier => "EasyTier",
            OutboundKind::Cns => "CNS",
        }
    }

    pub fn is_direct(self) -> bool {
        matches!(self, OutboundKind::Direct | OutboundKind::Compatible)
    }

    /// mihomo's `IsL3Protocol`: a DNS upstream's connection through such an outbound is given
    /// an address, as the outbound would look a name up itself, maybe through that upstream.
    pub fn is_l3(self) -> bool {
        match self {
            OutboundKind::Direct
            | OutboundKind::Compatible
            | OutboundKind::WireGuard
            | OutboundKind::Masque
            | OutboundKind::OpenVpn
            | OutboundKind::Tailscale
            | OutboundKind::EasyTier => true,
            OutboundKind::Reject
            | OutboundKind::RejectDrop
            | OutboundKind::Pass
            | OutboundKind::PassRule
            | OutboundKind::Dns
            | OutboundKind::Rematch
            | OutboundKind::Shadowsocks
            | OutboundKind::ShadowsocksR
            | OutboundKind::Snell
            | OutboundKind::Socks5
            | OutboundKind::GostRelay
            | OutboundKind::Http
            | OutboundKind::Vmess
            | OutboundKind::Vless
            | OutboundKind::Trojan
            | OutboundKind::Hysteria
            | OutboundKind::Hysteria2
            | OutboundKind::Tuic
            | OutboundKind::Ssh
            | OutboundKind::Mieru
            | OutboundKind::AnyTls
            | OutboundKind::ShadowQuic
            | OutboundKind::Naive
            | OutboundKind::TrustTunnel
            | OutboundKind::Cns => false,
        }
    }
}
