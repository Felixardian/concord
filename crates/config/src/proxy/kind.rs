use concord_common::{OutboundKind, Unavailable};

use super::types::*;
use super::{EasyTierOpts, OpenVpnOpts};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProxyKind {
    Direct(DirectOpts),
    Reject(RejectOpts),
    Dns(DnsOpts),
    Rematch(RematchOpts),
    Ss(SsOpts),
    Vmess(Box<VmessOpts>),
    Vless(Box<VlessOpts>),
    Trojan(Box<TrojanOpts>),
    Hysteria2(Box<Hysteria2Opts>),
    Tuic(Box<TuicOpts>),
    AnyTls(Box<AnyTlsOpts>),
    Socks5(Socks5Opts),
    GostRelay(Box<GostRelayOpts>),
    Http(HttpProxyOpts),
    WireGuard(Box<WireGuardOpts>),
    Masque(Box<MasqueOpts>),
    ConnectIp(Box<ConnectIpOpts>),
    OpenVpn(Box<OpenVpnOpts>),
    Hysteria(Box<HysteriaOpts>),
    Ssr(SsrOpts),
    Snell(SnellOpts),
    Mieru(MieruOpts),
    Ssh(SshOpts),
    ShadowQuic(Box<ShadowQuicOpts>),
    Naive(Box<NaiveOpts>),
    TrustTunnel(Box<TrustTunnelOpts>),
    EasyTier(Box<EasyTierOpts>),
    Cns(CnsOpts),
    Unavailable(Unavailable),
}

impl ProxyKind {
    /// Of the node the core builds from it.
    pub fn outbound_kind(&self) -> OutboundKind {
        match self {
            ProxyKind::Direct(_) => OutboundKind::Direct,
            ProxyKind::Reject(_) => OutboundKind::Reject,
            ProxyKind::Dns(_) => OutboundKind::Dns,
            ProxyKind::Rematch(_) => OutboundKind::Rematch,
            ProxyKind::Ss(_) => OutboundKind::Shadowsocks,
            ProxyKind::Vmess(_) => OutboundKind::Vmess,
            ProxyKind::Vless(_) => OutboundKind::Vless,
            ProxyKind::Trojan(_) => OutboundKind::Trojan,
            ProxyKind::Hysteria2(_) => OutboundKind::Hysteria2,
            ProxyKind::Tuic(_) => OutboundKind::Tuic,
            ProxyKind::AnyTls(_) => OutboundKind::AnyTls,
            ProxyKind::Socks5(_) => OutboundKind::Socks5,
            ProxyKind::GostRelay(_) => OutboundKind::GostRelay,
            ProxyKind::Http(_) => OutboundKind::Http,
            ProxyKind::WireGuard(_) => OutboundKind::WireGuard,
            ProxyKind::Masque(_) | ProxyKind::ConnectIp(_) => OutboundKind::Masque,
            ProxyKind::OpenVpn(_) => OutboundKind::OpenVpn,
            ProxyKind::Hysteria(_) => OutboundKind::Hysteria,
            ProxyKind::Ssr(_) => OutboundKind::ShadowsocksR,
            ProxyKind::Snell(_) => OutboundKind::Snell,
            ProxyKind::Mieru(_) => OutboundKind::Mieru,
            ProxyKind::Ssh(_) => OutboundKind::Ssh,
            ProxyKind::ShadowQuic(_) => OutboundKind::ShadowQuic,
            ProxyKind::Naive(_) => OutboundKind::Naive,
            ProxyKind::TrustTunnel(_) => OutboundKind::TrustTunnel,
            ProxyKind::EasyTier(_) => OutboundKind::EasyTier,
            ProxyKind::Cns(_) => OutboundKind::Cns,
            ProxyKind::Unavailable(_) => OutboundKind::Unavailable,
        }
    }

    pub fn type_name(&self) -> &'static str {
        match self {
            ProxyKind::Direct(_) => "direct",
            ProxyKind::Reject(_) => "reject",
            ProxyKind::Dns(_) => "dns",
            ProxyKind::Rematch(_) => "rematch",
            ProxyKind::Ss(_) => "ss",
            ProxyKind::Vmess(_) => "vmess",
            ProxyKind::Vless(_) => "vless",
            ProxyKind::Trojan(_) => "trojan",
            ProxyKind::Hysteria2(_) => "hysteria2",
            ProxyKind::Tuic(_) => "tuic",
            ProxyKind::AnyTls(_) => "anytls",
            ProxyKind::Socks5(_) => "socks5",
            ProxyKind::GostRelay(_) => "gost-relay",
            ProxyKind::Http(_) => "http",
            ProxyKind::WireGuard(_) => "wireguard",
            ProxyKind::Masque(_) | ProxyKind::ConnectIp(_) => "masque",
            ProxyKind::OpenVpn(_) => "openvpn",
            ProxyKind::Hysteria(_) => "hysteria",
            ProxyKind::Ssr(_) => "ssr",
            ProxyKind::Snell(_) => "snell",
            ProxyKind::Mieru(_) => "mieru",
            ProxyKind::Ssh(_) => "ssh",
            ProxyKind::ShadowQuic(_) => "shadowquic",
            ProxyKind::Naive(_) => "naive",
            ProxyKind::TrustTunnel(_) => "trusttunnel",
            ProxyKind::EasyTier(_) => "easytier",
            ProxyKind::Cns(_) => "cns",
            ProxyKind::Unavailable(_) => "unavailable",
        }
    }

    pub fn server(&self) -> Option<(&str, u16)> {
        match self {
            ProxyKind::Direct(_)
            | ProxyKind::Reject(_)
            | ProxyKind::Dns(_)
            | ProxyKind::Rematch(_)
            | ProxyKind::WireGuard(_)
            | ProxyKind::EasyTier(_)
            | ProxyKind::Unavailable(_) => None,
            ProxyKind::Masque(o) => Some((&o.server, o.port)),
            ProxyKind::ConnectIp(o) => Some((&o.server, o.port)),
            ProxyKind::OpenVpn(o) => Some((&o.server, o.port)),

            ProxyKind::Ss(o) => Some((&o.server, o.port)),
            ProxyKind::Vmess(o) => Some((&o.server, o.port)),
            ProxyKind::Vless(o) => Some((&o.server, o.port)),
            ProxyKind::Trojan(o) => Some((&o.server, o.port)),
            ProxyKind::Hysteria2(o) => Some((&o.server, o.port)),
            ProxyKind::Tuic(o) => Some((&o.server, o.port)),
            ProxyKind::AnyTls(o) => Some((&o.server, o.port)),
            ProxyKind::Socks5(o) => Some((&o.server, o.port)),
            ProxyKind::GostRelay(o) => Some((&o.server, o.port)),
            ProxyKind::Http(o) => Some((&o.server, o.port)),
            ProxyKind::Hysteria(o) => Some((&o.server, o.port)),
            ProxyKind::Ssr(o) => Some((&o.server, o.port)),
            ProxyKind::Snell(o) => Some((&o.server, o.port)),
            ProxyKind::Mieru(o) => Some((&o.server, o.port)),
            ProxyKind::Ssh(o) => Some((&o.server, o.port)),
            ProxyKind::ShadowQuic(o) => Some((&o.server, o.port)),
            ProxyKind::Naive(o) => Some((&o.server, o.port)),
            ProxyKind::TrustTunnel(o) => Some((&o.server, o.port)),
            ProxyKind::Cns(o) => Some((&o.server, o.port)),
        }
    }
}

/// How mihomo names the type a profile spells `type_name`.
pub fn wire_type(type_name: &str) -> Option<&'static str> {
    let kind = match type_name {
        "direct" => OutboundKind::Direct,
        "reject" => OutboundKind::Reject,
        "dns" => OutboundKind::Dns,
        "rematch" => OutboundKind::Rematch,
        "ss" => OutboundKind::Shadowsocks,
        "ssr" => OutboundKind::ShadowsocksR,
        "vmess" => OutboundKind::Vmess,
        "vless" => OutboundKind::Vless,
        "trojan" => OutboundKind::Trojan,
        "hysteria" => OutboundKind::Hysteria,
        "hysteria2" => OutboundKind::Hysteria2,
        "tuic" => OutboundKind::Tuic,
        "anytls" => OutboundKind::AnyTls,
        "socks5" => OutboundKind::Socks5,
        "gost-relay" => OutboundKind::GostRelay,
        "http" => OutboundKind::Http,
        "wireguard" => OutboundKind::WireGuard,
        "masque" => OutboundKind::Masque,
        "openvpn" => OutboundKind::OpenVpn,
        "snell" => OutboundKind::Snell,
        "mieru" => OutboundKind::Mieru,
        "ssh" => OutboundKind::Ssh,
        "shadowquic" => OutboundKind::ShadowQuic,
        "naive" => OutboundKind::Naive,
        "trusttunnel" => OutboundKind::TrustTunnel,
        "easytier" => OutboundKind::EasyTier,
        "tailscale" => OutboundKind::Tailscale,
        "zerotier" => return Some("ZeroTier"),
        "sudoku" => return Some("Sudoku"),
        _ => return None,
    };
    Some(kind.wire_name())
}
