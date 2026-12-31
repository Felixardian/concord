mod identity;
#[cfg(any(unix, test))]
mod resolv;
#[cfg(any(linux_host, test))]
mod resolved;
mod select;
mod tables;
mod watch;

#[cfg(windows)]
mod changes;
#[cfg(unix)]
mod ifaces;
#[cfg(any(target_os = "macos", target_os = "ios"))]
mod route_macos;
#[cfg(any(linux_host, target_os = "android", test))]
mod route_proc;
#[cfg(any(windows, test))]
#[cfg_attr(
    not(windows),
    allow(dead_code, reason = "only parsed in tests off Windows")
)]
mod sockaddr;
#[cfg(windows)]
mod win;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::RwLock;

use concord_common::sync;

use crate::InterfaceInfo;

#[cfg(windows)]
pub use changes::NetworkChanges;
pub use identity::classify;
#[cfg(unix)]
pub(crate) use resolv::parse_resolv_conf;
pub use tables::{Cache, Tables};

/// Every address on the host's interfaces, as Go's `net.InterfaceAddrs`.
#[cfg(unix)]
pub fn interface_addrs() -> Vec<IpAddr> {
    let mut out = Vec::new();
    ifaces::walk(|_, _, addr, _| out.push(addr));
    out
}

#[cfg(windows)]
pub fn interface_addrs() -> Vec<IpAddr> {
    win::local_addrs()
}

#[cfg(unix)]
pub fn interface_by_name(name: &str) -> Option<InterfaceInfo> {
    ifaces::by_name(name)
}

#[cfg(windows)]
pub fn interface_by_name(name: &str) -> Option<InterfaceInfo> {
    win::adapters()
        .into_iter()
        .map(|adapter| adapter.info)
        .find(|info| info.name.as_ref() == name)
}

#[cfg(unix)]
pub fn system_dns() -> Vec<SocketAddr> {
    read_servers("/etc/resolv.conf")
}

#[cfg(unix)]
fn read_servers(file: &str) -> Vec<SocketAddr> {
    std::fs::read_to_string(file)
        .map(|text| parse_resolv_conf(&text))
        .unwrap_or_default()
}

#[cfg(any(linux_host, target_os = "macos", test))]
pub(super) fn without_tun(mut servers: Vec<SocketAddr>, tun: &[IpAddr]) -> Option<Vec<SocketAddr>> {
    let named = !servers.is_empty();
    servers.retain(|server| !tun.contains(&server.ip()));
    (!named || !servers.is_empty()).then_some(servers)
}

#[cfg(linux_host)]
pub use resolved::system_upstreams;

#[cfg(windows)]
pub fn system_dns(excluded: &[String]) -> Option<Vec<SocketAddr>> {
    win::system_dns(excluded)
}

#[cfg(any(linux_host, target_os = "android"))]
pub fn default_interface(excluded: &[String]) -> Option<InterfaceInfo> {
    let name = route_proc::default_interface_name(excluded)?;
    ifaces::by_name(&name)
}

#[cfg(target_os = "macos")]
pub fn default_interface(excluded: &[String]) -> Option<InterfaceInfo> {
    route_macos::default_interface(excluded)
}

#[cfg(windows)]
pub fn default_interface(excluded: &[String]) -> Option<InterfaceInfo> {
    win::default_interface(excluded)
}

#[cfg(not(any(linux_host, target_os = "android", target_os = "macos", windows)))]
pub fn default_interface(_excluded: &[String]) -> Option<InterfaceInfo> {
    None
}

/// The home router's address and this device's own beside it, both private.
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    linux_host,
    target_os = "android",
    windows
))]
pub fn gateway(excluded: &[String]) -> Option<(Ipv4Addr, Ipv4Addr)> {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    let (name, router) = select::pick_gateway(route_macos::candidates(), excluded)?;
    #[cfg(any(linux_host, target_os = "android"))]
    let (name, router) = select::pick_gateway(route_proc::candidates_v4(), excluded)?;
    #[cfg(windows)]
    let adapters = win::adapters();
    #[cfg(windows)]
    let (name, router) = select::pick_gateway_windows(win::candidates(&adapters).0, excluded)?;
    #[cfg(unix)]
    let subnets = ifaces::subnets();
    #[cfg(windows)]
    let subnets = win::subnets(&adapters);
    beside(&subnets, router, Some(&name))
}

#[cfg(not(any(
    target_os = "macos",
    target_os = "ios",
    linux_host,
    target_os = "android",
    windows
)))]
pub fn gateway(_excluded: &[String]) -> Option<(Ipv4Addr, Ipv4Addr)> {
    None
}

fn beside(
    subnets: &[select::Subnet],
    gateway: Ipv4Addr,
    interface: Option<&str>,
) -> Option<(Ipv4Addr, Ipv4Addr)> {
    let own = select::own_beside(subnets, gateway, interface)?;
    Some((gateway, own))
}

/// The router a phone's host names, as its system keeps the routes from apps.
#[derive(Default)]
pub struct HostGateway(RwLock<Option<Ipv4Addr>>);

impl HostGateway {
    pub fn set(&self, gateway: Option<Ipv4Addr>) {
        *sync::write(&self.0) = gateway;
    }

    pub fn get(&self) -> Option<(Ipv4Addr, Ipv4Addr)> {
        let gateway = *sync::read(&self.0);
        let gateway = gateway.filter(Ipv4Addr::is_private)?;
        #[cfg(unix)]
        let subnets = ifaces::subnets();
        #[cfg(windows)]
        let subnets = win::subnets(&win::adapters());
        beside(&subnets, gateway, None)
    }
}
