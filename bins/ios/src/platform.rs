use std::net::{IpAddr, Ipv4Addr};

use async_trait::async_trait;
use concord_common::{FlowKey, ProcessInfo, RawSocket};
use concord_platform::{FdPressure, InterfaceInfo, NativePlatform, Platform, Protection};

pub struct IosPlatform {
    pressure: FdPressure,
    native: NativePlatform,
}

impl IosPlatform {
    pub fn new() -> Self {
        IosPlatform {
            pressure: FdPressure::new(),
            native: NativePlatform::new(),
        }
    }
}

#[async_trait]
impl Platform for IosPlatform {
    /// A Network Extension's own sockets never enter its tunnel.
    fn protect(&self, _socket: RawSocket) -> Protection {
        Protection::Protected
    }

    async fn find_owner(&self, _flow: &FlowKey) -> Option<ProcessInfo> {
        None
    }

    fn loopback_interface(&self, dest: IpAddr) -> Option<InterfaceInfo> {
        self.native.interface_for(dest)
    }

    fn gateway(&self) -> Option<(Ipv4Addr, Ipv4Addr)> {
        self.native.gateway()
    }

    fn fd_pressure(&self) -> bool {
        self.pressure.should_block()
    }

    fn is_local_ip(&self, ip: IpAddr) -> bool {
        self.native.is_local_ip(ip)
    }

    fn local_prefixes(&self) -> Vec<(IpAddr, u8)> {
        self.native.lan_prefixes()
    }

    fn network_changed(&self) {
        self.native.network_changed();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_loopback_address_is_dialled_through_the_loopback_interface() {
        let platform = IosPlatform::new();
        for dest in ["127.0.0.1", "::1"] {
            let dest = dest.parse().unwrap();
            let found = platform.loopback_interface(dest).unwrap();
            assert!(found.addrs.contains(&dest), "{found:?}");
        }
    }

    #[test]
    fn the_devices_own_networks_are_those_of_its_lans() {
        let platform = IosPlatform::new();
        let links = platform.local_prefixes();
        assert_eq!(links, NativePlatform::new().lan_prefixes());
        assert!(!links.iter().any(|(addr, _)| addr.is_loopback()));
        assert!(platform.is_local_ip("127.0.0.1".parse().unwrap()));
        assert!(!platform.is_local_ip("203.0.113.1".parse().unwrap()));
    }
}
