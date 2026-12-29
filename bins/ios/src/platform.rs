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
}
