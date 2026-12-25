use async_trait::async_trait;
use concord_common::{FlowKey, ProcessInfo, RawSocket};
use concord_platform::{FdPressure, Platform, Protection};

pub struct IosPlatform {
    pressure: FdPressure,
}

impl IosPlatform {
    pub fn new() -> Self {
        IosPlatform {
            pressure: FdPressure::new(),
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

    fn fd_pressure(&self) -> bool {
        self.pressure.should_block()
    }
}
