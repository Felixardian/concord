use std::sync::Arc;

use concord_common::pressure::MemoryPressure;
use concord_common::stream_buffer::StreamBuffer;
use concord_common::{PacketBuf, Tasks};
use concord_tunnel::{ConnTable, Tunnel};

use super::arbiter::PressureArbiter;
use super::{TickOutcome, TriggerAction};
use crate::engine::Engine;

pub(crate) fn release_shared_pools() {
    PacketBuf::release_shared();
    StreamBuffer::release_shared();
    concord_tun::trim_pools();
}

pub(super) struct EngineWatchdogHost {
    pub(super) table: Arc<ConnTable>,
    pub(super) tunnel: Tunnel,
    pub(super) pressure: Arc<PressureArbiter>,
    pub(super) tasks: Tasks,
    /// Has the Tailscale library collect its garbage, on a host that limits it.
    pub(super) release_tailscale: Option<fn()>,
}

impl EngineWatchdogHost {
    pub(super) fn apply_outcome(&self, outcome: TickOutcome) {
        if matches!(outcome.trigger, Some(TriggerAction::Enforce(_))) {
            self.table.close_all();
            if let Some(runtime) = self.tunnel.runtime() {
                runtime.outbounds.reset_sessions();
                runtime.dns.reset_connections_and_clear_cache();
            }
        }

        let purge = outcome.trigger.is_some() || outcome.idle_release;
        let armed = outcome.pressure == MemoryPressure::Warning
            && outcome.prev_pressure != outcome.pressure;
        if purge || armed {
            release_shared_pools();
        }
        if purge {
            self.tasks
                .spawn_blocking(concord_platform::release_free_memory);
        }
        if purge || armed {
            self.collect_tailscale();
        }
    }

    pub(super) fn collect_tailscale(&self) {
        if let Some(release) = self.release_tailscale {
            self.tasks.spawn_blocking(release);
        }
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.memory.stop();
        self.memory.pressure().clear();
    }
}

impl Engine {
    pub fn release_memory(&self) {
        release_shared_pools();
        self.memory.collect_tailscale();
        concord_platform::release_free_memory();
    }

    pub fn set_pressure(&self, level: i32) {
        self.memory.set_host_level(level);
    }
}
