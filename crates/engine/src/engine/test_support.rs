use std::collections::BTreeMap;
use std::sync::Arc;

use concord_common::mesh::MeshClaims;
use concord_common::sync::lock;
use concord_common::{Origin, RouteView};

use super::{Engine, EngineConfig, PeerAdmission, SelectFailure, SetupRequest, UpdateRequest};
use crate::error::Failure;
use crate::views::Selected;

impl Engine {
    /// Like [`Engine::new`], joined to a network whose claims the test writes.
    pub fn with_mesh(config: EngineConfig, mesh: Arc<dyn MeshClaims>) -> Arc<Self> {
        Self::build_with(config, Some(mesh), |platform, tasks| {
            concord_mesh::Mesh::new(platform, tasks, None)
        })
    }

    pub fn watch_route(&self, watched: bool) -> RouteView {
        self.route.watch(watched)
    }

    pub fn task_count(&self) -> usize {
        self.tasks.len()
    }

    pub async fn host_setup(self: &Arc<Self>, request: SetupRequest) -> Result<(), Failure> {
        let ticket = self.life_ticket()?;
        let admission = PeerAdmission::default();
        self.setup(ticket, Origin::Host, request, None, None, admission)
            .await
            .map(drop)
    }

    pub async fn update(self: &Arc<Self>, request: UpdateRequest) -> Result<(), Failure> {
        let ticket = self.life_ticket()?;
        self.update_with(ticket, Origin::Host, request, None)
            .await
            .map(drop)
    }

    /// Stops the next setup after its peer ports are checked, under the config guard, until the sender is used.
    pub fn pause_next_setup(
        &self,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let (entered_tx, entered) = tokio::sync::oneshot::channel();
        let (resume, resume_rx) = tokio::sync::oneshot::channel();
        *lock(&self.pause_after_setup_read_before_prepare) = Some((entered_tx, resume_rx));
        (entered, resume)
    }

    pub async fn peer_ports_in_force(&self) -> Option<concord_common::mesh::InboundPorts> {
        let state = self.config.turn.lock().await;
        state
            .applied
            .as_ref()
            .map(|applied| applied.peer_ports.clone())
    }

    /// Leaves a fault as a service that fails between two steps does: nothing publishes it.
    pub fn leave_fault(&self, fault: crate::ServiceFault) {
        self.status.services.set_dns(Some(fault));
    }

    pub fn connection_count(&self) -> usize {
        self.table.len()
    }

    pub fn clock_offset_nanos(&self) -> i64 {
        self.env.clock.nanos()
    }

    pub fn watchdog_config(&self) -> Option<crate::oom::WatchdogConfig> {
        self.memory.active_config()
    }

    pub fn selections(&self) -> BTreeMap<String, String> {
        self.outbounds()
            .map(|outbounds| outbounds.selections().into_iter().collect())
            .unwrap_or_default()
    }

    pub async fn select(
        self: &Arc<Self>,
        group: &str,
        proxy: &str,
    ) -> Result<Selected, SelectFailure> {
        self.select_as(Origin::Host, group, proxy).await
    }

    /// Refused, with a warning, when the engine is not in a lifetime that admits it.
    pub async fn start_listeners(self: &Arc<Self>) {
        let started = match self.life_ticket() {
            Ok(ticket) => self.start_listeners_with(ticket, None).await,
            Err(err) => Err(err),
        };
        if let Err(err) = started {
            tracing::warn!("start listeners: {err}");
        }
    }

    /// Refused, with a warning, when the engine is not in a lifetime that admits it.
    pub async fn stop_listeners(self: &Arc<Self>) {
        let stopped = match self.life_ticket() {
            Ok(ticket) => self.stop_listeners_with(ticket).await,
            Err(err) => Err(err),
        };
        if let Err(err) = stopped {
            tracing::warn!("stop listeners: {err}");
        }
    }

    pub(super) async fn pause_after_setup_read(&self) {
        let hook = lock(&self.pause_after_setup_read_before_prepare).take();
        if let Some((entered_tx, resume_rx)) = hook {
            let _ = entered_tx.send(());
            let _ = resume_rx.await;
        }
    }
}
