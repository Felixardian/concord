use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use concord_common::BoxStream;
use concord_group::Outbounds;
use concord_inbound::{TlsDialer, TlsFuture};
use concord_tls::{TlsConnector, TlsOptions, TrustStore};

use super::listeners::ListenerSet;
use super::tun::TunDevice;
use super::{Engine, Exclusive, peer_ports};
use crate::LifeTicket;
use crate::apply::{Applied, listen_spec};
use crate::error::Failure;
use crate::ntp::{self, NtpSettings};

/// HTTP/1.1 client TLS dialer bound to one installed configuration's `TrustStore`.
pub(super) struct InboundTls(Arc<TlsConnector>);

impl InboundTls {
    pub(super) fn from_trust(trust: Arc<TrustStore>) -> Option<Arc<dyn TlsDialer>> {
        match TlsConnector::new(TlsOptions::default(), trust) {
            Ok(connector) => Some(Arc::new(Self(Arc::new(connector)))),
            Err(err) => {
                tracing::error!(
                    "inbound TLS connector unavailable for installed trust store: {err}"
                );
                None
            }
        }
    }
}

impl TlsDialer for InboundTls {
    fn connect(&self, stream: BoxStream, server_name: String) -> TlsFuture {
        let connector = self.0.clone();
        Box::pin(async move {
            Ok(Box::new(connector.connect(stream, &server_name).await?) as BoxStream)
        })
    }
}

impl Engine {
    /// `updateListeners`: nothing happens until the host has asked the core to run.
    pub(super) async fn reconcile_listeners(
        &self,
        listeners: &mut ListenerSet,
        tun: &mut TunDevice,
        applied: &Applied,
    ) {
        self.hand_over_listeners(listeners, applied).await;
        if self.is_running() {
            self.reconcile_tun(tun, applied).await;
        }
    }

    pub(super) async fn hand_over_listeners(&self, listeners: &mut ListenerSet, applied: &Applied) {
        if !self.is_running() {
            return;
        }
        let spec = listen_spec(&applied.general);
        let handler = Arc::new(self.env.tunnel.clone());
        let (tls, serving) = (applied.inbound_tls.clone(), self.env.proxy_tasks.tasks());
        listeners
            .hand_over(spec, &applied.inbounds, tls, handler, serving)
            .await;
    }

    pub(super) async fn plan_mesh_for_setup(
        &self,
        applied: &Applied,
    ) -> Result<concord_mesh::MeshPlan, concord_mesh::Stale> {
        let Some(spec) = applied.mesh.clone() else {
            return Ok(self.env.mesh.prepare_clear().await);
        };
        let target = if self.is_running() {
            concord_mesh::CommitTarget::Running
        } else {
            concord_mesh::CommitTarget::Stopped
        };
        let inbound = concord_mesh::Inbound {
            ports: applied.peer_ports.clone(),
            handler: self.env.peer_handler.clone(),
        };
        let candidate = concord_mesh::Candidate {
            spec,
            target,
            inbound,
        };
        self.env.mesh.prepare(candidate).await
    }

    pub(super) fn note_mesh(committed: concord_mesh::Committed) {
        if let concord_mesh::Committed::AppliedWithFault(reason) = committed {
            tracing::error!("[Tailscale] the node did not take the change: {reason}");
        }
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

    pub async fn start_listeners_with(
        self: &Arc<Self>,
        ticket: LifeTicket,
        system_proxy: Option<SocketAddr>,
    ) -> Result<(), Failure> {
        let mut state = self.admitted(ticket).await?;
        if let Some(applied) = &state.applied {
            let controller = &applied.general.external_controller;
            peer_ports::refuse_own_ports(applied, controller, system_proxy)?;
        }
        state.listeners.set_system_proxy(system_proxy);
        let engine = Arc::clone(self);
        self.hand_over(async move {
            engine.start_admitted(&mut state).await;
            Ok(())
        })
        .await
    }

    pub(super) async fn start_admitted(&self, state: &mut Exclusive) {
        self.set_running(true);
        if let Some(applied) = &state.applied {
            let mesh = &self.env.mesh;
            Self::note_mesh(match applied.mesh {
                Some(_) => mesh.start_current().await,
                None => mesh.prepare_clear().await.apply(),
            });
            self.reconcile_listeners(&mut state.listeners, &mut state.tun, applied)
                .await;
            self.sync_watchdog(applied);
        }
        self.reset_resolver_connections();
        self.route.reset();
        self.publish_standing();
    }

    pub async fn stop_listeners_with(self: &Arc<Self>, ticket: LifeTicket) -> Result<(), Failure> {
        let mut state = self.admitted(ticket).await?;
        let engine = Arc::clone(self);
        self.hand_over(async move {
            engine.stop_admitted(&mut state).await;
            drop(state);
            Ok(())
        })
        .await
    }

    pub(super) async fn stop_admitted(&self, state: &mut Exclusive) {
        self.memory.stop();
        self.env.mesh.halt();
        self.set_running(false);
        state.listeners.stop().await;
        if !self.env.host.platform.host_owns_tun() {
            state.tun.close().await;
        }
        self.reset_resolver_connections();
        self.route.reset();
        self.env.mesh.drained().await;
        self.publish_standing();
    }

    pub(super) fn start_ntp(&self, applied: &Applied, outbounds: &Arc<Outbounds>) {
        let ntp = &applied.ntp;
        if !ntp.enable || ntp.server.is_empty() || ntp.interval == 0 {
            return;
        }
        let mut write_to_system = ntp.write_to_system;
        if write_to_system && !self.env.host.platform.can_set_clock() {
            tracing::warn!(
                "ntp write-to-system ignored: {} does not let apps set the system time",
                self.env.host.platform.name()
            );
            write_to_system = false;
        }
        ntp::start(
            &self.own,
            NtpSettings {
                server: ntp.server.clone(),
                port: ntp.port,
                interval: Duration::from_secs(u64::from(ntp.interval) * 60),
                dialer_proxy: ntp.dialer_proxy.clone(),
                write_to_system,
            },
            Box::new({
                let outbounds = outbounds.clone();
                move || outbounds.env()
            }),
            self.env.clock.clone(),
            applied.stop.clone(),
        );
    }
}
