use std::net::SocketAddr;
use std::sync::Arc;

use concord_common::{FlowHandler, Tasks};
use concord_config::general::Credential;
use concord_inbound::{ListenSpec, Listeners, NamedListener, PlatformTransparent, TlsDialer};
use concord_platform::Platform;
use concord_tunnel::Runtime;

use super::status::Status;
use crate::dns_server::{DnsServer, Endpoint};
use crate::faults::{Service, ServiceFault};
use crate::inbounds::Inbounds;

/// The proxy listeners, and what the host has of them, which an apply keeps.
pub(crate) struct ListenerSet {
    status: Arc<Status>,
    tasks: Tasks,
    open: Listeners,
    credential: Option<(String, String)>,
    system_proxy: Option<SocketAddr>,
}

impl ListenerSet {
    pub(super) fn new(platform: Arc<dyn Platform>, status: Arc<Status>, tasks: Tasks) -> Self {
        Self {
            status,
            tasks,
            open: Listeners::new(platform, Arc::new(PlatformTransparent)),
            credential: None,
            system_proxy: None,
        }
    }

    /// Taken at the next hand-over, as is the system proxy's address.
    pub(super) fn set_credential(&mut self, line: &str) {
        self.credential = Credential::parse(line).map(|c| (c.user, c.pass));
    }

    pub(super) fn system_proxy(&self) -> Option<SocketAddr> {
        self.system_proxy
    }

    pub(super) fn set_system_proxy(&mut self, addr: Option<SocketAddr>) {
        self.system_proxy = addr;
    }

    /// The ports this drops stop admitting before what it admits is in force on the rest.
    pub(super) async fn hand_over(
        &mut self,
        spec: ListenSpec,
        inbounds: &Inbounds,
        tls: Option<Arc<dyn TlsDialer>>,
        handler: Arc<dyn FlowHandler>,
        serving: Tasks,
    ) {
        let spec = ListenSpec {
            host_credential: self.credential.clone(),
            ..spec
        };
        let mut named = inbounds.listeners.clone();
        let mixed_port = spec.mixed_port.unwrap_or(0);
        let entry = self.system_proxy;
        named.extend(entry.map(|addr| NamedListener::system_proxy(addr, mixed_port)));
        let errors = self
            .open
            .reconcile_with(&spec, named, handler, tls, serving)
            .await;
        for error in &errors {
            tracing::error!("{error}");
        }
        let failed = errors.iter().map(|error| {
            ServiceFault::listener(
                &error.id,
                error.addr.clone(),
                error.source.kind(),
                error.to_string(),
            )
        });
        let faults = failed.chain(inbounds.unbuilt.iter().cloned()).collect();
        self.status.services.set_listeners(faults);
    }

    pub(super) async fn stop(&mut self) {
        self.open.stop_all(&self.tasks).await;
        self.system_proxy = None;
        self.status.services.set_listeners(Vec::new());
    }
}

/// `dns.listen` follows the config in force, not the run: it is open before the first health
/// check or provider load, which may resolve through it.
pub(crate) struct DnsListen {
    status: Arc<Status>,
    tasks: Tasks,
    endpoint: Endpoint,
    server: Option<DnsServer>,
}

impl DnsListen {
    pub(super) fn new(endpoint: Endpoint, status: Arc<Status>, tasks: Tasks) -> Self {
        Self {
            status,
            tasks,
            endpoint,
            server: None,
        }
    }

    pub(super) async fn sync(&mut self, address: &str, mark: u32, runtime: &Arc<Runtime>) {
        if let Some(running) = &self.server
            && running.address() == address
            && running.mark() == mark
        {
            running.set_config(runtime.clone());
            return;
        }
        self.stop().await;
        if address.is_empty() {
            return;
        }
        let endpoint = self.endpoint.clone();
        match DnsServer::start(address, mark, runtime.clone(), &self.tasks, endpoint) {
            Ok(started) => {
                tracing::info!("DNS server listening at: {address}");
                self.server = Some(started);
            }
            Err(err) => {
                let message = format!("Start DNS server error: {err}");
                tracing::error!("{message}");
                self.status.services.set_dns(Some(ServiceFault {
                    service: Service::Dns,
                    address: address.to_string(),
                    kind: err.kind(),
                    message,
                }));
            }
        }
    }

    pub(super) async fn stop(&mut self) {
        if let Some(server) = self.server.take() {
            server.stop().await;
        }
        self.status.services.set_dns(None);
    }
}
