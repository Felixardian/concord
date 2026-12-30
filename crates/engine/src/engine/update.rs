use std::net::SocketAddr;
use std::sync::Arc;

use concord_common::{Change, CoreOptions, Origin};

use super::{Engine, Exclusive, Outcome};
use crate::LifeTicket;
use crate::accepted::GeneralPatch;
use crate::apply::Applied;
use crate::error::Failure;

#[derive(Default)]
pub struct UpdateRequest {
    pub general: GeneralPatch,
    /// `user:pass`; empty clears it.
    pub host_credential: Option<String>,
    pub options: Option<CoreOptions>,
    /// Where a host's controller listens; only saved here, the controller is the host's.
    pub controller: crate::accepted::ControllerPatch,
}

impl From<GeneralPatch> for UpdateRequest {
    fn from(general: GeneralPatch) -> Self {
        UpdateRequest {
            general,
            ..UpdateRequest::default()
        }
    }
}

/// `current` with what `options` sets: an empty test URL or a zero timeout, and an absent
/// watchdog value, keep what `current` has.
pub(crate) fn merge_onto(mut current: CoreOptions, options: &CoreOptions) -> CoreOptions {
    if options.test_url.is_some() {
        current.test_url.clone_from(&options.test_url);
    }
    if options.delay_test_timeout != 0 {
        current.delay_test_timeout = options.delay_test_timeout;
    }
    current.skip_cert_verify = options.skip_cert_verify;
    current.mitm_capture = options.mitm_capture;
    current.mitm_trusted_ca.clone_from(&options.mitm_trusted_ca);
    if options.memory_watchdog.is_some() {
        current.memory_watchdog = options.memory_watchdog;
    }
    if options.memory_limit.is_some() {
        current.memory_limit = options.memory_limit;
    }
    if options.memory_safety_margin.is_some() {
        current.memory_safety_margin = options.memory_safety_margin;
    }
    if options.memory_report_only.is_some() {
        current.memory_report_only = options.memory_report_only;
    }
    current
}

impl Engine {
    pub fn set_cli_watchdog_options(&self, options: &concord_common::CoreOptions) {
        self.memory.set_startup(options);
    }

    pub(super) fn merge_options(
        &self,
        options: &concord_common::CoreOptions,
    ) -> concord_common::CoreOptions {
        merge_onto((**self.env.options.current.load()).clone(), options)
    }

    /// Installs what an apply does not publish with its MITM section.
    pub(super) fn install_merged_options(&self, merged: concord_common::CoreOptions) {
        self.mitm.set_capture(merged.mitm_capture);
        self.env.options.current.store(Arc::new(merged));
    }

    /// Hands the watchdog over around the install, as a reload does: the one in force never
    /// samples once options it was not started from are in.
    fn patch_options(&self, options: &concord_common::CoreOptions, applied: &Applied) {
        let merged = self.merge_options(options);
        let running = self.is_running();
        let config = self.memory.wanted(running, &merged, &applied.general);
        let watchdog = self.memory.prepare(config);
        self.memory.retire(&watchdog);
        self.mitm.set_trusted_ca(merged.mitm_trusted_ca.clone());
        self.install_merged_options(merged);
        self.memory.start(watchdog);
    }

    pub(super) fn sync_watchdog(&self, applied: &Applied) {
        let options = self.env.options.current.load();
        let running = self.is_running();
        let config = self.memory.wanted(running, &options, &applied.general);
        self.memory.apply(config);
    }

    /// Returns the change it made, or the last change when it made none. Once the request is
    /// read, the update is the commit task's: a caller that goes away leaves it to finish.
    pub async fn update_with(
        self: &Arc<Self>,
        ticket: LifeTicket,
        origin: Origin,
        request: UpdateRequest,
        on_committed: Option<super::OnCommitted>,
    ) -> Result<u64, Failure> {
        let mut state = self.admitted(ticket).await?;
        if state.applied.is_none() {
            return Err(Failure::core("config is not applied"));
        }
        let engine = Arc::clone(self);
        self.hand_over(async move {
            let committed = engine
                .commit_update(&mut state, origin, request, on_committed)
                .await;
            engine.publish_standing();
            drop(state);
            committed
        })
        .await
    }

    /// Checks `next` and saves what `request` changes in the home the config in force was accepted
    /// in; refused or not saved, nothing changes. `next` takes the controller this leaves in force.
    async fn save_update(
        &self,
        next: &mut Applied,
        request: &UpdateRequest,
        system_proxy: Option<SocketAddr>,
    ) -> Result<(), Failure> {
        let mut accepted = self.config.target.lock().await;
        let saved = accepted.as_ref().map(|target| {
            let mut header = target.header.clone();
            let settings = &mut header.settings;
            settings.general.merge(&request.general);
            if let Some(options) = &request.options {
                settings.options = CoreOptions {
                    mitm_trusted_ca: None,
                    ..merge_onto(settings.options.clone(), options)
                };
            }
            request.controller.fold(&mut settings.controller);
            header
        });
        let listens = saved
            .as_ref()
            .and_then(|header| header.settings.controller.listens());
        let controller = match saved.as_ref().filter(|_| request.controller.touches()) {
            Some(_) => listens.map_or("", |(address, _)| address),
            None => &next.general.external_controller,
        };
        super::peer_ports::refuse_own_ports(next, controller, system_proxy)?;
        if let (Some(target), Some(header)) = (accepted.as_mut(), saved) {
            target.commit(header).await?;
            if request.controller.touches() {
                (target.header.settings.controller.clone()).listen_in(&mut next.general);
            }
        }
        Ok(())
    }

    async fn commit_update(
        &self,
        state: &mut Exclusive,
        origin: Origin,
        request: UpdateRequest,
        on_committed: Option<super::OnCommitted>,
    ) -> Result<u64, Failure> {
        let applied = state.applied.as_ref();
        let mut next = applied.expect("checked before hand-over").clone();
        request.general.assign(&mut next.general, &mut next.tun);
        let system_proxy = state.listeners.system_proxy();
        let saved = self.save_update(&mut next, &request, system_proxy).await;
        if let Err(failure) = saved {
            if let Some(on_committed) = on_committed {
                on_committed(Outcome::Failed(&failure));
            }
            return Err(failure);
        }
        Ok(self
            .install_update(state, origin, next, request, on_committed)
            .await)
    }

    async fn install_update(
        &self,
        state: &mut Exclusive,
        origin: Origin,
        mut next: Applied,
        request: UpdateRequest,
        on_committed: Option<super::OnCommitted>,
    ) -> u64 {
        let old = state.applied.as_ref().expect("checked before hand-over");
        let before = self.settings(old);
        let (mode, ipv6) = (old.general.mode, old.general.ipv6);
        let general = &next.general;
        let mut live = self.env.tunnel.live();
        let UpdateRequest {
            general: patch,
            host_credential,
            options,
            controller: _,
        } = &request;
        let GeneralPatch {
            tun,
            find_process_mode,
            mode: mode_set,
            unified_delay,
            geox_url,
            // Taken from `next`: the listeners, the dial flags and the resources.
            allow_lan: _,
            bind_address: _,
            lan_allowed_ips: _,
            lan_disallowed_ips: _,
            mixed_port: _,
            authentication: _,
            log_level: _,
            ipv6: _,
            tcp_concurrent: _,
            geo_auto_update: _,
            geo_update_interval: _,
        } = patch;
        if find_process_mode.is_some() {
            live.find_process_mode = general.find_process_mode;
        }
        if mode_set.is_some() {
            live.mode = general.mode;
        }
        self.env.tunnel.set_live(live);
        if unified_delay.is_some() {
            self.env.options.set_unified_delay(general.unified_delay);
        }
        if let Some(runtime) = self.runtime() {
            runtime.dns.set_ipv6(general.ipv6);
            runtime
                .outbounds
                .set_dial_flags(general.tcp_concurrent, general.ipv6);
            self.env
                .mesh
                .set_dial_flags(general.tcp_concurrent, general.ipv6);
        }
        if let Some(line) = host_credential {
            state.listeners.set_credential(line);
        }
        match options {
            Some(options) => self.patch_options(options, &next),
            None => self.sync_watchdog(&next),
        }
        self.reconcile_listeners(&mut state.listeners, &mut state.tun, &next)
            .await;
        // The fault is the service's to report; what was asked for stays saved.
        let tun_on = tun.as_ref().is_some_and(|tun| tun.enable);
        if tun_on && self.tun_fault().is_some() {
            next.tun.enable = false;
        }
        let general = &next.general;
        self.resources.patch(general, geox_url);
        if general.ipv6 != ipv6 {
            self.route.reset();
        } else if general.mode != mode {
            self.route.moved();
        }
        // The controller takes what the patch left in force before the patch is announced.
        if let Some(on_committed) = on_committed {
            on_committed(Outcome::Installed {
                general,
                external_ui: next.external_ui.as_ref(),
            });
        }
        let changed = before != self.settings(&next);
        let mut changes = self.config.changes.lock().await;
        let applied = state.applied.insert(next);
        if changed {
            let general = Box::new(self.general_view(applied, changes.last() + 1));
            changes.publish(origin, Change::General(general));
        }
        changes.last()
    }
}
