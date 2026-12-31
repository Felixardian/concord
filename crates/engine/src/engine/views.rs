use std::sync::Arc;
use std::time::Duration;

use concord_common::stream_buffer::StreamBuffer;
use concord_common::sync::lock;
use concord_common::{Excerpt, PacketBuf, RouteView};
use concord_tun::Congestion;

use super::{Applied, Engine};
use crate::accepted::Target;
use crate::faults::ServiceFault;
use crate::lan;
use crate::probe::{OutboundIpResult, ServiceItem};
use crate::views::{
    Capabilities, Features, GeneralView, ListedRule, MemoryDetail, MemoryStats, RuleView, TunView,
    WarningView,
};

impl Engine {
    pub fn memory_stats(&self) -> MemoryStats {
        MemoryStats {
            rss: concord_platform::resident_memory(),
            ..Default::default()
        }
    }

    pub async fn extended_memory_stats(self: &Arc<Self>, detail: bool) -> Option<MemoryStats> {
        let ticket = self.life_ticket().ok()?;
        if !self.is_initialized() {
            return None;
        }
        let engine = self.clone();
        let stats = self
            .own
            .spawn_blocking(move || {
                engine.life.still(ticket).ok()?;
                Some(engine.sample_memory(detail))
            })
            .await
            .ok()??;
        self.life.still(ticket).ok()?;
        Some(stats)
    }

    fn sample_memory(&self, detail: bool) -> MemoryStats {
        let runtime = self.runtime();
        let (rss, process) = if detail {
            concord_platform::process_memory()
        } else {
            (concord_platform::resident_memory(), Default::default())
        };
        let shared_idle_bytes = PacketBuf::shared_bytes()
            .and_then(|packet| packet.checked_add(StreamBuffer::shared_bytes()?));
        MemoryStats {
            rss,
            shared_idle_bytes,
            program_estimated_bytes: runtime.as_ref().map(|r| r.program.memory_estimate()),
            main_table_bytes: runtime.as_ref().and_then(|r| r.program.main_table_bytes()),
            mitm: self.mitm.memory_usage(detail),
            detail: detail.then(|| {
                let metrics = self.own.metrics();
                MemoryDetail {
                    main_rules: runtime.as_ref().map(|r| r.program.len()),
                    process: (process != Default::default()).then_some(process),
                    providers: runtime.as_ref().and_then(|r| r.program.provider_memory()),
                    geo: runtime
                        .as_ref()
                        .map(|r| r.geo.memory_usage())
                        .filter(|geo| *geo != Default::default()),
                    dns: runtime.as_ref().map(|r| r.dns.memory_usage()),
                    connections: self.env.tunnel.connection_memory(),
                    tun: self.tun_stats(),
                    workers: metrics.num_workers(),
                    alive_tasks: metrics.num_alive_tasks(),
                    global_queue_depth: metrics.global_queue_depth(),
                }
            }),
        }
    }

    pub fn capabilities(&self) -> Capabilities {
        let config = concord_config::Capabilities::of_build(self.env.host.platform);
        Capabilities {
            implementation: concord_common::CORE_NAME,
            version: crate::VERSION,
            proxy_types: concord_config::proxy::proxy_type_names().collect(),
            transports: concord_config::proxy::TRANSPORTS.to_vec(),
            rule_types: config.rule_types,
            ss_plugins: concord_config::proxy::SS_PLUGINS.to_vec(),
            congestion_controllers: Congestion::NAMES.to_vec(),
            features: Features {
                mitm: true,
                ech: true,
                system_stack: false,
            },
        }
    }

    pub async fn general(&self) -> Option<GeneralView> {
        let state = self.config.turn.lock().await;
        let applied = state.applied.as_ref()?;
        let target = self.config.target.lock().await;
        let seq = self.config.changes.lock().await.last();
        Some(GeneralView {
            picks: target.as_ref().map(Target::picks),
            ..self.general_view(applied, seq)
        })
    }

    pub(super) fn general_view(&self, applied: &Applied, seq: u64) -> GeneralView {
        GeneralView {
            seq,
            selections: self
                .outbounds()
                .map(|outbounds| outbounds.selections())
                .unwrap_or_default(),
            ..self.settings(applied)
        }
    }

    /// The settings alone, for telling whether a patch moved one: no `seq` and no picks, which
    /// change without it.
    pub(super) fn settings(&self, applied: &Applied) -> GeneralView {
        let general = &applied.general;
        let urls = self.resources.geo().urls.load();
        GeneralView {
            seq: 0,
            port: general.listen.port,
            socks_port: general.listen.socks_port,
            redir_port: general.listen.redir_port,
            tproxy_port: general.listen.tproxy_port,
            mixed_port: general.listen.mixed_port,
            allow_lan: general.listen.allow_lan,
            bind_address: general.listen.bind_address.clone(),
            lan_allowed_ips: lan::texts(&general.listen.lan_allowed_ips),
            lan_disallowed_ips: lan::texts(&general.listen.lan_disallowed_ips),
            users: users_of(general),
            skip_auth_prefixes: general
                .listen
                .skip_auth_prefixes
                .iter()
                .map(ToString::to_string)
                .collect(),
            mode: general.mode,
            log_level: general.log_level,
            ipv6: general.ipv6,
            tcp_concurrent: general.tcp_concurrent,
            unified_delay: general.unified_delay,
            find_process_mode: general.find_process_mode,
            interface_name: general.interface_name.clone(),
            routing_mark: general.routing_mark,
            sniffing: applied.sniffing,
            global_ua: general.global_ua.clone(),
            keep_alive_idle: general.keep_alive_idle,
            keep_alive_interval: general.keep_alive_interval,
            disable_keep_alive: general.disable_keep_alive,
            geo_auto_update: general.geo_auto_update,
            geo_update_interval: general.geo_update_interval,
            geox_url: urls
                .entries()
                .map(|(key, url)| (key, url.to_string()))
                .to_vec(),
            tun: TunView {
                enable: applied.tun.enable,
                device: applied.tun.device.clone(),
                auto_route: applied.tun.auto_route,
                auto_detect_interface: applied.tun.auto_detect_interface,
                dns_hijack: applied.tun.dns_hijack.clone(),
                mtu: applied.tun.mtu,
            },
            selections: Vec::new(),
            fell_back: applied.fell_back,
            picks: None,
        }
    }

    pub fn rules(&self) -> Vec<RuleView> {
        let Some(runtime) = self.runtime() else {
            return Vec::new();
        };
        let activity = runtime.program.rules_activity();
        runtime
            .program
            .rules()
            .zip(activity)
            .map(|((rule, target), stats)| RuleView {
                kind: rule.type_name.to_string(),
                payload: rule.payload.to_string(),
                target: target.to_string(),
                disabled: stats.disabled,
                hit_count: stats.hit_count,
                hit_at: stats.hit_at,
                miss_count: stats.miss_count,
                miss_at: stats.miss_at,
            })
            .collect()
    }

    /// The excerpt of the rules without its first `offset`, and how many its limit leaves out.
    pub fn listed_rules(&self, of: &Excerpt, offset: u32) -> (Vec<ListedRule>, Option<u32>) {
        let Some(runtime) = self.runtime() else {
            return Default::default();
        };
        let rules = runtime.program.rules().enumerate();
        let found = rules.filter(|(_, (rule, target))| {
            [rule.type_name, rule.payload, target]
                .iter()
                .any(|text| of.has(text))
        });
        let (found, more) = of.take(found.skip(offset as usize));
        let found = found.into_iter().map(|(index, (rule, target))| ListedRule {
            index,
            kind: rule.type_name,
            payload: rule.payload.to_string(),
            target: target.to_string(),
        });
        (found.collect(), more)
    }

    pub fn set_rule_stats_enabled(&self, enabled: bool) {
        let mut settings = lock(&self.runtime_settings);
        settings.rule_stats = enabled;
        let moved = self
            .runtime()
            .is_some_and(|runtime| runtime.program.set_stats_enabled(enabled));
        drop(settings);
        if moved {
            self.route.moved();
        }
    }

    pub fn disable_rules(&self, updates: &[(usize, bool)]) {
        if let Some(runtime) = self.runtime()
            && runtime.program.set_disabled(updates.iter().copied())
        {
            self.route.moved();
        }
    }

    pub fn warnings(&self) -> Vec<WarningView> {
        self.config.warnings().read()
    }

    pub fn route_view(&self) -> RouteView {
        self.route.view()
    }

    /// Services asked to run that did not start, as of the last apply, update, start or stop,
    /// and the mesh node in service while it has failed.
    pub fn faults(&self) -> Vec<ServiceFault> {
        self.status.faults()
    }

    pub fn tun_fault(&self) -> Option<ServiceFault> {
        self.status.services.tun()
    }

    pub async fn probe_outbound_ip(
        &self,
        proxy: String,
        urls: Vec<String>,
        timeout: Option<Duration>,
        reuse: Option<String>,
    ) -> OutboundIpResult {
        let reuse = reuse.as_deref();
        self.prober.outbound_ip(&proxy, &urls, timeout, reuse).await
    }

    pub async fn probe_services(
        &self,
        proxy: String,
        names: Vec<String>,
        timeout: Option<Duration>,
    ) -> Vec<ServiceItem> {
        self.prober.services(&proxy, &names, timeout).await
    }
}

fn users_of(general: &concord_config::general::General) -> Vec<String> {
    general
        .authentication
        .iter()
        .map(|credential| credential.user.clone())
        .collect()
}
