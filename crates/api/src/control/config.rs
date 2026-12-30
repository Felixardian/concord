use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use concord_common::mesh::InboundPorts;
use concord_common::{CoreOptions, Origin};
use concord_engine::{
    ControllerCors, ControllerPatch, Credential, Failure, GeneralPatch, GeoPatch, IpCidr, Legacy,
    LifeTicket, OnCommitted, Outcome, PeerAdmission, ProfileSource, SetupRequest,
    TunPatch as EngineTunPatch, UpdateRequest, inbound_table, ops,
};
use concord_proto::ApiError;
use concord_proto::types::*;

use super::{Control, ControllerSettings, core_error, data_error};
use crate::convert;

/// What `reload_profile_as` reads.
pub enum Reload {
    Text(String),
    Path(String),
    /// The file the core was started with, or the working profile.
    Started,
}

fn credentials(lines: Vec<String>) -> Result<Vec<Credential>, ApiError> {
    let users: Option<_> = lines.iter().map(|line| Credential::parse(line)).collect();
    users.ok_or_else(|| ApiError::invalid_field("authentication", "a line is not `user:password`"))
}

fn hours(hours: i64) -> Result<u32, ApiError> {
    u32::try_from(hours).map_err(|_| {
        ApiError::invalid_field(
            "geoUpdateInterval",
            format!("{hours} is not a number of hours"),
        )
    })
}

fn geo_links(links: BTreeMap<String, String>) -> Result<GeoPatch, ApiError> {
    GeoPatch::parse(links).map_err(|err| ApiError::invalid_field("geoxUrl", err.to_string()))
}

fn core_options(options: Options) -> CoreOptions {
    CoreOptions {
        test_url: concord_common::TestUrl::new(&options.test_url),
        skip_cert_verify: options.skip_cert_verify,
        delay_test_timeout: options.delay_test_timeout,
        mitm_capture: options.mitm_capture,
        mitm_trusted_ca: options.mitm_trusted_ca,
        memory_watchdog: options.memory_watchdog,
        memory_limit: options.memory_limit,
        memory_safety_margin: options.memory_safety_margin,
        memory_report_only: options.memory_report_only,
    }
}

impl Control {
    /// What a reload that names no profile reads again, as mihomo's does.
    pub fn set_started_from(&self, config: Option<PathBuf>) {
        let file = config.map(|path| (self.read_scope(), path));
        self.engine.set_started_from(file);
    }

    /// Startup CLI watchdog defaults (`concord run`): lower precedence than explicit host patches,
    /// higher than profile YAML, and preserved across `SIGHUP` and controller reloads.
    pub fn set_cli_watchdog_options(&self, options: Options) {
        self.engine.set_cli_watchdog_options(&core_options(options));
    }

    /// mihomo's `PUT /configs` for a core running on its own: the profile
    /// replaces the working `config.yaml` whole, after it validates, and is
    /// applied as `concord run` applies it. A path must be absolute and inside
    /// the home directory, as mihomo's safe paths are by default.
    pub async fn reload_profile_as(
        &self,
        origin: Origin,
        reload: Reload,
    ) -> Result<ConfigApplyResult, ApiError> {
        self.reload_profile_forcing(origin, reload, true).await
    }

    /// `PUT /configs`: without `force` the global ports and LAN settings stay as they are.
    pub async fn reload_profile_forcing(
        &self,
        origin: Origin,
        reload: Reload,
        force: bool,
    ) -> Result<ConfigApplyResult, ApiError> {
        let ticket = self.life_ticket()?;
        self.require_initialized()?;
        if self.host_owned() {
            return Err(ApiError::unsupported_capability(
                "profile_reload",
                "the host owns the profile",
            ));
        }
        let source = match reload {
            Reload::Started => ProfileSource::Started,
            Reload::Text(text) => ProfileSource::Text(text.into_bytes()),
            Reload::Path(path) => {
                if !Path::new(&path).is_absolute() {
                    return Err(ApiError::invalid_field(
                        "path",
                        "path is not a absolute path",
                    ));
                }
                let file = self
                    .engine
                    .read_profile_file(path)
                    .await
                    .map_err(|failure| ApiError::invalid_field("path", failure.to_string()))?;
                ProfileSource::File(file)
            }
        };
        let profile_error = |failure: Failure| match failure {
            Failure::Open { .. } => ApiError::internal(failure.to_string()),
            Failure::Config(err) => ApiError::invalid_field("profile", err.to_string()),
            failure => core_error(failure),
        };
        let params = ApplySetup::default();
        self.config_apply_with(ticket, origin, source, params, profile_error, !force)
            .await
    }

    pub async fn config_apply_as(
        &self,
        origin: Origin,
        params: ConfigApplyParams,
    ) -> Result<ConfigApplyResult, ApiError> {
        let ticket = self.life_ticket()?;
        let (source, setup) = match params.source {
            ApplySource::Whole {
                path,
                sha256,
                setup,
            } => (ProfileSource::Whole { path, sha256 }, setup),
            ApplySource::Fallback { reason, setup } => (ProfileSource::Fallback { reason }, setup),
            ApplySource::Replay(ReplaySource { platform, legacy }) => {
                let PlatformInput {
                    host,
                    mitm_trusted_ca,
                } = platform;
                let setup = ApplySetup {
                    host: Some(HostSettings {
                        host_credential: Some(host.host_credential.unwrap_or_default()),
                        secret: host.secret.filter(|secret| !secret.is_empty()),
                        ..HostSettings::default()
                    }),
                    options: Options {
                        mitm_trusted_ca: mitm_trusted_ca.clone(),
                        ..Options::default()
                    },
                    ..ApplySetup::default()
                };
                let legacy = legacy.map(|legacy| {
                    let inbound = legacy.tailscale_inbound.unwrap_or_default();
                    Legacy {
                        selected: legacy.selection,
                        options: core_options(Options {
                            mitm_trusted_ca,
                            ..legacy.options
                        }),
                        tailscale_inbound: (inbound.tcp, inbound.udp),
                        controller: ControllerPatch {
                            address: host.external_controller,
                            cors: host.external_controller_cors.map(controller_cors),
                            secret: None,
                        },
                    }
                });
                (ProfileSource::Replay { legacy }, setup)
            }
        };
        self.config_apply_with(ticket, origin, source, setup, core_error, false)
            .await
    }

    async fn config_apply_with(
        &self,
        ticket: LifeTicket,
        origin: Origin,
        source: ProfileSource,
        params: ApplySetup,
        error: impl FnOnce(Failure) -> ApiError,
        keep_listener_settings: bool,
    ) -> Result<ConfigApplyResult, ApiError> {
        self.require_initialized()?;
        let _answering = self.engine.hold_first_loads();
        let mut host = params.host.unwrap_or_default();
        let host_credential = host.host_credential.take();
        let admission = PeerAdmission {
            host_ports: self.host_peer_ports(params.tailscale_inbound)?,
            keep_listener_settings,
            host_controller: controller_patch(host),
            selection_seq: params.selection_seq,
            label: params.label,
        };
        let installed = self
            .engine
            .setup(
                ticket,
                origin,
                SetupRequest {
                    source,
                    selected: params.selection,
                    options: core_options(params.options),
                },
                host_credential,
                Some(self.on_committed(ticket)),
                admission,
            )
            .await
            .map_err(error)?;
        Ok(ConfigApplyResult {
            warnings: installed
                .warnings
                .into_iter()
                .map(convert::warning)
                .collect(),
            replaced: installed.replaced.map(convert::picks),
        })
    }

    /// Settles the commit on its own task, so a request that goes away leaves nothing undone.
    fn on_committed(&self, ticket: LifeTicket) -> OnCommitted {
        let control = self.this.clone();
        Box::new(move |outcome| {
            if let Some(control) = control.upgrade() {
                control.settle(ticket, outcome);
            }
        })
    }

    /// The ports a host's request opens to tailnet peers. A core that owns its profile reads
    /// them from the profile, whatever a request says.
    fn host_peer_ports(&self, table: Option<TailscaleInbound>) -> Result<InboundPorts, ApiError> {
        if !self.host_owned() {
            return Ok(InboundPorts::default());
        }
        let table = table.unwrap_or_default();
        inbound_table("tailscaleInbound", &table.tcp, &table.udp)
            .map_err(|err| ApiError::invalid_field("tailscaleInbound", err.to_string()))
    }

    /// Publishes how `ticket`'s commit ended and the controller it leaves listening.
    fn settle(&self, ticket: LifeTicket, outcome: Outcome<'_>) {
        match outcome {
            Outcome::Installed {
                general,
                external_ui,
            } => {
                self.bus.gate().set_level(general.log_level);
                self.set_external_controller(ControllerSettings {
                    address: general.external_controller.clone(),
                    secret: general.secret.clone(),
                    cors: general.external_controller_cors.clone(),
                    external_ui: external_ui.cloned(),
                });
                self.publish(Some(ticket), None);
            }
            Outcome::Failed(failure) => {
                self.publish(Some(ticket), Some(&ApiError::internal(failure.to_string())));
            }
        }
    }

    pub async fn config_update_as(
        &self,
        origin: Origin,
        request: UpdateRequest,
    ) -> Result<ChangeSeq, ApiError> {
        let ticket = self.life_ticket()?;
        self.require_configured()?;
        self.commit_config_update(ticket, origin, request).await
    }

    pub(super) async fn config_patch(
        &self,
        params: ConfigPatchParams,
    ) -> Result<ChangeSeq, ApiError> {
        let ticket = self.life_ticket()?;
        let ConfigPatchParams {
            tun,
            allow_lan,
            bind_address,
            lan_allowed_ips,
            lan_disallowed_ips,
            mixed_port,
            find_process_mode,
            mode,
            log_level,
            ipv6,
            tcp_concurrent,
            mut host,
            unified_delay,
            authentication,
            geo_auto_update,
            geo_update_interval,
            geox_url,
            options,
        } = params;
        let request = UpdateRequest {
            host_credential: host.host_credential.take(),
            controller: controller_patch(host),
            general: GeneralPatch {
                tun: tun.map(|tun| EngineTunPatch {
                    enable: tun.enable,
                    device: tun.device,
                    auto_route: tun.auto_route,
                }),
                allow_lan,
                bind_address,
                lan_allowed_ips: prefixes(lan_allowed_ips)?,
                lan_disallowed_ips: prefixes(lan_disallowed_ips)?,
                mixed_port,
                find_process_mode: find_process_mode.map(convert::engine_lookup),
                mode: mode.map(convert::engine_mode),
                log_level: log_level.map(convert::engine_level),
                ipv6,
                tcp_concurrent,
                unified_delay,
                authentication: authentication.map(credentials).transpose()?,
                geo_auto_update,
                geo_update_interval: geo_update_interval.map(hours).transpose()?,
                geox_url: geo_links(geox_url)?,
            },
            options: options.map(core_options),
        };
        self.require_configured()?;
        self.commit_config_update(ticket, Origin::Host, request)
            .await
    }

    async fn commit_config_update(
        &self,
        ticket: LifeTicket,
        origin: Origin,
        request: UpdateRequest,
    ) -> Result<ChangeSeq, ApiError> {
        let on_committed = self.on_committed(ticket);
        let seq = self
            .engine
            .update_with(ticket, origin, request, Some(on_committed))
            .await
            .map_err(core_error)?;
        Ok(ChangeSeq { seq })
    }

    pub(super) async fn config_apply(
        &self,
        params: ConfigApplyParams,
    ) -> Result<ConfigApplyResult, ApiError> {
        self.config_apply_as(Origin::Host, params).await
    }

    pub(super) async fn config_general(&self, _params: Empty) -> Result<GeneralState, ApiError> {
        self.require_configured()?;
        self.engine
            .general()
            .await
            .map(convert::general_state)
            .ok_or_else(|| ApiError::conflict("initialized", "config.apply has not run"))
    }

    pub(super) async fn config_validate(
        &self,
        params: ConfigValidateParams,
    ) -> Result<ConfigValidateResult, ApiError> {
        let context = self.engine.load_context();
        let message = ops::validate_config(self.read_scope(), params.profile.path, context)
            .await
            .map_err(data_error)?;
        Ok(ConfigValidateResult {
            issues: message.into_iter().map(Issue::message).collect(),
        })
    }

    pub(super) async fn config_decrypt(
        &self,
        params: ConfigDecryptParams,
    ) -> Result<TextResult, ApiError> {
        let text = ops::decrypt_config(self.read_scope(), params.profile.path, params.key)
            .await
            .map_err(data_error)?;
        self.text_result(params.output, text)
    }
}

fn controller_patch(host: HostSettings) -> ControllerPatch {
    let HostSettings {
        external_controller,
        secret,
        external_controller_cors,
        host_credential: _,
    } = host;
    ControllerPatch {
        address: external_controller,
        cors: external_controller_cors.map(controller_cors),
        secret,
    }
}

fn controller_cors(cors: ControllerCorsPatch) -> ControllerCors {
    ControllerCors::or_defaults(cors.allow_origins, cors.allow_private_network)
}

fn prefixes(texts: Option<Vec<String>>) -> Result<Option<Vec<IpCidr>>, ApiError> {
    texts
        .map(|texts| {
            texts
                .iter()
                .map(|text| {
                    text.parse()
                        .map_err(|_| ApiError::invalid_params(format!("invalid prefix: {text}")))
                })
                .collect()
        })
        .transpose()
}
