use std::future::Future;
use std::sync::Arc;

use concord_common::mesh::MeshControl;
use concord_engine::{ControllerCors, Engine, Failure, LifeTicket};
use concord_proto::ApiError;
use concord_proto::types::*;
use tokio::sync::watch;

use crate::bus::EventBus;
use crate::convert::{self, Blame, api_error};
use crate::service::ServiceInfo;
use crate::stream::Subscription;

#[cfg(unix)]
use crate::fds::AdoptedFds;

mod config;
mod lifecycle;
pub(crate) mod mesh;
mod mitm;
mod network;
mod profile;
mod provider;
pub use provider::ListedProxyProvider;
mod proxy;
#[cfg(test)]
mod tests;
mod tun;

pub use config::Reload;

/// What the process that embeds the core knows and the core cannot find out.
#[derive(Clone, Debug, Default)]
pub struct ControlOptions {
    pub privileged: bool,
    /// What the host lets the core do, such as `tun.inherited`.
    pub capabilities: Vec<String>,
    pub build: String,
    /// The core runs on its own, so the profile's `external-controller` and
    /// `secret` count; otherwise only `config.patch` sets them.
    pub profile_controller: bool,
}

/// Where the external controller listens; an empty address opens nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ControllerSettings {
    pub address: String,
    pub secret: String,
    pub cors: ControllerCors,
    /// The directory served under `/ui/`; only a profile the core owns sets it.
    pub external_ui: Option<concord_engine::ServedDir>,
}

pub struct Control {
    this: std::sync::Weak<Control>,
    engine: Arc<Engine>,
    mesh: Arc<dyn MeshControl>,
    bus: Arc<EventBus>,
    options: ControlOptions,
    /// The last failure and the lifetime it happened in; it shows only while that lifetime lasts.
    failed: watch::Sender<Option<(Option<LifeTicket>, String)>>,
    controller: watch::Sender<ControllerSettings>,
    #[cfg(unix)]
    fds: AdoptedFds,
}

fn data_error(failure: Failure) -> ApiError {
    api_error(failure, Blame::Data)
}

fn core_error(failure: Failure) -> ApiError {
    api_error(failure, Blame::Core)
}

impl Control {
    /// `engine` must have been built with `bus` as its sink.
    pub fn new(engine: Arc<Engine>, bus: Arc<EventBus>, options: ControlOptions) -> Arc<Self> {
        let mesh = engine.mesh_control();
        Self::with_mesh(engine, mesh, bus, options)
    }

    fn with_mesh(
        engine: Arc<Engine>,
        mesh: Arc<dyn MeshControl>,
        bus: Arc<EventBus>,
        options: ControlOptions,
    ) -> Arc<Self> {
        bus.attach(&engine);
        engine.set_profile_controller(options.profile_controller);
        Arc::new_cyclic(|control| Control {
            this: control.clone(),
            engine,
            mesh,
            bus,
            options,
            failed: watch::Sender::default(),
            controller: watch::Sender::new(ControllerSettings::default()),
            #[cfg(unix)]
            fds: AdoptedFds::default(),
        })
    }

    pub fn external_controller(&self) -> watch::Receiver<ControllerSettings> {
        self.controller.subscribe()
    }

    /// A host owns the profile, the selections and TUN; a dashboard may change
    /// what it can sync back, and the host learns of it from `events.watch`.
    pub fn host_owned(&self) -> bool {
        !self.options.profile_controller
    }

    pub(super) fn read_scope(&self) -> concord_engine::CallerScope {
        if self.host_owned() {
            concord_engine::CallerScope::embedded(self.engine.home(), self.options.privileged)
        } else {
            concord_engine::CallerScope::Standalone
        }
    }

    fn set_external_controller(&self, next: ControllerSettings) {
        self.engine.set_rule_stats_enabled(!next.address.is_empty());
        self.controller.send_if_modified(|current| {
            if *current == next {
                return false;
            }
            *current = next;
            true
        });
    }

    pub fn engine(&self) -> &Arc<Engine> {
        &self.engine
    }

    pub fn bus(&self) -> &Arc<EventBus> {
        &self.bus
    }

    #[cfg(unix)]
    pub fn adopted_fds(&self) -> &AdoptedFds {
        &self.fds
    }

    pub async fn shutdown(&self) {
        self.engine.shutdown().await;
    }

    fn state(&self) -> EngineStatus {
        let standing = self.engine.read_standing();
        let failed = (self.failed.borrow().clone())
            .filter(|(lifetime, _)| *lifetime == standing.lifetime)
            .map(|(_, kind)| kind);
        let state = if failed.is_some() {
            EngineState::Failed
        } else if standing.running {
            EngineState::Running
        } else if standing.configured {
            EngineState::Configured
        } else if standing.initialized {
            EngineState::Initialized
        } else {
            EngineState::Created
        };
        EngineStatus {
            state,
            kind: failed,
            faults: standing.faults.into_iter().map(convert::fault).collect(),
        }
    }

    /// Records how a request of `lifetime` ended, only while `lifetime` is current: the check
    /// holds the failure lock, and a later lifetime begins after it, so that lifetime's own
    /// record lands after this one. A success still clears its own lifetime's failure.
    fn publish(&self, lifetime: Option<LifeTicket>, failure: Option<&ApiError>) {
        self.failed.send_if_modified(|failed| match failure {
            None => failed.take_if(|(of, _)| *of == lifetime).is_some(),
            Some(_) if self.engine.life_ticket().ok() != lifetime => false,
            Some(error) => {
                *failed = Some((lifetime, error.data.kind().to_string()));
                true
            }
        });
    }

    /// The first thing a request that changes config or running state does, before it waits
    /// for anything or reads a file.
    fn life_ticket(&self) -> Result<LifeTicket, ApiError> {
        self.engine.life_ticket().map_err(|failure| match failure {
            Failure::EngineBusy(_) => core_error(failure),
            _ => ApiError::conflict("created", "core.init has not run"),
        })
    }

    fn configured(&self) -> bool {
        self.engine.is_configured()
    }

    fn require_initialized(&self) -> Result<(), ApiError> {
        if self.engine.is_initialized() {
            Ok(())
        } else {
            Err(ApiError::conflict("created", "core.init has not run"))
        }
    }

    fn require_configured(&self) -> Result<(), ApiError> {
        self.require_initialized()?;
        if self.configured() {
            Ok(())
        } else {
            Err(ApiError::conflict(
                "initialized",
                "config.apply has not run",
            ))
        }
    }

    fn output_error(err: &std::io::Error) -> ApiError {
        if err.kind() == std::io::ErrorKind::PermissionDenied {
            ApiError::invalid_field("output.file", err.to_string())
        } else {
            ApiError::internal(err.to_string())
        }
    }

    fn write_output(&self, file: &str, bytes: &[u8]) -> Result<u64, ApiError> {
        let home = self
            .engine
            .home()
            .ok_or_else(|| ApiError::conflict("created", "core.init has not run"))?;
        home.write_atomic(file, bytes)
            .map_err(|err| Self::output_error(&err))?;
        Ok(bytes.len() as u64)
    }

    fn text_result(&self, output: Output, text: String) -> Result<TextResult, ApiError> {
        match output {
            Output::Inline { .. } => Ok(TextResult {
                text: Some(text),
                file: None,
                size: None,
            }),
            Output::File { file } => {
                let size = self.write_output(&file, text.as_bytes())?;
                Ok(TextResult {
                    text: None,
                    file: Some(file),
                    size: Some(size),
                })
            }
        }
    }
}

macro_rules! method {
    ($mode:ident, rpc, $fun:ident, $params:ty, $result:ty, $event:ty) => {};
    ($mode:ident, unary, debug_crash, $params:ty, $result:ty, $event:ty) => {
        #[cfg(feature = "debug")]
        $mode!(debug_crash, $params, $result);
    };
    ($mode:ident, unary, $fun:ident, $params:ty, $result:ty, $event:ty) => {
        $mode!($fun, $params, $result);
    };
    ($mode:ident, sized, $fun:ident, $params:ty, $result:ty, $event:ty) => {
        $mode!($fun, $params, $result, room);
    };
    ($mode:ident, stream, $fun:ident, $params:ty, $result:ty, $event:ty) => {
        $mode!($fun, $params, Subscription<$result, $event>);
    };
}

macro_rules! call_handler {
    ($fun:ident, $params:ty, $output:ty $(, $room:ident)?) => {
        pub(super) fn $fun(
            control: &Control,
            params: $params,
            $($room: usize,)?
        ) -> impl Future<Output = Result<$output, ApiError>> + Send {
            control.$fun(params $(, $room)?)
        }
    };
}

macro_rules! forward {
    ($fun:ident, $params:ty, $output:ty $(, $room:ident)?) => {
        fn $fun(
            &self,
            params: $params,
            $($room: usize,)?
        ) -> impl Future<Output = Result<$output, ApiError>> + Send {
            handlers::$fun(self, params $(, $room)?)
        }
    };
}

/// Every method of the registry forwards to the handler of the same name in a child module.
/// The handler is called from `handlers`, where `ControlService` is not in scope: inside the
/// impl a missing handler would resolve to the trait method itself.
macro_rules! control_service {
    ($({ kind: $kind:ident, fun: $fun:ident, name: $name:literal, exec: $exec:ident, params: $params:ty, result: $result:ty, event: $event:ty, policy: $policy:ident, cap: $cap:ident })*) => {
        mod handlers {
            use std::future::Future;

            use concord_proto::ApiError;

            use super::Control;
            use crate::stream::Subscription;

            $( method!(call_handler, $kind, $fun, $params, $result, $event); )*
        }

        impl crate::service::ControlService for Control {
            fn info(&self) -> ServiceInfo {
                Control::info(self)
            }

            $( method!(forward, $kind, $fun, $params, $result, $event); )*
        }
    };
}

concord_proto::with_methods!(control_service);
