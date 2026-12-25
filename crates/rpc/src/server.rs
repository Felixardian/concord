use std::sync::Arc;

use concord_api::ControlService;
use concord_message::{Call, MessageChannel, ServerConfig, Service, decode, encode};
use concord_proto::types::{HelloParams, HelloResult, Limits};
use concord_proto::{ApiError, Cap, Exec, METHODS, PROTOCOL_VERSION};
use serde_json::value::RawValue;

use crate::dispatch::invoke;

pub struct Server<S: ControlService>(concord_message::Server<Methods<S>>);

impl<S: ControlService> Server<S> {
    pub fn new(service: Arc<S>) -> Self {
        Self::with_config(service, ServerConfig::default())
    }

    pub fn with_config(service: Arc<S>, config: ServerConfig) -> Self {
        let methods = Arc::new(Methods { service });
        Server(concord_message::Server::with_config(methods, config))
    }

    pub fn service(&self) -> &S {
        &self.0.service().service
    }

    pub fn max_message(&self) -> u64 {
        self.0.max_message()
    }

    pub async fn serve<C: MessageChannel>(&self, channel: C) {
        self.0.serve(channel).await;
    }
}

struct Methods<S> {
    service: Arc<S>,
}

#[derive(Clone, Copy)]
struct Hello {
    debug: bool,
}

impl<S: ControlService> Service for Methods<S> {
    type Hello = Hello;
    const HELLO: &'static str = "core.hello";

    fn route(&self, name: &str, hello: &Hello) -> Result<Exec, ApiError> {
        let Some(spec) = METHODS.iter().find(|spec| spec.name == name) else {
            return Err(ApiError::unsupported_method(name));
        };
        match spec.capability {
            Cap::Mitm if !self.service.info().features.mitm => Err(
                ApiError::unsupported_capability("mitm", "this core has no MITM"),
            ),
            Cap::Debug if !(hello.debug && self.service.info().debug) => {
                Err(ApiError::unsupported_method(name))
            }
            Cap::None | Cap::Mitm | Cap::Debug => Ok(spec.exec),
        }
    }

    fn hello(
        &self,
        params: Option<&RawValue>,
        limits: Limits,
    ) -> Result<(Hello, Vec<u8>), ApiError> {
        let params: HelloParams = decode(params)?;
        if params.protocol.min > PROTOCOL_VERSION || params.protocol.max < PROTOCOL_VERSION {
            return Err(ApiError::unsupported_capability(
                "protocol",
                format!(
                    "this core speaks protocol {PROTOCOL_VERSION}, the client {}..{}",
                    params.protocol.min, params.protocol.max
                ),
            ));
        }
        let info = self.service.info();
        let debug = params.capabilities.iter().any(|name| name == "debug") && info.debug;
        let methods = METHODS
            .iter()
            .filter(|spec| match spec.capability {
                Cap::None => true,
                Cap::Mitm => info.features.mitm,
                Cap::Debug => debug,
            })
            .map(|spec| spec.name.to_string())
            .collect();
        let result = HelloResult {
            protocol: PROTOCOL_VERSION,
            server: info.server,
            platform: info.platform,
            limits,
            methods,
            features: info.features,
            engine: info.engine,
        };
        Ok((Hello { debug }, encode(&result)?))
    }

    fn call(&self, name: &str, params: Option<Box<RawValue>>, room: usize) -> Call {
        invoke(self.service.clone(), name, params, room)
    }
}
