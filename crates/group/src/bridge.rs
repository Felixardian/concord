use std::sync::Arc;

use concord_common::Outbound;
use concord_config::ConfigError;
use concord_config::builtin::Builtin;
use concord_config::proxy::{Capabilities, ProxyDef, parse_proxy};
use concord_proxy::{BuildCtx, build_outbound, builtin};
use serde_json::{Map, Value};

use crate::deps::NodeFactory;

/// Builds nodes with the real protocol crate.
pub struct ProxyFactory {
    ctx: BuildCtx,
    capabilities: Capabilities,
}

impl ProxyFactory {
    pub fn new(ctx: BuildCtx, capabilities: Capabilities) -> Self {
        ProxyFactory { ctx, capabilities }
    }
}

impl NodeFactory for ProxyFactory {
    fn builtin(&self, which: Builtin) -> Arc<dyn Outbound> {
        match which {
            Builtin::Direct | Builtin::Compatible => builtin::direct(
                which.name(),
                which.kind(),
                self.ctx.loopback.clone(),
                self.ctx.tasks.clone(),
            ),
            Builtin::Reject
            | Builtin::RejectDrop
            | Builtin::RejectReply(_)
            | Builtin::Pass
            | Builtin::PassRule => builtin::reject(which.name(), which.kind()),
        }
    }

    fn attach(&self, env: &concord_common::DialEnv) {
        self.ctx.underlay.bind(env);
    }

    fn build_def(&self, def: &ProxyDef) -> Result<Arc<dyn Outbound>, ConfigError> {
        build_outbound(def, &self.ctx).map_err(|err| ConfigError::new(err.to_string()))
    }

    fn build_map(
        &self,
        map: &Map<String, Value>,
        parsed: &mut dyn FnMut(&mut ProxyDef),
    ) -> Result<Arc<dyn Outbound>, ConfigError> {
        let mut def = parse_proxy(map, &self.capabilities)?;
        parsed(&mut def);
        self.build_def(&def)
    }
}
