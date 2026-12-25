use std::io;
use std::num::NonZeroUsize;
use std::sync::{Arc, Weak};

use concord_embed::EmbedOptions;
use concord_engine::{Engine, HostProfile};

use crate::platform::IosPlatform;

const CAPABILITIES: &[&str] = &["tun.inherited"];

pub const DEFAULT_WORKERS: NonZeroUsize = NonZeroUsize::new(2).unwrap();

pub struct Core {
    embedded: concord_embed::Core,
    engine: Weak<Engine>,
}

impl Core {
    pub fn new(host: HostProfile, workers: NonZeroUsize) -> io::Result<Self> {
        let options = EmbedOptions {
            host,
            capabilities: CAPABILITIES,
            workers: Some(workers),
        };
        let mut engine = Weak::new();
        let (embedded, _) =
            concord_embed::Core::new(options, None, IosPlatform::new, |_, built| {
                engine = Arc::downgrade(built);
            })?;
        Ok(Core { embedded, engine })
    }

    pub fn set_pressure(&self, level: i32) {
        if let Some(engine) = self.engine.upgrade() {
            engine.set_pressure(level);
        }
    }
}

impl AsRef<concord_embed::Core> for Core {
    fn as_ref(&self) -> &concord_embed::Core {
        &self.embedded
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::{Sender, channel};
    use std::time::Duration;

    use concord_common::pressure::{MemoryPressure, memory_pressure};
    use concord_ffi::Receiver;
    use serde_json::{Value, json};

    use super::*;

    struct Tap(Sender<Vec<u8>>);

    impl Receiver for Tap {
        fn deliver(&mut self, message: Vec<u8>) -> bool {
            self.0.send(message).is_ok()
        }
    }

    fn client(core: &Core) -> impl Fn(&str, Value) -> Value {
        let (sender, inbox) = channel();
        let hub = core.embedded.hub().clone();
        let session = hub.open(Box::new(Tap(sender)));
        move |method, params| {
            let call = json!({"id": 1, "method": method, "params": params});
            assert!(hub.send(session, call.to_string().as_bytes()));
            let reply = inbox.recv_timeout(Duration::from_secs(10)).unwrap();
            serde_json::from_slice(&reply).unwrap()
        }
    }

    fn hello() -> Value {
        json!({"protocol": {"min": 1, "max": 1}, "client": {"name": "test", "version": "0"}})
    }

    #[test]
    fn hello_names_the_ios_platform_and_asks_the_host_for_no_hooks() {
        let core = Core::new(HostProfile::ios(), DEFAULT_WORKERS).unwrap();
        let ask = client(&core);
        let reply = ask("core.hello", hello());
        assert_eq!(reply["result"]["platform"]["os"], "ios");
        assert_eq!(reply["result"]["platform"]["privileged"], false);
        assert_eq!(
            reply["result"]["platform"]["capabilities"],
            json!(["tun.inherited"])
        );
        assert_eq!(reply["result"]["features"]["mitm"], true);
        let reply = ask("core.capabilities", json!({}));
        assert_eq!(reply["result"]["features"]["mitm"], true);
    }

    #[test]
    fn it_is_built_with_mitm_and_scripts() {
        let home = tempfile::tempdir().unwrap();
        let resources = home.path().join("mitm/resources");
        std::fs::create_dir_all(&resources).unwrap();
        std::fs::write(resources.join("a.js"), "$done({})").unwrap();
        let core = Core::new(HostProfile::ios(), DEFAULT_WORKERS).unwrap();
        let ask = client(&core);
        ask("core.hello", hello());
        ask("core.init", json!({"home": home.path()}));

        let config = json!({
            "enable": true,
            "script": ["a = type=http-request, pattern=^http://a\\.test, script-path=a.js"],
        });
        let mitm = ask("mitm.validate", json!({ "config": config }));
        assert_eq!(mitm["result"]["issues"], json!({}), "{mitm}");
        assert!(!mitm["result"]["views"]["script"].is_null(), "{mitm}");
    }

    #[test]
    fn the_hosts_pressure_signal_reaches_the_buffer_pools() {
        let core = Core::new(HostProfile::ios(), DEFAULT_WORKERS).unwrap();
        assert_eq!(memory_pressure(), MemoryPressure::None);
        core.set_pressure(3);
        assert_eq!(memory_pressure(), MemoryPressure::Critical);
    }
}
