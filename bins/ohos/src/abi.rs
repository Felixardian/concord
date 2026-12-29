use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use concord_embed::{EmbedOptions, Log, Process};
use concord_engine::HostProfile;
use concord_ffi::HostContext;

use crate::hilog;
use crate::platform::{CHost, ConcordOhosHost, OhosPlatform};

const CAPABILITIES: &[&str] = &["tun.inherited", "host.protect"];

struct Core {
    embedded: concord_embed::Core,
    platform: Arc<OhosPlatform>,
}

impl Core {
    fn new() -> io::Result<Self> {
        let options = EmbedOptions {
            host: HostProfile::ohos(),
            capabilities: CAPABILITIES,
            workers: None,
        };
        let (embedded, platform) =
            concord_embed::Core::new(options, None, OhosPlatform::new, |_, _| {})?;
        Ok(Core { embedded, platform })
    }
}

impl AsRef<concord_embed::Core> for Core {
    fn as_ref(&self) -> &concord_embed::Core {
        &self.embedded
    }
}

static CORE: Process<Core> = Process::new();

/// Starts the core, once per process; later calls only report whether it runs. Returns 0 when the
/// core runs, -1 when it could not start.
#[unsafe(no_mangle)]
pub extern "C" fn concord_start() -> i32 {
    let log = Log {
        info: hilog::info,
        error: hilog::error,
    };
    if CORE.start(log, Core::new) { 0 } else { -1 }
}

/// Makes `host` the one the core asks to protect its sockets, releasing the one before. The struct
/// is copied; null clears the host, and without one the core uses no outbound socket. Returns 0, or -1
/// when the core is not running, in which case `host` is released right away.
///
/// # Safety
/// `host` is null or points to a valid `ConcordOhosHost` whose callbacks are safe to call from any
/// thread with its context until `release` has run.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn concord_set_platform_host(host: *const ConcordOhosHost) -> i32 {
    // SAFETY: forwarded from this function's contract.
    let host = unsafe { host.as_ref() }.map(|host| {
        Arc::new(CHost {
            // SAFETY: as above.
            context: unsafe { HostContext::new(host.context, host.release) },
            protect: host.protect,
        })
    });
    let set = catch_unwind(AssertUnwindSafe(move || match CORE.get() {
        Some(core) => {
            core.platform.set_host(host);
            true
        }
        None => false,
    }));
    if set.unwrap_or(false) { 0 } else { -1 }
}

#[cfg(test)]
mod tests {
    use std::ffi::c_void;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc::{Sender, channel};
    use std::time::Duration;

    use concord_common::sync::lock;
    use concord_ffi::Receiver;
    use serde_json::{Value, json};

    use super::*;

    unsafe extern "C" fn count(context: *mut c_void) {
        // SAFETY: `context` is the counter the test hands over, which outlives the host.
        let count = unsafe { &*context.cast::<AtomicUsize>() };
        count.fetch_add(1, Ordering::SeqCst);
    }

    #[test]
    fn a_host_given_to_a_core_that_is_not_running_is_released_at_once() {
        let released = AtomicUsize::new(0);
        let host = ConcordOhosHost {
            context: std::ptr::from_ref(&released).cast_mut().cast(),
            protect: None,
            release: Some(count),
        };
        // SAFETY: the struct is valid for the call and its context outlives the release.
        assert_eq!(unsafe { concord_set_platform_host(&host) }, -1);
        assert_eq!(released.load(Ordering::SeqCst), 1);
    }

    struct Tap(Mutex<Sender<Vec<u8>>>);

    impl Receiver for Tap {
        fn deliver(&mut self, message: Vec<u8>) -> bool {
            lock(&self.0).send(message).is_ok()
        }
    }

    fn client(core: &Core) -> impl Fn(&str, Value) -> Value {
        let (sender, inbox) = channel();
        let hub = core.embedded.hub().clone();
        let session = hub.open(Box::new(Tap(Mutex::new(sender))));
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
    fn hello_names_harmonyos_and_the_hooks_the_host_provides() {
        let core = Core::new().unwrap();
        let reply = client(&core)("core.hello", hello());
        assert_eq!(
            reply["result"]["platform"]["os"],
            concord_engine::Platform::Ohos.os()
        );
        assert_eq!(reply["result"]["platform"]["privileged"], false);
        assert_eq!(
            reply["result"]["platform"]["capabilities"],
            json!(["tun.inherited", "host.protect"])
        );
    }

    #[test]
    fn it_is_built_with_mitm_and_scripts() {
        let home = tempfile::tempdir().unwrap();
        let resources = home.path().join("mitm/resources");
        std::fs::create_dir_all(&resources).unwrap();
        std::fs::write(resources.join("a.js"), "$done({})").unwrap();
        let core = Core::new().unwrap();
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
}
