//! Without the budget for the memory of the process, which here holds every engine at once.
#![allow(
    clippy::duplicate_mod,
    reason = "the same tests, each time under another host"
)]

use std::num::NonZeroU64;

use concord_engine::MemoryBudget;

use super::*;

fn rig() -> Rig {
    rig_within(None)
}

fn rig_within(memory: Option<MemoryBudget>) -> Rig {
    let mut host = concord_engine::HostProfile::ios();
    host.resources.memory = memory;
    Rig::hosted(
        tempfile::tempdir().unwrap(),
        Engine::new,
        Arc::new(NativePlatform::new()),
        host,
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_body_is_rewritten_only_within_the_memory_the_host_gives() {
    let nothing_left = MemoryBudget {
        limit: NonZeroU64::new(8 << 30).unwrap(),
        safety_margin: NonZeroU64::new(4 << 30).unwrap(),
    };
    for (memory, answer) in [(None, "changed"), (Some(nothing_left), "original")] {
        let (server, _) = http_server(HashMap::from([("/", "original".to_string())])).await;
        let rig = rig_within(memory);
        let lines = "  body-rewrite:\n    - http-response ^http://mitm\\.test original changed\n";
        let config = format!(
            "hosts:\n  mitm.test: 127.0.0.1\n{}rules:\n  - MATCH,DIRECT\n",
            mitm::mitm_section(server.port(), lines)
        );
        rig.apply(&config).await.unwrap();
        rig.engine.start_listeners().await;
        let response = mitm::http_through(rig.mixed, server, "mitm.test", "/").await;
        assert!(response.ends_with(answer), "{response}");
        rig.engine.shutdown().await;
    }
}

#[path = "mitm.rs"]
mod mitm;

#[path = "scripts.rs"]
mod scripts;

#[path = "modules.rs"]
mod modules;
