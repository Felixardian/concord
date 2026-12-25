//! The MITM, script and module tests again, under the HarmonyOS host profile.
#![allow(
    clippy::duplicate_mod,
    reason = "the same tests, each time under another host"
)]

use super::*;

fn rig() -> Rig {
    Rig::hosted(
        tempfile::tempdir().unwrap(),
        Engine::new,
        Arc::new(NativePlatform::new()),
        concord_engine::HostProfile::ohos(),
    )
}

#[path = "mitm.rs"]
mod mitm;

#[path = "scripts.rs"]
mod scripts;

#[path = "modules.rs"]
mod modules;
