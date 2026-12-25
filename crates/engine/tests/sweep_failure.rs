//! Alone in its file: the limit it sets is the whole process's.
#![cfg(target_os = "macos")]
#![allow(
    clippy::disallowed_methods,
    reason = "the connection asks the listener under test, not a peer of the core"
)]

use std::net::Ipv4Addr;
use std::sync::Arc;

use concord_common::{NullSink, Origin};
use concord_engine::{Engine, EngineConfig, PeerAdmission, ProfileSource, SetupRequest};
use concord_platform::NativePlatform;
use concord_test_support::port_to_bind_later;
use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

/// Leaves room for what an apply allocates, and none for a parse thread's 32 MiB stack.
fn refuse_parse_threads() {
    let pid = std::process::id().to_string();
    let ps = std::process::Command::new("ps")
        .args(["-o", "vsz=", "-p", &pid])
        .output()
        .unwrap();
    let used: u64 = String::from_utf8(ps.stdout)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let limit = Rlimit {
        current: Some((used << 10) + (16 << 20)),
        ..getrlimit(Resource::As)
    };
    setrlimit(Resource::As, limit).unwrap();
}

#[tokio::test]
async fn an_apply_starts_its_services_when_the_bodies_it_replaced_cannot_be_swept() {
    let home = tempfile::tempdir().unwrap();
    let engine = Engine::new(EngineConfig {
        sink: Arc::new(NullSink),
        host: concord_engine::HostProfile::native(),
        platform: Arc::new(NativePlatform::new()),
    });
    engine
        .init_async(home.path().to_str().unwrap(), 0)
        .await
        .unwrap();
    let port = port_to_bind_later();
    let profile = home.path().join("profile.yaml");
    std::fs::write(
        &profile,
        format!(
            "dns:\n  enable: true\n  listen: 127.0.0.1:{port}\n  nameserver: [127.0.0.1:1]\n\
             rules:\n  - MATCH,DIRECT\n"
        ),
    )
    .unwrap();
    let request = SetupRequest {
        source: ProfileSource::Whole {
            path: profile.to_str().unwrap().to_string(),
            sha256: None,
        },
        selected: Default::default(),
        options: Default::default(),
    };

    let unlimited = getrlimit(Resource::As);
    let ticket = engine.life_ticket().unwrap();
    let committed = Box::new(|_: concord_engine::Outcome<'_>| refuse_parse_threads());
    let applied = engine
        .setup(
            ticket,
            Origin::Host,
            request,
            None,
            Some(committed),
            PeerAdmission::default(),
        )
        .await;
    setrlimit(Resource::As, unlimited).unwrap();

    assert!(applied.is_ok(), "{:?}", applied.err());
    tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .expect("the applied DNS listener does not answer");
    engine.shutdown().await;
}
