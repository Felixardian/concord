//! The profile a core that runs on its own keeps and reads again.

use std::sync::Arc;

use concord_api::{Control, ControlOptions, ControlService, EventBus, Origin, Reload};
use concord_engine::{Engine, EngineConfig, HostProfile};
use concord_platform::NativePlatform;
use concord_proto::types::*;

const SOURCE: &str = "mode: direct\nlog-level: warning\n\
                      proxies:\n  - {name: a, type: ss, server: 127.0.0.1, port: 1, cipher: none, password: p}\n\
                      proxy-groups:\n  - {name: Proxy, type: select, proxies: [a]}\n\
                      listeners: [{name: in, type: mixed, port: 0}]\n\
                      rules: ['MATCH,Proxy']\n";

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

async fn on_its_own(home: &std::path::Path) -> Arc<Control> {
    let bus = EventBus::new();
    let engine = Engine::new(EngineConfig {
        sink: bus.clone(),
        host: HostProfile::native(),
        platform: Arc::new(NativePlatform::new()),
    });
    let options = ControlOptions {
        profile_controller: true,
        ..ControlOptions::default()
    };
    let control = Control::new(engine, bus, options);
    control
        .core_init(CoreInitParams {
            home: home.to_str().unwrap().to_string(),
            sdk_int: None,
        })
        .await
        .unwrap();
    control
}

#[tokio::test]
async fn a_core_on_its_own_listens_where_the_config_in_force_says() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let control = on_its_own(home).await;
    let listening = |port: u16| format!("{SOURCE}external-controller: 127.0.0.1:{port}\n");
    let address = |control: &Control| control.external_controller().borrow().address.clone();
    let port = free_port();
    std::fs::write(home.join("config.yaml"), listening(port)).unwrap();
    control
        .reload_profile_as(Origin::Host, Reload::Started)
        .await
        .unwrap();
    assert_eq!(address(&control), format!("127.0.0.1:{port}"));
    std::fs::write(home.join("config.yaml"), listening(free_port())).unwrap();
    control
        .reload_profile_as(Origin::Controller, Reload::Started)
        .await
        .unwrap();
    assert_eq!(address(&control), format!("127.0.0.1:{port}"));
    let moved = free_port();
    std::fs::write(home.join("config.yaml"), listening(moved)).unwrap();
    control
        .reload_profile_as(Origin::Host, Reload::Started)
        .await
        .unwrap();
    assert_eq!(address(&control), format!("127.0.0.1:{moved}"));
    let elsewhere = home.join("elsewhere.yaml");
    std::fs::write(&elsewhere, listening(free_port())).unwrap();
    let source = ApplySource::Whole {
        sha256: None,
        path: elsewhere.to_str().unwrap().to_string(),
        setup: ApplySetup::default(),
    };
    control
        .config_apply(ConfigApplyParams { source })
        .await
        .unwrap();
    assert_eq!(address(&control), format!("127.0.0.1:{moved}"));
    let texted = free_port();
    let text = Reload::Text(listening(texted));
    control.reload_profile_as(Origin::Host, text).await.unwrap();
    assert_eq!(address(&control), format!("127.0.0.1:{texted}"));
    let pathed = free_port();
    std::fs::write(&elsewhere, listening(pathed)).unwrap();
    let path = Reload::Path(elsewhere.to_str().unwrap().to_string());
    control.reload_profile_as(Origin::Host, path).await.unwrap();
    assert_eq!(address(&control), format!("127.0.0.1:{pathed}"));
    control.shutdown().await;
}

#[tokio::test]
async fn a_whole_profile_on_its_own_is_kept_as_it_was_written() {
    let dir = tempfile::tempdir().unwrap();
    let control = on_its_own(dir.path()).await;
    let text = format!(
        "# kept as written\n{}",
        SOURCE.replace("  - {name: a", "  - &a {name: a")
    );
    let whole = |path: &std::path::Path| ConfigApplyParams {
        source: ApplySource::Whole {
            sha256: None,
            path: path.to_str().unwrap().to_string(),
            setup: ApplySetup::default(),
        },
    };
    let elsewhere = dir.path().join("written.yaml");
    std::fs::write(&elsewhere, &text).unwrap();
    control.config_apply(whole(&elsewhere)).await.unwrap();
    let working = dir.path().join("config.yaml");
    assert_eq!(std::fs::read_to_string(&working).unwrap(), text);
    control.config_apply(whole(&working)).await.unwrap();
    assert_eq!(std::fs::read_to_string(&working).unwrap(), text);
    control.shutdown().await;
}
