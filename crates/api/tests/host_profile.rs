use std::sync::Arc;

use concord_api::{Control, ControlOptions, ControlService, EventBus};
use concord_engine::{Engine, EngineConfig, HostProfile, Platform};
use concord_platform::NativePlatform;
use concord_proto::ErrorData;
use concord_proto::types::*;

fn control(host: HostProfile) -> Arc<Control> {
    let bus = EventBus::new();
    let engine = Engine::new(EngineConfig {
        sink: bus.clone(),
        host,
        platform: Arc::new(NativePlatform::new()),
    });
    Control::new(engine, bus, ControlOptions::default())
}

#[tokio::test]
async fn hello_names_the_host_profiles_platform() {
    for (platform, os) in [
        (Platform::Linux, "linux"),
        (Platform::Android, "android"),
        (Platform::Macos, "macos"),
        (Platform::Windows, "windows"),
        (Platform::Ios, "ios"),
        (Platform::Ohos, "ohos"),
    ] {
        let control = control(HostProfile {
            platform,
            ..HostProfile::native()
        });
        assert_eq!(control.info().platform.os, os);
        control.shutdown().await;
    }
}

#[tokio::test]
async fn a_host_owned_tun_takes_no_device_name() {
    for platform in Platform::ALL.into_iter().filter(|it| it.host_owns_tun()) {
        let home = tempfile::tempdir().unwrap();
        let control = control(HostProfile {
            platform,
            ..HostProfile::native()
        });
        control
            .core_init(CoreInitParams {
                home: home.path().to_str().unwrap().to_string(),
                sdk_int: None,
            })
            .await
            .unwrap();
        let refused = control
            .tun_start(TunStartParams {
                source: TunSource::Device { name: None },
                mtu: None,
                address: vec![],
                dns: vec![],
                refuse_ipv6: false,
                congestion_controller: None,
            })
            .await
            .unwrap_err();
        assert!(
            matches!(refused.data, ErrorData::Unsupported { .. }),
            "{platform:?}: {refused:?}"
        );
        // Stopping the host's TUN needs no configuration; disabling the core's own does.
        control.tun_stop(Empty {}).await.unwrap();
        control.shutdown().await;
    }
}
