use std::sync::Arc;

use concord_common::NullSink;
use concord_engine::{Engine, EngineConfig};
use concord_platform::NativePlatform;

#[tokio::test]
async fn a_stored_rule_set_is_inspected_without_changing_it() {
    let engine = Engine::new(EngineConfig {
        sink: Arc::new(NullSink),
        host: concord_engine::HostProfile::native(),
        platform: Arc::new(NativePlatform::new()),
    });
    let home = tempfile::tempdir().unwrap();
    engine
        .init_async(home.path().to_str().unwrap(), 0)
        .await
        .unwrap();
    let rules = home.path().join("providers/rules");
    std::fs::create_dir_all(&rules).unwrap();
    let source = b"payload:\n  - '+.example.com'\n";
    std::fs::write(rules.join("domains"), source).unwrap();
    let info = engine.inspect_rule_set("domains", "", false).await.unwrap();
    assert_eq!((info.behavior, info.format), ("domain", "yaml"));
    assert_eq!(std::fs::read(rules.join("domains")).unwrap(), source);
    assert_eq!(std::fs::read_dir(&rules).unwrap().count(), 1);
    assert!(engine.inspect_rule_set("missing", "", false).await.is_err());
    for empty in ["", "# nothing yet\n"] {
        std::fs::write(rules.join("empty"), empty).unwrap();
        assert!(engine.inspect_rule_set("empty", "", false).await.is_ok());
        assert!(engine.inspect_rule_set("empty", "", true).await.is_err());
    }
    engine.shutdown().await;
}
