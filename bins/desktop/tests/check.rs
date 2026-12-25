use std::path::Path;
use std::process::Command;

use serde_json::Value;

fn check(config: &Path, document: bool) -> (Option<i32>, Value) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_concord"));
    command.args(["-t", "-c"]).arg(config);
    if document {
        command.arg("--document");
    }
    let output = command.output().unwrap();
    (
        output.status.code(),
        serde_json::from_slice(&output.stdout).unwrap(),
    )
}

#[test]
fn a_check_prints_the_profile_a_host_would_save() {
    let home = tempfile::tempdir().unwrap();
    let profile = home.path().join("profile.yaml");
    let text = "mode: global\nsecret: s\nrules: ['MATCH,DIRECT']\n";
    std::fs::write(&profile, text).unwrap();

    let (status, answer) = check(&profile, true);
    assert_eq!(status, Some(0), "{answer}");
    assert_eq!(answer["warnings"], serde_json::json!([]));
    assert_eq!(answer["document"], text);
    let digest = answer["digest"].as_str().unwrap();
    assert!(
        digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()),
        "{digest}"
    );
    assert_eq!(check(&profile, true).1["digest"], digest);
    let (status, answer) = check(&profile, false);
    assert_eq!(
        (status, answer.get("document")),
        (Some(0), None),
        "{answer}"
    );

    std::fs::write(&profile, "dns: false\n").unwrap();
    for document in [true, false] {
        let (status, answer) = check(&profile, document);
        assert_eq!(status, Some(1), "{answer}");
        assert!(
            answer["error"].as_str().unwrap().contains("dns"),
            "{answer}"
        );
    }
}
