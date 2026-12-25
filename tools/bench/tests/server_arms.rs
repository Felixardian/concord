#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn script(path: &Path, body: &str) {
    std::fs::write(path, format!("#!/bin/sh\n{body}\n")).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn server_arms_differ_only_in_the_server_binary() {
    let dir =
        Scratch(std::env::temp_dir().join(format!("concord-bench-arms-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&dir.0);
    std::fs::create_dir_all(&dir.0).unwrap();
    let (client, calls) = (dir.0.join("client"), dir.0.join("calls"));
    script(&client, "sleep 1; exit 1");
    for name in ["own", "go"] {
        let body = format!(
            "[ \"$1\" = -v ] && exit 0\necho \"{name} $(for a; do last=$a; done; cksum < \"$last\") $*\" >> {}\nexec sleep 30",
            calls.display()
        );
        script(&dir.0.join(name), &body);
    }
    let out = dir.0.join("out");

    let output = Command::new(env!("CARGO_BIN_EXE_concord-bench"))
        .args([
            "run",
            "--cases",
            "vless-reality-vision",
            "--workloads",
            "tcp-down",
        ])
        .args(["--rounds", "2", "--duration", "1", "--warmup", "0"])
        .arg("--core")
        .arg(format!("client=mihomo:{}", client.display()))
        .arg("--server")
        .arg(format!("own=concord:{}", dir.0.join("own").display()))
        .arg("--server")
        .arg(format!("go=mihomo:{}", dir.0.join("go").display()))
        .arg("--out")
        .arg(&out)
        .env_remove("MIHOMO")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "stderr:\n{stderr}");

    let calls = std::fs::read_to_string(&calls).unwrap();
    let calls: Vec<Vec<&str>> = calls
        .lines()
        .map(|line| line.split_whitespace().collect())
        .collect();
    let order: Vec<&str> = calls.iter().map(|call| call[0]).collect();
    assert_eq!(order, ["own", "go", "go", "own"], "stderr:\n{stderr}");
    for call in &calls {
        assert_eq!(call[1..3], calls[0][1..3], "a server got another config");
        assert_eq!(call[3] == "run", call[0] == "own");
    }

    let home = out.join("server");
    assert!(home.join("certs/cert.pem").exists());
    for call in &calls {
        let at = call.iter().position(|arg| *arg == "-d").unwrap();
        assert_eq!(
            Path::new(call[at + 1]),
            home,
            "the certificates are elsewhere"
        );
    }

    let raw = std::fs::read(out.join("results.json")).unwrap();
    let results: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    let arms = results["cores"].as_array().unwrap();
    assert_eq!(arms.len(), 2);
    assert_eq!(arms[0]["sha256"], arms[1]["sha256"]);
    assert_ne!(arms[0]["server"]["sha256"], arms[1]["server"]["sha256"]);
    let config = std::fs::read_to_string(out.join("server/config.yaml")).unwrap();
    assert!(config.contains("reality-config"), "{config}");
}

#[test]
fn without_server_arms_one_mihomo_serves_every_core_from_its_own_home() {
    let dir =
        Scratch(std::env::temp_dir().join(format!("concord-bench-one-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&dir.0);
    std::fs::create_dir_all(&dir.0).unwrap();
    let (client, server) = (dir.0.join("client"), dir.0.join("server"));
    let calls = dir.0.join("calls");
    script(&client, "exit 1");
    let log = format!(
        "echo \"safe=$SAFE_PATHS loopback=$DISABLE_LOOPBACK_DETECTOR $*\" >> {}\nexec sleep 30",
        calls.display()
    );
    script(&server, &log);
    let out = dir.0.join("out");

    let output = Command::new(env!("CARGO_BIN_EXE_concord-bench"))
        .args(["run", "--cases", "ss-aes128", "--workloads", "tcp-down"])
        .args(["--rounds", "2", "--duration", "1", "--warmup", "0"])
        .arg("--core")
        .arg(format!("a=mihomo:{}", client.display()))
        .arg("--core")
        .arg(format!("b=mihomo:{}", client.display()))
        .arg("--mihomo")
        .arg(&server)
        .arg("--out")
        .arg(&out)
        .env_remove("SAFE_PATHS")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "stderr:\n{stderr}");

    let home = out.join("server");
    let expected = format!(
        "safe= loopback=true -d {0} -f {0}/config.yaml\n",
        home.display()
    );
    assert_eq!(std::fs::read_to_string(&calls).unwrap(), expected);
    let raw = std::fs::read(out.join("results.json")).unwrap();
    let results: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(results["plan"]["fresh_cores"], false);
    for core in results["cores"].as_array().unwrap() {
        assert!(core.get("server").is_none());
    }
}
