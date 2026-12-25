//! A host that keeps its files on disk: the FlClash fork's way in, since
//! upstream removed recipes from the core and left hosts to make the
//! profile themselves. One JSON request in, one JSON answer out, so the
//! Android FFI and the desktop executable share it.
//!
//! Request: `{home, recipe, output?, document?, sections?}` — `home` is
//! where a script's kept output lives and relative paths are read from,
//! `output` is where the made profile is written, `document` asks for
//! its text in the answer, `sections` names projection sections to read.
//! Answer: `{ok: true, digest, inbounds, proxies, proxyGroups, rules,
//! matchRules, sections, document?}` or `{ok: false, stage, message,
//! path?, line?}` with the stage code a rejected recipe apply used.

use std::io;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{Console, Host, Level, Recipe, compose, project};

const BUILD: &str = match option_env!("CONCORD_BUILD_ID") {
    Some(build) => build,
    None => env!("CARGO_PKG_VERSION"),
};

struct FsHost {
    home: PathBuf,
}

impl FsHost {
    fn at(&self, path: &str) -> PathBuf {
        let path = Path::new(path);
        if path.is_absolute() {
            path.to_path_buf()
        } else {
            self.home.join(path)
        }
    }
}

impl Host for FsHost {
    fn read(&self, path: &str) -> io::Result<Vec<u8>> {
        std::fs::read(self.at(path))
    }

    fn kept(&self, slot: &str) -> Option<Vec<u8>> {
        std::fs::read(self.home.join(slot)).ok()
    }

    fn keep(&self, slot: &str, text: &str) {
        let path = self.home.join(slot);
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(path, text);
    }

    fn build(&self) -> &str {
        BUILD
    }

    fn console(&self, script: &str) -> Console {
        let script = script.to_string();
        Box::new(move |level, line| {
            let level = match level {
                Level::Debug => "debug",
                Level::Info => "info",
                Level::Warn => "warn",
                Level::Error => "error",
            };
            eprintln!("[{level}] {script}: {line}");
        })
    }
}

fn failed(stage: &str, message: String, path: Option<String>, line: Option<u32>) -> Value {
    json!({
        "ok": false,
        "stage": stage,
        "message": message,
        "path": path,
        "line": line,
    })
}

pub fn compose_json(request: &Value) -> Value {
    let Some(home) = request.get("home").and_then(Value::as_str) else {
        return failed(
            "compose_source",
            "the request names no home".into(),
            None,
            None,
        );
    };
    let Some(recipe) = request.get("recipe").cloned() else {
        return failed(
            "compose_source",
            "the request names no recipe".into(),
            None,
            None,
        );
    };
    let recipe = match Recipe::from_value(recipe) {
        Ok(recipe) => recipe,
        Err(err) => return failed("compose_source", err.to_string(), err.path, err.line),
    };
    let host = FsHost {
        home: PathBuf::from(home),
    };
    let made = match compose(&host, &recipe) {
        Ok(made) => made,
        Err(err) => {
            return failed(
                err.stage.code(),
                err.to_string(),
                err.error.path.clone(),
                err.error.line,
            );
        }
    };
    let sections: Vec<String> = request
        .get("sections")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let projection = project(&made.document, &sections);
    let text = made.document.to_text();
    if let Some(output) = request.get("output").and_then(Value::as_str) {
        let path = host.at(output);
        let written = path
            .parent()
            .map_or(Ok(()), std::fs::create_dir_all)
            .and_then(|()| std::fs::write(&path, &text));
        if let Err(err) = written {
            return failed(
                "compose_load",
                format!("write {}: {err}", path.display()),
                None,
                None,
            );
        }
    }
    let outbounds = |items: &[concord_config::ProfileOutbound]| {
        items
            .iter()
            .map(|item| json!({"name": item.name, "type": item.kind}))
            .collect::<Vec<_>>()
    };
    let mut answer = json!({
        "ok": true,
        "digest": hex::encode(Sha256::digest(text.as_bytes())),
        "inbounds": made.inbounds,
        "report": {"inbounds": made.inbounds},
        "proxies": outbounds(&projection.proxies),
        "proxyGroups": outbounds(&projection.proxy_groups),
        "rules": projection.rules,
        "matchRules": projection.match_rules,
        "sections": projection.sections.iter().map(|(name, read)| {
            let section = match read {
                Ok(value) => json!({"value": value}),
                Err(err) => json!({"error": {
                    "path": err.path,
                    "line": err.line,
                    "message": err.to_string(),
                }}),
            };
            (name.clone(), section)
        }).collect::<serde_json::Map<String, Value>>(),
    });
    if request.get("document").and_then(Value::as_bool) == Some(true)
        && let Some(answer) = answer.as_object_mut()
    {
        answer.insert("document".into(), Value::String(text));
    }
    answer
}
