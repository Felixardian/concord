//! Makes a profile from its source, a script and a patch, for a host that writes it itself.

#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod fs;
mod recipe;
mod script;

use std::io;

use md5::{Digest, Md5};
use serde_json::Value;
use sha2::Sha256;

use concord_config::yaml::ParsedDocument;
use concord_config::{ConfigError, Map, read_document};

use recipe::{apply_patch, restrict_source, script_input, script_output, withhold_host_effects};
use script::run_profile_script;

pub use fs::compose_json;
pub use recipe::{Projection, Recipe, project};

const CACHE_DIR: &str = "cache/compose";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Debug,
    Info,
    Warn,
    Error,
}

pub type Console = Box<dyn Fn(Level, &str)>;

pub trait Host {
    fn read(&self, path: &str) -> io::Result<Vec<u8>>;

    fn kept(&self, slot: &str) -> Option<Vec<u8>>;

    /// A failure costs only running the script again.
    fn keep(&self, slot: &str, text: &str);

    /// Names the build: another one's script engine may answer differently.
    fn build(&self) -> &str;

    fn console(&self, script: &str) -> Console;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    Source,
    Script,
    Patch,
    Load,
}

impl Stage {
    pub fn code(self) -> &'static str {
        match self {
            Stage::Source => "compose_source",
            Stage::Script => "compose_script",
            Stage::Patch => "compose_patch",
            Stage::Load => "compose_load",
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("{}: {error}", match .stage { Stage::Source => "the source", Stage::Script => "the script", Stage::Patch => "the patch", Stage::Load => "the profile made" })]
pub struct ComposeError {
    pub stage: Stage,
    pub error: ConfigError,
}

impl ComposeError {
    pub fn at(stage: Stage) -> impl FnOnce(ConfigError) -> ComposeError {
        move |error| ComposeError { stage, error }
    }

    fn at_script(error: ConfigError) -> ComposeError {
        ComposeError::at(Stage::Script)(error)
    }
}

pub struct Made {
    pub document: ParsedDocument,
    /// The inbounds the source asked for and was not given.
    pub inbounds: usize,
}

fn open(path: &str, err: io::Error) -> ConfigError {
    ConfigError::new(format!("open {path}: {err}"))
}

pub fn compose(host: &dyn Host, recipe: &Recipe) -> Result<Made, ComposeError> {
    let path = &recipe.source.path;
    let at_source =
        |err: ConfigError| ComposeError::at(Stage::Source)(err.with_path("/source/path"));
    let bytes = &host.read(path).map_err(|err| at_source(open(path, err)))?[..];
    if bytes.is_empty() {
        return Err(at_source(ConfigError::new("the profile is empty")));
    }
    let mut document = read_document(bytes).map_err(ComposeError::at(Stage::Source))?;
    if let Some(script) = &recipe.script {
        let source = Sha256::digest(bytes);
        document = scripted(host, recipe, script, document, &source).map_err(|mut err| {
            err.error = err.error.with_path("/script");
            err
        })?;
    }
    let losses = restrict_source(&mut document.root, &recipe.source);
    if let Some(dir) = &recipe.providers {
        confine_providers(&mut document.root, dir);
    }
    let inbounds = apply_patch(&mut document, &recipe.patch, losses)
        .map_err(ComposeError::at(Stage::Patch))?;
    if !recipe.host_effects {
        withhold_host_effects(&mut document.root);
    }
    Ok(Made { document, inbounds })
}

fn scripted(
    host: &dyn Host,
    recipe: &Recipe,
    script: &str,
    document: ParsedDocument,
    source: &[u8],
) -> Result<ParsedDocument, ComposeError> {
    let failed = ComposeError::at_script;
    let code = host.read(script).map_err(|err| failed(open(script, err)))?;
    let (key, slot) = (
        cache_key(source, &code, host.build()),
        cache_slot(&recipe.source.path),
    );
    if let Some(kept) = host.kept(&slot).and_then(|bytes| cached(bytes, &key)) {
        return Ok(kept.unwrap_or(document));
    }
    let input = script_input(&document).map_err(failed)?;
    let output = run_profile_script(&code, &input, host.console(script)).map_err(failed)?;
    drop(input);
    let text = output.as_deref().unwrap_or_default();
    host.keep(&slot, &format!("{key}\n{text}"));
    let made = output
        .as_deref()
        .map(script_output)
        .transpose()
        .map_err(failed)?;
    Ok(made.unwrap_or(document))
}

fn cache_key(source: &[u8], code: &[u8], build: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(source);
    hasher.update(Sha256::digest(code));
    hasher.update(build.as_bytes());
    hex::encode(hasher.finalize())
}

fn cache_slot(source: &str) -> String {
    let name = hex::encode(Sha256::digest(source.as_bytes()));
    format!("{CACHE_DIR}/{}.json", name.get(..32).unwrap_or(&name))
}

/// The output kept under `key`: its first line is the key, and an empty rest is a script that
/// kept its input. One that no longer reads is not kept.
fn cached(bytes: Vec<u8>, key: &str) -> Option<Option<ParsedDocument>> {
    let text = String::from_utf8(bytes).ok()?;
    let (line, body) = text.split_once('\n')?;
    if line != key {
        return None;
    }
    if body.is_empty() {
        return Some(None);
    }
    script_output(body).ok().map(Some)
}

/// Points every provider read from a file or a URL at a file of its own under `dir`, named for
/// the provider and its URL, so a source cannot make the core write where it chooses.
fn confine_providers(root: &mut Map, dir: &str) {
    for (section, kind) in [("proxy-providers", "proxies"), ("rule-providers", "rules")] {
        let Some(Value::Object(providers)) = root.get_mut(section) else {
            continue;
        };
        for (name, provider) in providers.iter_mut() {
            let Value::Object(provider) = provider else {
                continue;
            };
            if provider.get("type").and_then(Value::as_str) == Some("inline") {
                continue;
            }
            let key = match provider.get("url").and_then(Value::as_str) {
                Some(url) if !url.is_empty() => format!("{name}@{url}"),
                _ => format!("{section}/{name}"),
            };
            let file = hex::encode(Md5::digest(key.as_bytes()));
            provider.insert("path".into(), Value::String(format!("{dir}/{kind}/{file}")));
        }
    }
}

#[cfg(test)]
mod tests;
