//! A recipe: how a host makes one config from a source file, an optional script over it and a patch.

mod entry;
mod outbound;
mod patch;
mod pointer;
mod project;
mod restrict;
mod script_io;
#[cfg(test)]
mod tests;

use serde::Deserialize;
use serde_json::Value;

use concord_config::{ConfigError, Result};

use entry::PatchEntry;
pub(crate) use patch::apply_patch;
pub use project::{Projection, project};
pub(crate) use restrict::{restrict_source, withhold_host_effects};
pub(crate) use script_io::{script_input, script_output};

fn enabled() -> bool {
    true
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Recipe {
    pub(crate) source: Source,
    pub(crate) script: Option<String>,
    #[serde(default)]
    pub(crate) patch: Vec<PatchEntry>,
    pub(crate) providers: Option<String>,
    #[serde(default = "enabled")]
    pub(crate) host_effects: bool,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub(crate) struct Source {
    pub(crate) path: String,
    #[serde(default = "enabled")]
    pub(crate) inbounds: bool,
    #[serde(default = "enabled")]
    pub(crate) system: bool,
}

impl Recipe {
    pub fn from_value(value: Value) -> Result<Recipe> {
        serde_json::from_value(value).map_err(|err| ConfigError::new(format!("compose: {err}")))
    }
}

/// How many inbounds the source lost at each path.
pub(crate) type Losses = Vec<(&'static [&'static str], usize)>;
