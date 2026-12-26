//! `concord -t -c <file>`: loads a profile without running it and prints, as JSON, what applying
//! it would warn about. Exits 0 when it loads and 1 when it does not, as mihomo's `-t`.

use std::process::ExitCode;

use serde_json::json;

pub const USAGE: &str = "\
Usage: concord -t -c <file> [--android] [--document]

  -c, --config <file>  The Clash profile to check
      --android        Check it as the Android build loads it
      --document       Also print the profile a host's apply would save, and its digest

Prints {\"warnings\": [{\"level\", \"code\", \"path\", \"message\"}]} when the profile loads,
with \"document\" and \"digest\" under --document, or {\"error\": \"...\"} and exit status 1 when
it does not.
";

#[derive(Debug, PartialEq)]
pub struct Options {
    pub config: String,
    pub android: bool,
    pub document: bool,
}

pub fn parse(args: impl IntoIterator<Item = String>) -> Result<Options, &'static str> {
    let mut config = None;
    let mut android = false;
    let mut document = false;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-c" | "--config" => config = Some(args.next().ok_or("-c needs a value")?),
            "--android" => android = true,
            "--document" => document = true,
            _ => return Err("an argument -t does not take"),
        }
    }
    Ok(Options {
        config: config.ok_or("-t needs -c <file>")?,
        android,
        document,
    })
}

/// A recipe file is composed the way a host composes it, and the profile it
/// makes is checked; an ordinary profile is checked as it stands. Returns the
/// path to check and a temporary file to remove afterwards, if any.
fn composed(options: &Options) -> Result<(String, Option<std::path::PathBuf>), String> {
    let bytes = std::fs::read(&options.config).map_err(|err| err.to_string())?;
    let document = concord_config::read_document(&bytes).map_err(|err| err.to_string())?;
    let Some(recipe) = document.root.get("compose") else {
        return Ok((options.config.clone(), None));
    };
    let home = std::path::Path::new(&options.config)
        .parent()
        .map(|parent| parent.to_string_lossy().into_owned())
        .unwrap_or_default();
    let answer = concord_compose::compose_json(&serde_json::json!({
        "home": home,
        "recipe": recipe,
        "document": true,
    }));
    if answer.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
        let message = answer
            .get("message")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("the recipe does not compose");
        return Err(message.to_string());
    }
    let text = answer
        .get("document")
        .and_then(serde_json::Value::as_str)
        .ok_or("the recipe made no profile")?;
    let path = std::env::temp_dir().join(format!("concord-check-{}.yaml", std::process::id()));
    std::fs::write(&path, text).map_err(|err| err.to_string())?;
    Ok((path.to_string_lossy().into_owned(), Some(path)))
}

pub async fn run(options: Options) -> ExitCode {
    use concord_engine::ops::{LoadContext, check_config, check_document};
    let (config, temporary) = match composed(&options) {
        Ok(composed) => composed,
        Err(message) => {
            println!("{}", json!({ "error": message }));
            return ExitCode::FAILURE;
        }
    };
    let scope = concord_platform::CallerScope::Standalone;
    let context = LoadContext {
        home: None,
        platform: if options.android {
            concord_engine::Platform::Android
        } else {
            concord_engine::Platform::TARGET
        },
        mitm: None,
    };
    let checked = match options.document {
        true => check_document(scope, config, context)
            .await
            .map(|checked| {
                let (warnings, document) = (checked.warnings, checked.document);
                json!({ "warnings": warnings, "document": document, "digest": checked.digest })
            }),
        false => (check_config(scope, config, context).await)
            .map(|warnings| json!({ "warnings": warnings })),
    };
    if let Some(path) = temporary {
        let _ = std::fs::remove_file(path);
    }
    match checked {
        Ok(printed) => {
            println!("{printed}");
            ExitCode::SUCCESS
        }
        Err(failure) => {
            println!("{}", json!({ "error": failure.to_string() }));
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn a_check_needs_a_profile() {
        assert_eq!(
            parse(args(&["-c", "a.yaml", "--android"])),
            Ok(Options {
                config: "a.yaml".into(),
                android: true,
                document: false,
            })
        );
        assert!(
            parse(args(&["-c", "a.yaml", "--document"]))
                .unwrap()
                .document
        );
        assert!(parse(args(&[])).is_err());
        assert!(parse(args(&["-c"])).is_err());
        assert!(parse(args(&["-x"])).is_err());
    }
}
