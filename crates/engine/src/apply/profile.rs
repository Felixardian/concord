use std::sync::Arc;

use concord_config::mitm::module::ModuleLimit;
use concord_config::mitm::modules::{ModuleTexts, Unreadable};
use concord_config::{Capabilities, Cause, ConfigError, LoadOptions, Profile, RawConfig};
use concord_platform::{HomeDir, ReplaceError};

use sha2::Digest as _;

use super::{ApplyError, BuildEnv};
use crate::error::Failure;
use crate::ops::{LoadContext, PROFILE_FILE_LIMIT, blocking, on_parse_stack};

/// A profile, and the text an apply of it saves once it is installed.
type Staged = Result<(RawConfig, Option<Vec<u8>>), ApplyError>;

/// A [`ProfileSource`](crate::ProfileSource) once every file its caller names has been read.
pub(crate) enum Source {
    Working,
    Replacement {
        raw: RawConfig,
        text: Vec<u8>,
    },
    /// A host's whole profile; one that does not read or load leaves the built-in default.
    Whole(Result<RawConfig, ConfigError>, Vec<u8>),
    Started(RawConfig),
    /// The body of the home's saved apply.
    Saved {
        profile: Vec<u8>,
        modules: ModuleTexts,
    },
}

/// What a profile that replaces the working one saves: the text as it was given, and each module
/// it read by a path or why it could not.
pub(crate) type ToSave = (Vec<u8>, ModuleTexts);

/// A profile as an apply read it.
pub(crate) struct Read {
    pub(crate) profile: Profile,
    pub(crate) limits: concord_mitm::Limits,
    pub(crate) save: Option<ToSave>,
    pub(crate) digest: Option<String>,
}

fn working(home: &HomeDir, path: &std::path::Path, saves: bool) -> Staged {
    let read = home.read_bounded(path, PROFILE_FILE_LIMIT);
    let bytes = read.map_err(|err| ApplyError::Open {
        path: path.display().to_string(),
        source: err,
    })?;
    let raw = concord_config::parse_raw(&bytes)?;
    Ok((raw, saves.then_some(bytes)))
}

pub(crate) fn profile_digest(text: &[u8]) -> String {
    hex::encode(sha2::Sha256::digest(text))
}

/// The profile, and what to save once it is installed. A profile that replaces the working one
/// and does not load is a `Failure`; the built-in default may stand in for one rejected with an
/// `ApplyError`. Under a `host` the working profile is saved too, and the text saved has a digest.
pub(crate) async fn read_profile(
    env: &BuildEnv,
    home: &Arc<HomeDir>,
    source: Source,
    host: bool,
) -> Result<Result<Read, ApplyError>, Failure> {
    let platform = env.host.platform;
    let ceilings = env.host.resources.mitm;
    let home = home.clone();
    on_parse_stack(move || {
        let path = home.join("config.yaml");
        let mut saved_modules = None;
        let (staged, replaces) = match source {
            Source::Working => (working(&home, &path, host), false),
            Source::Whole(raw, text) => {
                let staged = raw.map(|raw| (raw, Some(text)));
                (staged.map_err(ApplyError::from), false)
            }
            Source::Replacement { raw, text } => (Ok((raw, Some(text))), true),
            Source::Started(raw) => (Ok((raw, None)), true),
            Source::Saved { profile, modules } => {
                saved_modules = Some(modules);
                let raw = concord_config::parse_raw(&profile).map_err(ApplyError::from);
                (raw.map(|raw| (raw, None)), false)
            }
        };
        let (raw, text) = match staged {
            Ok(staged) => staged,
            Err(err) => return Ok(Err(err)),
        };
        let digest = text.as_deref().filter(|_| host).map(profile_digest);
        let context = LoadContext {
            home: Some(home.clone()),
            platform,
            mitm: ceilings,
        };
        let modules =
            saved_modules.unwrap_or_else(|| module_texts(&home, &raw.mitm, context.module_limit()));
        let save = text.map(|text| (text, modules.clone()));
        let mut profile = match load_profile(raw, &context, modules) {
            Ok(profile) => profile,
            Err(err) if replaces => return Err(Failure::Config(err)),
            Err(err) => return Ok(Err(ApplyError::from(err))),
        };
        let limits = match limits_within(&mut profile, context.mitm) {
            Ok(limits) => limits,
            Err(err) => return Err(Failure::InvalidArguments(err.to_string())),
        };
        Ok(Ok(Read {
            profile,
            limits,
            save,
            digest,
        }))
    })
    .await?
}

/// Loads `raw` as an apply does, with the modules the MITM section names read from the context's
/// home when it has one.
pub(crate) fn load(raw: RawConfig, context: &LoadContext) -> Result<Loaded, ConfigError> {
    let modules = context
        .home
        .as_deref()
        .map(|home| module_texts(home, &raw.mitm, context.module_limit()))
        .unwrap_or_default();
    load_with(raw, context, modules)
}

pub(crate) type Loaded = (Profile, concord_mitm::Limits);

fn load_with(
    raw: RawConfig,
    context: &LoadContext,
    modules: ModuleTexts,
) -> Result<Loaded, ConfigError> {
    let mut profile = load_profile(raw, context, modules)?;
    let limits = limits_within(&mut profile, context.mitm)?;
    Ok((profile, limits))
}

fn load_profile(
    raw: RawConfig,
    context: &LoadContext,
    modules: ModuleTexts,
) -> Result<Profile, ConfigError> {
    let options = LoadOptions {
        capabilities: Capabilities::of_build(context.platform),
        age_secret_key: None,
        modules,
        module_limit: context.module_limit(),
    };
    concord_config::load_raw(raw, &options)
}

/// The limits the engine runs the profile with: the host's where it has any, with a warning for
/// each the profile set higher.
fn limits_within(
    profile: &mut Profile,
    ceilings: Option<concord_mitm::HostCeilings>,
) -> Result<concord_mitm::Limits, ConfigError> {
    let (limits, lowered) = concord_mitm::resolve_limits(profile.mitm.limits, ceilings.as_ref())
        .map_err(|err| ConfigError::new(err.to_string()))?;
    if profile.mitm.enable {
        for limit in lowered {
            profile.report.warn(
                Cause::MitmSection,
                format!("mitm.limits.{}", limit.field),
                limit.to_string(),
            );
        }
    }
    Ok(limits)
}

pub(crate) async fn save_profile(home: &Arc<HomeDir>, bytes: Vec<u8>) -> Result<(), Failure> {
    let home = home.clone();
    blocking(move || {
        let path = home.join("config.yaml");
        match home.replace_private(&path, &bytes) {
            Ok(()) => Ok(()),
            Err(ReplaceError::Unsynced(err)) => {
                tracing::warn!("the profile was saved and may not survive a power loss: {err}");
                Ok(())
            }
            Err(ReplaceError::Kept(err)) => Err(Failure::core(ApplyError::Save(err).to_string())),
        }
    })
    .await?
}

/// The text of each module the `mitm` section names by a path in the MITM directory, or why
/// it cannot be read.
fn module_texts(home: &HomeDir, section: &concord_config::Map, limit: ModuleLimit) -> ModuleTexts {
    let dir = home.join(concord_config::mitm::modules::MITM_DIR);
    concord_config::mitm::modules::module_paths(section)
        .into_iter()
        .map(|(name, path)| {
            let inside = std::path::Path::new(&path)
                .components()
                .all(|part| matches!(part, std::path::Component::Normal(_)));
            let text = if inside {
                home.read_bounded(dir.join(&path), limit.bytes())
                    .map_err(|err| Unreadable(err.to_string()))
                    .and_then(|bytes| {
                        String::from_utf8(bytes).map_err(|err| Unreadable(err.to_string()))
                    })
            } else {
                Err(Unreadable(format!(
                    "{path} is not a path inside the MITM directory"
                )))
            };
            (name, text)
        })
        .collect()
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs::Permissions;
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    #[tokio::test]
    async fn a_save_that_replaced_the_profile_succeeds_without_a_directory_sync() {
        let dir = tempfile::tempdir().unwrap();
        let home = Arc::new(HomeDir::new(dir.path()));
        // Write and search permission let the rename through and refuse the open that syncs
        // the directory.
        std::fs::set_permissions(dir.path(), Permissions::from_mode(0o300)).unwrap();
        let sync_open = std::fs::File::open(dir.path()).map(drop);
        assert_eq!(
            sync_open.map_err(|err| err.kind()),
            Err(std::io::ErrorKind::PermissionDenied),
            "this user bypasses file modes, so the save would never miss its sync"
        );
        let saved = save_profile(&home, b"mode: rule\n".to_vec()).await;
        std::fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
        saved.unwrap();
        let written = std::fs::read(dir.path().join("config.yaml")).unwrap();
        assert_eq!(written, b"mode: rule\n");
    }

    #[test]
    fn a_limit_above_the_hosts_is_lowered_and_named() {
        let text = "mitm: {enable: true, limits: {max-body-size: 8388608, max-sessions: 4}}\n";
        let load = || concord_config::load_str(text, &LoadOptions::default()).unwrap();
        let ceilings = crate::HostProfile::ios().resources.mitm;
        let mut profile = load();
        let limits = limits_within(&mut profile, ceilings).unwrap();
        assert_eq!((limits.max_body_size, limits.max_sessions), (1 << 20, 4));
        let warnings = profile.warnings();
        let named: Vec<_> = warnings.iter().map(|warning| warning.path()).collect();
        assert_eq!(named, ["mitm.limits.max-body-size"]);

        let mut profile = load();
        assert_eq!(
            limits_within(&mut profile, None).unwrap().max_body_size,
            8 << 20
        );
        assert!(profile.warnings().is_empty());
    }

    #[test]
    fn a_module_past_the_hosts_limit_is_left_out_with_the_reason() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("mitm");
        std::fs::create_dir_all(&folder).unwrap();
        let long = 9 << 20;
        let filler = format!("[Rule]\n#{}\n", "x".repeat(long));
        std::fs::write(folder.join("large"), filler).unwrap();
        let expands = format!(
            "#!arguments=a:{}\n[Rule]\nDOMAIN-KEYWORD,{{{{{{a}}}}}}{{{{{{a}}}}}},DIRECT\nDOMAIN,b.test,DIRECT\n",
            "a".repeat(long / 2)
        );
        std::fs::write(folder.join("expands"), expands).unwrap();
        let text = "mitm:\n  modules:\n    - {name: large, path: large}\n    - {name: expands, path: expands}\n";
        let read = |mitm| {
            let context = LoadContext {
                home: Some(Arc::new(HomeDir::new(dir.path()))),
                mitm,
                ..Default::default()
            };
            let raw = concord_config::parse_raw(text.as_bytes()).unwrap();
            let modules = load(raw, &context).unwrap().0.modules;
            let [large, expands] = modules.as_slice() else {
                panic!("two modules");
            };
            let left_out = expands.def.ignored.iter().map(|line| line.detail.clone());
            (
                large.problem.clone(),
                left_out.collect::<Vec<_>>(),
                expands.def.rules.len(),
            )
        };
        assert_eq!(read(None), (None, vec![], 2));
        let (problem, left_out, rules) = read(crate::HostProfile::ios().resources.mitm);
        let limit = (8 << 20).to_string();
        assert!(format!("{problem:?}").contains(&limit), "{problem:?}");
        let [Some(why)] = left_out.as_slice() else {
            panic!("{left_out:?}");
        };
        assert!(why.contains(&limit), "{why}");
        assert_eq!(rules, 1);
    }

    #[tokio::test]
    async fn a_save_that_kept_the_old_profile_fails() {
        let dir = tempfile::tempdir().unwrap();
        let home = Arc::new(HomeDir::new(dir.path()));
        std::fs::create_dir_all(dir.path().join("config.yaml/occupied")).unwrap();
        assert!(save_profile(&home, b"mode: rule\n".to_vec()).await.is_err());
    }
}
