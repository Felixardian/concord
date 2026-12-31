//! What a request reads before the config guard.

use super::*;
use concord_config::{ConfigError, RawConfig};

/// A request's source once its files are read.
pub(super) enum Requested {
    Profile(candidate::Input),
    Replay(Option<Box<Legacy>>),
}

impl Requested {
    fn of(source: apply::Source) -> Self {
        Requested::Profile(candidate::Input::Profile(Box::new(source)))
    }
}

impl Engine {
    /// Reads what a request names before its apply is admitted, so no caller's file is waited
    /// for under the config guard. The home returned must still be in force at admission.
    pub(super) async fn read_source(
        &self,
        ticket: LifeTicket,
        source: ProfileSource,
    ) -> Result<(Requested, Option<Arc<HomeDir>>), Failure> {
        Ok(match source {
            ProfileSource::Working => (Requested::of(apply::Source::Working), None),
            ProfileSource::Started => {
                self.life.still(ticket)?;
                self.started().await?
            }
            ProfileSource::Text(bytes) => {
                let home = self.home().ok_or_else(|| Failure::core(NOT_INITIALIZED))?;
                (replacement(bytes).await?, Some(home))
            }
            ProfileSource::File(ProfileFile { bytes, home }) => {
                (replacement(bytes).await?, Some(home))
            }
            ProfileSource::Fallback { reason } => {
                (Requested::Profile(candidate::Input::Default(reason)), None)
            }
            ProfileSource::Replay { legacy } => (Requested::Replay(legacy.map(Box::new)), None),
            ProfileSource::Whole { path, sha256 } => {
                self.life.still(ticket)?;
                self.whole(path, sha256).await?
            }
        })
    }

    async fn started(&self) -> Result<(Requested, Option<Arc<HomeDir>>), Failure> {
        let file = lock(&self.config.started_from).clone();
        let working = file.is_none();
        let (home, read) = self
            .read_in_home(move |home| {
                let (read, path) = match file {
                    Some((scope, path)) => (
                        HomeDir::read_scoped(&scope, &path, ops::PROFILE_FILE_LIMIT),
                        path,
                    ),
                    None => {
                        let path = home.join(ops::PROFILE_FILE);
                        (home.read_bounded(&path, ops::PROFILE_FILE_LIMIT), path)
                    }
                };
                read.map_err(|source| Failure::Open {
                    path: path.display().to_string(),
                    source,
                })
            })
            .await?;
        let bytes = read?;
        let requested = match working {
            true => {
                let raw = parsed(&Arc::new(bytes)).await?.map_err(Failure::Config)?;
                Requested::of(apply::Source::Started(raw))
            }
            false => replacement(bytes).await?,
        };
        Ok((requested, Some(home)))
    }

    /// Unless the home confines it, a relative `path` is read from the working directory.
    async fn whole(
        &self,
        path: String,
        sha256: Option<String>,
    ) -> Result<(Requested, Option<Arc<HomeDir>>), Failure> {
        let (home, read) = self
            .read_in_home(move |home| {
                let at = match home.is_elevated() {
                    true => Ok(PathBuf::from(&path)),
                    false => std::path::absolute(&path),
                };
                let read = at.and_then(|at| home.read_caller(&at, ops::PROFILE_FILE_LIMIT));
                let changed = |bytes: &[u8]| {
                    (sha256.as_deref()).is_some_and(|given| given != apply::profile_digest(bytes))
                };
                match read {
                    Ok(bytes) if changed(&bytes) => Err(Failure::ProfileChanged { path }),
                    Ok(bytes) => Ok(bytes),
                    Err(source) => Err(Failure::Open { path, source }),
                }
            })
            .await?;
        let text = Arc::new(read?);
        let raw = parsed(&text).await?;
        let source = apply::Source::Whole(raw, Arc::unwrap_or_clone(text));
        Ok((Requested::of(source), Some(home)))
    }
}

async fn replacement(bytes: Vec<u8>) -> Result<Requested, Failure> {
    let text = Arc::new(bytes);
    let raw = parsed(&text).await?.map_err(Failure::Config)?;
    Ok(Requested::of(apply::Source::Replacement {
        raw,
        text: Arc::unwrap_or_clone(text),
    }))
}

async fn parsed(text: &Arc<Vec<u8>>) -> Result<Result<RawConfig, ConfigError>, Failure> {
    if text.is_empty() {
        return Ok(Err(ConfigError::new("the profile is empty")));
    }
    let text = Arc::clone(text);
    ops::on_parse_stack(move || concord_config::parse_raw(&text)).await
}
