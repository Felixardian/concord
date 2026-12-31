use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use concord_common::budget::DEFAULT_RESOURCE_LIMIT;
use concord_config::provider::HttpSource;
use concord_download::{
    FetchError, FetchHead, FetchRequest, Fetcher, Spilled, digest_open_stream, download_spilled,
};
use concord_platform::{HomeDir, ReplaceError};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

const ETAG_DIR: &str = "etag-cache";

pub const PROVIDER_TIMEOUT: Duration = Duration::from_secs(20);

/// Held while one source's body is read, written or published. It holds the digest of the body
/// last published, which only the holder changes.
pub type CacheGate = tokio::sync::Mutex<Option<[u8; 32]>>;

pub type CacheGuard = tokio::sync::OwnedMutexGuard<Option<[u8; 32]>>;

/// A body to publish and, unless it was read from the source's own file, where it is cached.
pub enum Payload {
    Read(Vec<u8>),
    Downloaded(Box<Downloaded>),
    SideLoad(Vec<u8>, PathBuf),
}

pub struct Downloaded {
    body: Spilled,
    etag: Option<String>,
    held: Option<[u8; 32]>,
    asked: Revalidation,
}

impl Downloaded {
    /// An ETag's record counts only while the file holds the body it names, so both are written
    /// in one go, which a cancelled caller cannot split.
    fn write(&self, home: &HomeDir) -> Result<(), ReplaceError> {
        let (sha256, path) = (self.body.sha256(), &self.asked.path);
        let written = if self.held == Some(sha256) && home.touch(path).is_ok() {
            Ok(())
        } else {
            self.body.replace(home, path)
        };
        if !matches!(written, Err(ReplaceError::Kept(_))) {
            self.asked.remember(home, sha256, self.etag.as_deref());
        }
        written
    }
}

impl Payload {
    /// What tells bodies apart, so collision resistant: an equal one is not parsed again.
    pub fn sha256(&self) -> [u8; 32] {
        match self {
            Payload::Downloaded(download) => download.body.sha256(),
            Payload::Read(bytes) | Payload::SideLoad(bytes, _) => Sha256::digest(bytes).into(),
        }
    }

    pub fn with_bytes<R>(&self, limit: u64, parse: impl FnOnce(&[u8]) -> R) -> io::Result<R> {
        match self {
            Payload::Downloaded(download) => Ok(parse(&download.body.bytes_bounded(limit)?)),
            Payload::Read(bytes) | Payload::SideLoad(bytes, _) => Ok(parse(bytes)),
        }
    }
}

/// Writes the cache of a downloaded or side-loaded body and gives the gate back for publishing. A
/// download the file was read to hold only has its time set, as in mihomo's `Fetcher.loadBuf`.
pub async fn commit_cache(
    provider: &str,
    gate: CacheGuard,
    home: &Arc<HomeDir>,
    payload: Arc<Payload>,
) -> io::Result<CacheGuard> {
    if matches!(*payload, Payload::Read(_)) {
        return Ok(gate);
    }
    let home = home.clone();
    let (gate, written) = with_cache_gate(gate, move || match &*payload {
        Payload::Read(_) => Ok(()),
        Payload::Downloaded(download) => download.write(&home),
        Payload::SideLoad(bytes, dest) => home.replace_atomic(dest, bytes),
    })
    .await
    .map_err(|err| {
        io::Error::other(format!(
            "cache commit task failed (disk state unknown): {err}"
        ))
    })?;
    match written {
        Ok(()) => {}
        Err(ReplaceError::Unsynced(err)) => {
            tracing::warn!("[Provider] {provider} cache replaced but directory sync failed: {err}")
        }
        Err(ReplaceError::Kept(err)) => return Err(err),
    }
    Ok(gate)
}

/// Keeps the gate in the blocking task until its I/O completes, including on cancellation.
pub(crate) async fn with_cache_gate<T: Send + 'static>(
    gate: CacheGuard,
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<(CacheGuard, T), tokio::task::JoinError> {
    tokio::task::spawn_blocking(move || (gate, work())).await
}

/// True when a local cache file's modification time is older than `interval`.
pub fn is_stale(modified: Option<SystemTime>, interval: Duration) -> bool {
    modified
        .and_then(|at| at.elapsed().ok())
        .is_some_and(|age| age > interval)
}

/// Logs why a source's local file could not be used; one that does not exist yet says nothing.
pub fn warn_unusable_cache(provider: &str, path: &Path, err: &dyn std::error::Error) {
    let missing = err
        .source()
        .and_then(|source| source.downcast_ref::<io::Error>())
        .is_some_and(|source| source.kind() == io::ErrorKind::NotFound);
    if !missing {
        tracing::warn!(
            "[Provider] {provider} local cache unusable ({}): {err}",
            path.display()
        );
    }
}

fn file_digest(home: &HomeDir, path: &Path, limit: u64) -> Option<[u8; 32]> {
    home.open_read(path)
        .and_then(|file| digest_open_stream(file, limit))
        .inspect_err(|err| {
            if err.kind() != io::ErrorKind::NotFound {
                tracing::debug!("[Provider] {} not compared: {err}", path.display());
            }
        })
        .ok()
}

pub enum Response {
    NotModified,
    Body { body: Spilled, etag: Option<String> },
}

pub fn ask_unless(etag: &str, headers: &mut Vec<(String, String)>) {
    headers.retain(|(name, _)| !name.eq_ignore_ascii_case("if-none-match"));
    headers.push(("If-None-Match".to_string(), etag.to_string()));
}

/// `Err` carries a status that is neither a body nor the 304 a `conditional` download asked for.
pub fn read_response(conditional: bool, head: &FetchHead, body: Spilled) -> Result<Response, u16> {
    if conditional && head.status == 304 {
        return Ok(Response::NotModified);
    }
    if !head.is_success() {
        return Err(head.status);
    }
    let etag = head.header("etag").filter(|etag| !etag.is_empty());
    Ok(Response::Body {
        body,
        etag: etag.map(str::to_string),
    })
}

/// mihomo's `HTTPVehicle.Read` asks with `If-None-Match` only while the body its ETag was given for
/// is the one held; here that is the body in the file, not the one published.
#[derive(Clone)]
pub struct Revalidation {
    path: PathBuf,
    limit: u64,
    record: Option<PathBuf>,
    sent: Option<(String, [u8; 32])>,
}

impl Revalidation {
    /// Without `etag_support` nothing is asked or kept, but the file is still not rewritten.
    pub fn new(path: &Path, url: &str, limit: u64, etag_support: bool) -> Revalidation {
        let digest: [u8; 32] = Sha256::digest(url.as_bytes()).into();
        Revalidation {
            path: path.to_path_buf(),
            limit,
            record: etag_support.then(|| Path::new(ETAG_DIR).join(hex::encode(digest))),
            sent: None,
        }
    }

    pub async fn read(
        home: &Arc<HomeDir>,
        path: &Path,
        url: &str,
        limit: u64,
        etag_support: bool,
    ) -> Revalidation {
        let mut this = Revalidation::new(path, url, limit, etag_support);
        let Some(record) = this.record.clone() else {
            return this;
        };
        let (home, path) = (home.clone(), path.to_path_buf());
        let read = tokio::task::spawn_blocking(move || {
            let (sha256, etag) = recorded(&home, &record)?;
            let held = file_digest(&home, &path, limit)?;
            (hex::encode(held) == sha256).then_some((etag, held))
        });
        this.sent = read.await.ok().flatten();
        this
    }

    pub(crate) fn without_condition(&self) -> Revalidation {
        Revalidation {
            sent: None,
            ..self.clone()
        }
    }

    pub async fn download(
        &self,
        fetcher: &dyn Fetcher,
        source: &HttpSource,
        home: &HomeDir,
    ) -> Result<(FetchHead, Result<Response, u16>), FetchError> {
        let mut headers = source
            .header
            .iter()
            .flat_map(|(name, values)| values.iter().map(|value| (name.clone(), value.clone())))
            .collect();
        if let Some((etag, _)) = &self.sent {
            ask_unless(etag, &mut headers);
        }
        let request = FetchRequest {
            url: source.url.clone(),
            headers,
            via_proxy: Some(source.proxy.clone()).filter(|proxy| !proxy.is_empty()),
            limit: self.limit,
            timeout: PROVIDER_TIMEOUT,
        };
        let (head, body) = download_spilled(fetcher, request, home, home.root()).await?;
        let response = read_response(self.sent.is_some(), &head, body);
        Ok((head, response))
    }

    pub(crate) async fn held(&self, home: &Arc<HomeDir>) -> Option<[u8; 32]> {
        let (home, path, limit) = (home.clone(), self.path.clone(), self.limit);
        tokio::task::spawn_blocking(move || file_digest(&home, &path, limit))
            .await
            .ok()
            .flatten()
    }

    pub(crate) async fn keep(
        &self,
        gate: &Arc<CacheGate>,
        home: &Arc<HomeDir>,
    ) -> io::Result<Option<CacheGuard>> {
        let Some((_, sent)) = self.sent else {
            return Ok(None);
        };
        if self.held(home).await != Some(sent) {
            return Ok(None);
        }
        let gate = gate.clone().lock_owned().await;
        if *gate != Some(sent) {
            return Ok(None);
        }
        let (home, path) = (home.clone(), self.path.clone());
        let (gate, touched) = with_cache_gate(gate, move || home.touch(&path))
            .await
            .map_err(io::Error::other)?;
        Ok(touched.is_ok().then_some(gate))
    }

    pub fn payload(self, body: Spilled, etag: Option<String>, held: Option<[u8; 32]>) -> Payload {
        Payload::Downloaded(Box::new(Downloaded {
            body,
            etag,
            held,
            asked: self,
        }))
    }

    fn remember(&self, home: &HomeDir, sha256: [u8; 32], etag: Option<&str>) {
        let Some(record) = &self.record else {
            return;
        };
        let kept = match etag {
            Some(etag) => {
                let text = json!({ "sha256": hex::encode(sha256), "etag": etag }).to_string();
                home.write_private(record, text.as_bytes())
            }
            None => match home.remove_file(record) {
                Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
                removed => removed,
            },
        };
        if let Err(err) = kept {
            tracing::debug!("[Provider] ETag not kept: {err}");
        }
    }
}

fn recorded(home: &HomeDir, record: &Path) -> Option<(String, String)> {
    let bytes = home.read_bounded(record, DEFAULT_RESOURCE_LIMIT).ok()?;
    let value: Value = serde_json::from_slice(&bytes).ok()?;
    let field = |name| Some(value.get(name)?.as_str()?.to_string());
    Some((field("sha256")?, field("etag")?)).filter(|(_, etag)| !etag.is_empty())
}

/// A source's path under the home directory, refused in the core's own ETag records.
pub fn confine_source(home: &HomeDir, path: impl AsRef<Path>) -> io::Result<PathBuf> {
    let confined = home.confine(path)?;
    let relative = confined.strip_prefix(home.root()).unwrap_or(&confined);
    let reserved = relative
        .components()
        .find_map(|component| match component {
            Component::Normal(name) => Some(name),
            _ => None,
        })
        .is_some_and(|name| name.eq_ignore_ascii_case(ETAG_DIR));
    if reserved {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the path is where the core keeps ETags",
        ));
    }
    Ok(confined)
}
