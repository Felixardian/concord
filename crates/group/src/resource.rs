use std::error::Error;
use std::fmt::Display;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use concord_common::backoff::{keep_fresh, retry_until_loaded};
use concord_common::budget::ByteBudget;
use concord_common::sync::lock;
use concord_common::{
    CoreEvent, EventSink, Fetch, Refresh, ResourceKind, ResourcePhase, ResourceUpdate, first_load,
};
use concord_config::provider::HttpSource;
use concord_download::{FetchError, FetchHead, Fetcher};
use concord_platform::{FileWatch, HomeDir};
use tokio_util::sync::CancellationToken;

use crate::cache::{
    CacheGate, CacheGuard, Payload, Response, Revalidation, commit_cache, is_stale,
    warn_unusable_cache, with_cache_gate,
};

#[derive(Clone, Debug, PartialEq)]
pub enum Loaded {
    NotYet,
    Failed(String),
    /// A later update that fails leaves it.
    At(SystemTime),
}

pub enum Fault {
    Io(io::Error),
    Fetch(FetchError),
    Status(u16),
}

pub struct Context<'a> {
    pub events: &'a dyn EventSink,
    pub home: &'a Arc<HomeDir>,
    pub fetcher: &'a dyn Fetcher,
    pub etag_support: bool,
    pub http: Option<&'a HttpSource>,
}

pub trait Contents: Send + Sync {
    type Parsed: Send;
    type Error: Error + From<Fault> + Send;

    fn context(&self) -> Context<'_>;

    /// Ends once the network changes after this call.
    fn network_left(&self) -> impl Future<Output = ()> + Send;

    /// `Resource::load_first`, with what goes before it. True means what is on disk is older
    /// than the update interval.
    fn initial(&self) -> impl Future<Output = Result<bool, Self::Error>> + Send;

    fn first_load_tried(&self) {}

    fn responded(&self, _head: &FetchHead) {}

    fn parse(
        &self,
        body: Arc<Payload>,
        digest: [u8; 32],
    ) -> impl Future<Output = Result<Self::Parsed, Self::Error>> + Send;

    /// Runs once the body is on disk, without `parsed` when it is the one in force.
    fn publish(&self, digest: [u8; 32], parsed: Option<Self::Parsed>);
}

/// mihomo's `Fetcher`: the state and the schedule of one provider, whatever it holds.
pub struct Resource {
    kind: ResourceKind,
    pub name: Arc<str>,
    pub path: Option<PathBuf>,
    pub interval: Duration,
    pub limit: u64,
    loaded: Mutex<Loaded>,
    pub(crate) failures: AtomicU32,
    updating: Arc<AtomicBool>,
    pub gate: Arc<CacheGate>,
}

impl Resource {
    pub fn new(
        kind: ResourceKind,
        name: &str,
        path: Option<PathBuf>,
        interval: u32,
        limit: u64,
    ) -> Self {
        Resource {
            kind,
            name: Arc::from(name),
            path,
            interval: Duration::from_secs(u64::from(interval)),
            limit,
            loaded: Mutex::new(Loaded::NotYet),
            failures: AtomicU32::new(0),
            updating: Arc::default(),
            gate: Arc::default(),
        }
    }

    pub fn path_text(&self) -> String {
        let path = self.path.as_ref();
        path.map_or_else(String::new, |path| path.to_string_lossy().into_owned())
    }

    pub fn loaded(&self) -> Loaded {
        lock(&self.loaded).clone()
    }

    pub fn updated_at(&self) -> Option<SystemTime> {
        match *lock(&self.loaded) {
            Loaded::At(at) => Some(at),
            Loaded::NotYet | Loaded::Failed(_) => None,
        }
    }

    pub fn set_updated_at(&self, at: SystemTime) {
        *lock(&self.loaded) = Loaded::At(at);
    }

    pub fn claim(&self) -> Option<Claim> {
        (!self.updating.swap(true, Ordering::AcqRel)).then(|| Claim(self.updating.clone()))
    }

    fn settle<T, E: Display>(&self, outcome: &Result<T, E>) {
        let Err(err) = outcome else {
            return self.failures.store(0, Ordering::Relaxed);
        };
        self.failures.fetch_add(1, Ordering::Relaxed);
        let mut loaded = lock(&self.loaded);
        if !matches!(*loaded, Loaded::At(_)) {
            *loaded = Loaded::Failed(err.to_string());
        }
    }

    fn report(&self, events: &dyn EventSink, phase: ResourcePhase) {
        if events.enabled() {
            events.publish(CoreEvent::Resource(ResourceUpdate {
                kind: self.kind,
                name: self.name.clone(),
                phase,
            }));
        }
    }

    async fn lock(&self) -> CacheGuard {
        self.gate.clone().lock_owned().await
    }

    /// mihomo's `Fetcher.loadBuf`: one body is parsed, written and published under the gate.
    async fn load<C: Contents>(
        &self,
        contents: &C,
        gate: CacheGuard,
        body: Payload,
        updated_at: Option<SystemTime>,
    ) -> Result<Refresh, C::Error> {
        let body = Arc::new(body);
        let digest = body.sha256();
        let (parsed, refresh) = if *gate == Some(digest) {
            (None, Refresh::Unchanged)
        } else {
            let parsed = contents.parse(body.clone(), digest).await?;
            (Some(parsed), Refresh::Updated)
        };
        let home = contents.context().home;
        let mut gate = commit_cache(&self.name, gate, home, body)
            .await
            .map_err(Fault::Io)?;
        self.set_updated_at(updated_at.unwrap_or_else(SystemTime::now));
        contents.publish(digest, parsed);
        *gate = Some(digest);
        Ok(refresh)
    }

    /// Reads the file under `gate`; the time that comes with it is the file's.
    async fn read(
        &self,
        home: &Arc<HomeDir>,
        path: &Path,
        gate: CacheGuard,
    ) -> Result<(CacheGuard, Payload, Option<SystemTime>), Fault> {
        let (home, path, limit) = (home.clone(), path.to_path_buf(), self.limit);
        let (gate, read) = with_cache_gate(gate, move || home.read_bounded_with_mtime(path, limit))
            .await
            .map_err(|err| Fault::Io(io::Error::other(err)))?;
        let (bytes, modified) = read.map_err(Fault::Io)?;
        Ok((gate, Payload::Read(bytes), modified))
    }

    async fn load_file<C: Contents>(
        &self,
        contents: &C,
        path: &Path,
        gate: CacheGuard,
    ) -> Result<bool, C::Error> {
        let (gate, body, modified) = self.read(contents.context().home, path, gate).await?;
        let refresh = self.load(contents, gate, body, modified).await?;
        Ok(refresh == Refresh::Updated && is_stale(modified, self.interval))
    }

    async fn download<C: Contents>(
        &self,
        contents: &C,
        http: &HttpSource,
        condition: &Revalidation,
    ) -> Result<Response, Fault> {
        let Context { fetcher, home, .. } = contents.context();
        let (head, response) = condition
            .download(fetcher, http, home)
            .await
            .map_err(Fault::Fetch)?;
        contents.responded(&head);
        response.map_err(Fault::Status)
    }

    /// Loads what is on disk, then the network if there is nothing usable. `stand_in` runs under
    /// the gate before either, unless something was published already.
    pub async fn load_first<C: Contents>(
        &self,
        contents: &C,
        stand_in: impl FnOnce(&mut Option<[u8; 32]>) + Send,
    ) -> Result<bool, C::Error> {
        let outcome = self.load_once(contents, stand_in).await;
        self.settle(&outcome);
        outcome
    }

    async fn load_once<C: Contents>(
        &self,
        contents: &C,
        stand_in: impl FnOnce(&mut Option<[u8; 32]>) + Send,
    ) -> Result<bool, C::Error> {
        let Some(path) = &self.path else {
            return Ok(false);
        };
        let mut gate = self.lock().await;
        if self.updated_at().is_some() {
            return Ok(false);
        }
        stand_in(&mut gate);
        let err = match self.load_file(contents, path, gate).await {
            Ok(stale) => return Ok(stale),
            Err(err) => err,
        };
        warn_unusable_cache(&self.name, path, &err);
        let Context {
            http, etag_support, ..
        } = contents.context();
        let Some(http) = http else {
            return Err(err);
        };
        let condition = Revalidation::new(path, &http.url, self.limit, etag_support);
        let Response::Body { body, etag } = self.download(contents, http, &condition).await? else {
            return Err(Fault::Status(304).into());
        };
        let gate = self.lock().await;
        if self.updated_at().is_none() {
            let body = condition.payload(body, etag, None);
            self.load(contents, gate, body, None).await?;
        }
        Ok(false)
    }

    /// mihomo's `Fetcher.Update`. A download's file is read again before the gate is taken, and a
    /// 304 it no longer backs is followed by a download of the whole body.
    pub async fn pull<C: Contents>(&self, contents: &C) -> Result<Refresh, C::Error> {
        let Some(path) = &self.path else {
            self.set_updated_at(SystemTime::now());
            return Ok(Refresh::Unchanged);
        };
        let Context {
            http,
            home,
            etag_support,
            ..
        } = contents.context();
        let Some(http) = http else {
            let (gate, body, _) = self.read(home, path, self.lock().await).await?;
            return self.load(contents, gate, body, None).await;
        };
        let mut asked = Revalidation::read(home, path, &http.url, self.limit, etag_support).await;
        loop {
            match self.download(contents, http, &asked).await? {
                Response::Body { body, etag } => {
                    let held = asked.held(home).await;
                    let body = asked.payload(body, etag, held);
                    return self.load(contents, self.lock().await, body, None).await;
                }
                Response::NotModified => {
                    if let Some(_gate) = asked.keep(&self.gate, home).await.map_err(Fault::Io)? {
                        self.set_updated_at(SystemTime::now());
                        return Ok(Refresh::Unchanged);
                    }
                    tracing::debug!(
                        "[Provider] {} not modified, but the file is not what was published",
                        path.display()
                    );
                    asked = asked.without_condition();
                }
            }
        }
    }

    pub async fn side_load<C: Contents>(
        &self,
        contents: &C,
        data: impl AsRef<[u8]> + Into<Vec<u8>>,
    ) -> Result<(), C::Error> {
        let Some(dest) = self.path.clone() else {
            let inline = "an inline provider takes no side load";
            return Err(Fault::Io(io::Error::new(io::ErrorKind::InvalidInput, inline)).into());
        };
        let load = async {
            ByteBudget::ensure_len(data.as_ref().len(), self.limit)
                .map_err(|exceeded| Fault::Io(exceeded.into_io()))?;
            let body = Payload::SideLoad(data.into(), dest);
            self.load(contents, self.lock().await, body, None).await
        };
        self.reported(contents.context().events, load).await?;
        Ok(())
    }

    pub async fn reported<E: Display>(
        &self,
        events: &dyn EventSink,
        work: impl Future<Output = Result<Refresh, E>>,
    ) -> Result<Refresh, E> {
        let fetch = Fetch::start(|phase| self.report(events, phase));
        let outcome = work.await;
        self.settle(&outcome);
        fetch.finish(ResourcePhase::of(&outcome));
        outcome
    }

    /// Loads the contents, then keeps them fresh until `stop`, which also drops a download under
    /// way. The first load starts at once but is reported only after `answered`, so a host hears
    /// of the provider once the apply that made it has finished.
    pub async fn run<C: Contents>(
        &self,
        contents: &C,
        answered: &CancellationToken,
        stop: &CancellationToken,
    ) {
        tokio::select! {
            () = stop.cancelled() => {}
            () = self.keep_loaded(contents, answered, stop) => {}
        }
    }

    async fn keep_loaded<C: Contents>(
        &self,
        contents: &C,
        answered: &CancellationToken,
        stop: &CancellationToken,
    ) {
        let (name, interval) = (&self.name, self.interval);
        let Context { events, http, .. } = contents.context();
        // Made before the load, so a change to the file while it runs is not missed.
        let watch = self.path.clone().filter(|_| http.is_none());
        let watch = watch.map(FileWatch::new);
        let report = |phase| self.report(events, phase);
        let stale = match first_load(contents.initial(), answered, report).await {
            Ok(stale) => Some(stale),
            Err(err) => {
                let kind = match self.kind {
                    ResourceKind::ProxyProvider => "proxy",
                    _ => "rule",
                };
                tracing::error!("initial {kind} provider {name} error: {err}");
                None
            }
        };
        contents.first_load_tried();
        if let Some(mut watch) = watch {
            loop {
                watch.changed().await;
                // Not claimed: the watcher never reports a change a second time.
                self.update_with_log(contents).await;
            }
        }
        if http.is_none() || interval.is_zero() {
            return;
        }
        if stale.is_none() {
            retry_until_loaded(
                interval,
                stop,
                || contents.network_left(),
                || self.scheduled_pull(contents),
            )
            .await;
        }
        let force = stale == Some(true);
        if force {
            tracing::warn!("[Provider] {name} not updated for a long time, force refresh");
        }
        keep_fresh(interval, self.updated_at(), force, stop, || async {
            self.scheduled_pull(contents).await;
            self.failures.load(Ordering::Relaxed)
        })
        .await;
    }

    pub(crate) async fn scheduled_pull<C: Contents>(&self, contents: &C) -> bool {
        let Some(_claim) = self.claim() else {
            return false;
        };
        self.update_with_log(contents).await
    }

    pub(crate) async fn update_with_log<C: Contents>(&self, contents: &C) -> bool {
        let name = &self.name;
        let events = contents.context().events;
        let pulled = self.reported(events, self.pull(contents)).await;
        match &pulled {
            Ok(Refresh::Unchanged) => {
                tracing::debug!("[Provider] {name}'s content doesn't change");
            }
            Ok(Refresh::Updated) => tracing::info!("[Provider] {name}'s content update"),
            Err(err) => tracing::warn!("[Provider] {name} pull error: {err}"),
        }
        pulled.is_ok()
    }
}

pub struct Claim(Arc<AtomicBool>);

impl Drop for Claim {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}
