//! A module's refresh: downloads without any lock, then under `gate` places the new files,
//! compiles from them and only when that passes writes the index and installs that engine.

use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use concord_common::budget::DEFAULT_RESOURCE_LIMIT;
use concord_common::sync::lock;
use concord_common::{ResourceKind, ResourcePhase, ResourceUpdate};
use concord_config::mitm::modules::stored_name_of;
use concord_config::mitm::text::shown_start;
use concord_download::{Spilled, download_spilled};
use concord_group::{Response, ask_unless, read_response};
use concord_mitm::{Mitm, SectionError};
use tokio_util::sync::CancellationToken;

use super::super::disk;
use super::super::index::{FetchFailure, Index, managed_path, staging_dir};
use super::{Applied, ModuleRefresh, Refetch, ResourceStore, StoreState};
use crate::error::{Failure, ResourceError};
use crate::resources::{digest_open_stream, rule_set_request};

/// The file a URL has now.
struct Answer {
    name: String,
    size: u64,
    etag: Option<String>,
    /// `None` when it is the one `managed/` held as the request was sent.
    body: Option<Spilled>,
}

type Fetched = Result<Answer, FetchFailure>;

/// One URL's answer, numbered as its request was sent.
struct Download {
    url: String,
    request: u64,
    fetched: Fetched,
}

#[derive(Clone)]
struct RefreshJob {
    mitm: Arc<Mitm>,
    applied: Arc<Applied>,
    module_name: String,
    user_agent: Option<String>,
    id: u64,
    cancel: CancellationToken,
}

struct Candidate {
    index: Index,
    /// The downloads whose content `managed/` does not hold, by stored name.
    staged: Vec<(String, Spilled)>,
    /// Whether the engine in force reads other content than the candidate's.
    content: bool,
    failure: Option<String>,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Puts back each file this refresh changed that a line with a new error reads, recording the
/// error on its URL. `false` when an error is on no such file: the whole refresh is refused then.
fn hold_back(index: &mut Index, held: &Index, applied: &Applied, errors: &[SectionError]) -> bool {
    let file = |index: &Index, url| index.urls.get(url).and_then(|entry| entry.file.clone());
    let mut changed: HashMap<(Arc<str>, usize), Vec<&String>> = HashMap::new();
    for module in applied.modules.iter().filter(|module| module.in_force()) {
        let origin = module.origin();
        let resources = module.def.resources.iter();
        for resource in resources.filter(|each| file(index, &each.url) != file(held, &each.url)) {
            for line in &resource.lines {
                let read = changed.entry((origin.clone(), *line as usize)).or_default();
                read.push(&resource.url);
            }
        }
    }
    // Each file is told the last error of the lines that read it.
    let mut blamed = HashMap::new();
    for error in errors.iter().rev() {
        let line = error.module.clone().map(|module| (module, error.line));
        let Some(urls) = line.and_then(|line| changed.get_mut(&line)) else {
            return false;
        };
        for url in std::mem::take(urls) {
            blamed.entry(url).or_insert(&error.error.message);
        }
    }
    for (url, message) in blamed {
        let mut entry = held.urls.get(url).cloned().unwrap_or_default();
        entry.error = Some(FetchFailure::other(shown_start(message)));
        index.urls.insert(url.clone(), entry);
    }
    true
}

impl ResourceStore {
    /// Downloads the remote files `which` names for the profile in force; refuses a module name
    /// that profile does not have.
    pub(in super::super) fn fill(
        self: &Arc<Self>,
        mitm: Arc<Mitm>,
        which: Refetch,
    ) -> Result<(), Failure> {
        let mut state = lock(&self.state);
        let StoreState {
            index,
            profile,
            next_refresh_id,
            ..
        } = &mut *state;
        let Some(profile) = profile else {
            return Ok(());
        };
        let applied = Arc::clone(&profile.applied);
        let named: Vec<_> = applied
            .modules
            .iter()
            .filter(|module| match &which {
                Refetch::Module(name) | Refetch::File(name, _) => module.spec.name == *name,
                Refetch::Missing | Refetch::All => true,
            })
            .collect();
        if let Refetch::Module(name) | Refetch::File(name, _) = &which
            && named.is_empty()
        {
            return Err(Failure::InvalidArguments(format!("no module named {name}")));
        }
        if let Refetch::File(name, url) = &which {
            let mut resources = named.iter().flat_map(|module| &module.def.resources);
            if !resources.any(|resource| resource.url == *url) {
                let detail = format!("module {name} reads no file at {url}");
                return Err(Failure::InvalidArguments(detail));
            }
        }
        // With MITM off nothing compiles a fetched file, so a refresh could not refuse one.
        if !applied.section.enable {
            return Ok(());
        }
        for module in named.into_iter().filter(|module| module.in_force()) {
            let mut seen = HashSet::new();
            let urls: Vec<String> = module
                .def
                .resources
                .iter()
                .map(|resource| &resource.url)
                .filter(|url| seen.insert(url.as_str()))
                .filter(|url| match &which {
                    Refetch::Missing => !index
                        .urls
                        .get(*url)
                        .is_some_and(|entry| entry.file.is_some()),
                    Refetch::All | Refetch::Module(_) => true,
                    Refetch::File(name, one) => *url == one && !profile.is_fetching(name, one),
                })
                .cloned()
                .collect();
            if urls.is_empty() {
                continue;
            }
            *next_refresh_id += 1;
            let job = RefreshJob {
                mitm: Arc::clone(&mitm),
                applied: Arc::clone(&applied),
                module_name: module.spec.name.clone(),
                user_agent: module.spec.user_agent.clone(),
                id: *next_refresh_id,
                cancel: CancellationToken::new(),
            };
            let refreshes = profile.refreshes.entry(job.module_name.clone());
            let refreshes = refreshes.or_default();
            if !matches!(which, Refetch::File(..)) {
                refreshes.clear();
            }
            refreshes.push(ModuleRefresh {
                id: job.id,
                fetching: urls.iter().cloned().collect(),
                _cancel: job.cancel.clone().drop_guard(),
            });
            self.enqueue_event(&job.module_name, ResourcePhase::Updating);
            let store = Arc::clone(self);
            applied
                .tasks
                .spawn_to_end(async move { store.run_module_refresh(job, urls).await });
        }
        Ok(())
    }

    async fn run_module_refresh(self: Arc<Self>, job: RefreshJob, urls: Vec<String>) {
        let downloads = tokio::select! {
            biased;
            () = job.cancel.cancelled() => return,
            downloads = self.download_all(&job, urls) => downloads,
        };
        let _gate = tokio::select! {
            biased;
            () = job.cancel.cancelled() => return,
            gate = self.gate.clone().lock_owned() => gate,
        };
        // A profile is replaced only under `gate`, so the publish installs into the one checked.
        if !Self::is_current(&lock(&self.state), &job) {
            return;
        }
        let phase = match self.publish(&job, downloads).await {
            Ok(phase) => phase,
            Err(err) => {
                tracing::warn!(module = %job.module_name, "[MITM] refresh failed: {err}");
                ResourcePhase::Failed(err.detail)
            }
        };
        let mut state = lock(&self.state);
        if Self::is_current(&state, &job)
            && let Some(profile) = &mut state.profile
            && let Some(refreshes) = profile.refreshes.get_mut(&job.module_name)
        {
            refreshes.retain(|refresh| refresh.id != job.id);
            self.enqueue_event(&job.module_name, phase);
        }
    }

    fn is_current(state: &StoreState, job: &RefreshJob) -> bool {
        state
            .profile
            .as_ref()
            .and_then(|profile| profile.refreshes.get(&job.module_name))
            .is_some_and(|refreshes| refreshes.iter().any(|refresh| refresh.id == job.id))
    }

    /// Downloads `urls` under one permit. A URL that cannot be fetched or spilled records why,
    /// and the others still install.
    async fn download_all(&self, job: &RefreshJob, urls: Vec<String>) -> Vec<Download> {
        let _permit = self.downloads.acquire().await;
        let mut downloads = Vec::with_capacity(urls.len());
        for url in urls {
            let held = match job.applied.etag_support {
                true => self.held(&url).await,
                false => None,
            };
            let request = {
                let mut state = lock(&self.state);
                state.next_request += 1;
                state.next_request
            };
            let fetched = self.download(job, &url, held).await;
            downloads.push(Download {
                url,
                request,
                fetched,
            });
        }
        downloads
    }

    /// The file of `url` and the ETag to ask with, if that file is as it was downloaded.
    async fn held(&self, url: &str) -> Option<Answer> {
        let entry = lock(&self.state).index.urls.get(url).cloned()?;
        let answer = Answer {
            name: entry.file?,
            size: entry.size?,
            etag: Some(entry.etag?),
            body: None,
        };
        let (home, url) = (Arc::clone(&self.home), url.to_owned());
        let checked = self.io_tasks.spawn_blocking(move || {
            let file = home.open_read(home.join(managed_path(&answer.name))).ok()?;
            let digest = digest_open_stream(file, DEFAULT_RESOURCE_LIMIT).ok()?;
            (stored_name_of(&url, &digest) == answer.name).then_some(answer)
        });
        checked.await.ok().flatten()
    }

    async fn download(&self, job: &RefreshJob, url: &str, held: Option<Answer>) -> Fetched {
        let mut request = rule_set_request(url);
        let agent = job.user_agent.clone();
        let agent = agent.map(|agent| ("User-Agent".to_owned(), agent));
        request.headers.extend(agent);
        if let Some(etag) = held.as_ref().and_then(|held| held.etag.as_deref()) {
            ask_unless(etag, &mut request.headers);
        }
        let staging = self.home.join(staging_dir());
        let (head, body) = download_spilled(&*self.fetcher, request, &self.home, &staging)
            .await
            .map_err(|err| FetchFailure::of(ResourceError::Fetch(err)))?;
        let status = |code| FetchFailure::of(ResourceError::Status(code));
        match read_response(held.is_some(), &head, body).map_err(status)? {
            Response::NotModified => held.ok_or_else(|| status(head.status)),
            Response::Body { body, etag } => Ok(Answer {
                name: stored_name_of(url, &body.sha256()),
                size: body.len(),
                etag: etag.filter(|_| job.applied.etag_support),
                body: Some(body),
            }),
        }
    }

    /// Records the requests among `answered` whose answer the index now holds.
    fn record_published(state: &mut StoreState, answered: Vec<(String, u64)>) {
        let StoreState {
            index, published, ..
        } = state;
        for (url, request) in answered {
            if index
                .urls
                .get(&url)
                .is_some_and(|entry| entry.error.is_none())
            {
                published.insert(url, request);
            }
        }
        published.retain(|url, _| index.urls.contains_key(url));
    }

    /// Caller holds `gate`. An answer to a request older than the one already published for its
    /// URL is dropped. Content that brings an error the profile in force lacks changes
    /// neither the index nor the engine; its files keep their content names, no index entry
    /// naming them, until the next run's first apply.
    async fn publish(
        self: &Arc<Self>,
        job: &RefreshJob,
        downloads: Vec<Download>,
    ) -> Result<ResourcePhase, FetchFailure> {
        let mut answered = Vec::new();
        let downloads: Vec<(String, Fetched)> = {
            let state = lock(&self.state);
            let newest = |download: &Download| {
                let published = state.published.get(&download.url);
                published.is_none_or(|published| *published < download.request)
            };
            downloads
                .into_iter()
                .filter(newest)
                .inspect(|download| answered.push((download.url.clone(), download.request)))
                .map(|download| (download.url, download.fetched))
                .collect()
        };
        let store = Arc::clone(self);
        let candidate = self
            .io_tasks
            .spawn_blocking(move || store.candidate(downloads))
            .await
            .map_err(FetchFailure::other)?;
        let Candidate {
            mut index,
            staged,
            content,
            mut failure,
        } = candidate;
        if !content && index == lock(&self.state).index {
            Self::record_published(&mut lock(&self.state), answered);
            return Ok(match failure {
                Some(detail) => ResourcePhase::Failed(detail),
                None => ResourcePhase::Unchanged,
            });
        }
        let mut engine = None;
        if content {
            let home = Arc::clone(&self.home);
            self.io_tasks
                .spawn_blocking(move || {
                    staged.iter().try_for_each(|(name, spilled)| {
                        let mut source = spilled.reader()?;
                        home.write_private_with(home.join(managed_path(name)), |out| {
                            io::copy(&mut source, out).map(drop)
                        })
                    })
                })
                .await
                .map_err(FetchFailure::other)?
                .map_err(FetchFailure::local)?;
            let mut checked = job
                .mitm
                .prepare(Self::target(&index, &job.applied), &job.applied.tasks)
                .await
                .map_err(FetchFailure::other)?;
            let refused = job.mitm.new_errors(&checked);
            if let Some(first) = refused.first() {
                let held = lock(&self.state).index.clone();
                if !hold_back(&mut index, &held, &job.applied, &refused) {
                    return Err(FetchFailure::other(first));
                }
                failure.get_or_insert_with(|| first.to_string());
                // Two candidates at once would be more than an iOS extension has room for.
                drop(checked);
                checked = job
                    .mitm
                    .prepare(Self::target(&index, &job.applied), &job.applied.tasks)
                    .await
                    .map_err(FetchFailure::other)?;
                if let Some(error) = job.mitm.new_errors(&checked).first() {
                    return Err(FetchFailure::other(error));
                }
            }
            engine = Some(checked);
        }
        let phase = match failure {
            Some(detail) => ResourcePhase::Failed(detail),
            None if content => ResourcePhase::Updated,
            None => ResourcePhase::Unchanged,
        };
        let home = Arc::clone(&self.home);
        let index = self
            .io_tasks
            .spawn_blocking(move || disk::write_index(&home, &index).map(|()| index))
            .await
            .map_err(FetchFailure::other)?
            .map_err(FetchFailure::local)?;
        let installed = engine.is_some();
        {
            let mut state = lock(&self.state);
            state.index = index;
            Self::record_published(&mut state, answered);
            if let Some(engine) = engine {
                Self::install(&job.mitm, engine, &job.applied.tasks);
            }
        }
        if installed {
            self.table.set_closed_capacity(job.mitm.capture_entries());
        }
        Ok(phase)
    }

    fn candidate(&self, downloads: Vec<(String, Fetched)>) -> Candidate {
        let mut out = Candidate {
            index: lock(&self.state).index.clone(),
            staged: Vec::new(),
            content: false,
            failure: None,
        };
        let now = unix_now();
        for (url, fetched) in downloads {
            let entry = out.index.urls.entry(url).or_default();
            let checked = fetched.and_then(|mut answer| {
                let unwritten = match answer.body.take() {
                    Some(body) => self.unwritten(&answer.name, body)?,
                    None => None,
                };
                Ok((answer, unwritten))
            });
            let (answer, unwritten) = match checked {
                Ok(checked) => checked,
                Err(error) => {
                    out.failure.get_or_insert_with(|| error.detail.clone());
                    entry.error = Some(error);
                    continue;
                }
            };
            let renamed = entry.file.as_ref() != Some(&answer.name);
            if renamed || entry.error.is_some() || entry.fetched_at.is_none() {
                entry.file = Some(answer.name.clone());
                entry.error = None;
                entry.fetched_at = Some(now);
            }
            entry.size = Some(answer.size);
            entry.etag = answer.etag;
            out.content |= renamed || unwritten.is_some();
            out.staged.extend(unwritten.map(|body| (answer.name, body)));
        }
        out
    }

    /// `body`, unless `managed/` holds it. A file damaged on disk keeps its name, and is written
    /// again.
    fn unwritten(&self, name: &str, body: Spilled) -> Result<Option<Spilled>, FetchFailure> {
        let held = match self.home.open_read(self.home.join(managed_path(name))) {
            Ok(held) => digest_open_stream(held, DEFAULT_RESOURCE_LIMIT).ok(),
            Err(err) if err.kind() == io::ErrorKind::NotFound => None,
            Err(err) => return Err(FetchFailure::local(err)),
        };
        Ok((held != Some(body.sha256())).then_some(body))
    }

    fn enqueue_event(&self, module_name: &str, phase: ResourcePhase) {
        self.events.enqueue_mitm_resource(ResourceUpdate {
            kind: ResourceKind::MitmModule,
            name: Arc::from(module_name),
            phase,
        });
    }
}
