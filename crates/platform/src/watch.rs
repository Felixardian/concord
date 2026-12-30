use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::future::pending;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, SystemTime};

use concord_common::sync::lock;
use tokio::sync::Notify;
use tokio::task::AbortHandle;
use tokio::time::{sleep, timeout};

#[cfg(target_vendor = "apple")]
mod apple;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux;
#[cfg(windows)]
mod windows;

#[cfg(target_vendor = "apple")]
use apple::{NAMED, Source};
#[cfg(any(target_os = "linux", target_os = "android"))]
use linux::{NAMED, Source};
#[cfg(windows)]
use windows::{NAMED, Source};

const POLL: Duration = Duration::from_secs(10);
const SETTLE: Duration = Duration::from_millis(100);

static DIRS: Mutex<BTreeMap<PathBuf, Weak<Dir>>> = Mutex::new(BTreeMap::new());

type Stamp = Option<(SystemTime, u64, u64)>;

fn stamp(path: &Path) -> Stamp {
    let meta = std::fs::metadata(path).ok()?;
    #[cfg(unix)]
    let id = std::os::unix::fs::MetadataExt::ino(&meta);
    #[cfg(windows)]
    let id = std::os::windows::fs::MetadataExt::creation_time(&meta);
    Some((meta.modified().ok()?, meta.len(), id))
}

type Waiting = (OsString, Weak<Notify>);

/// Who waits in one directory; `None` once the system no longer watches it.
struct Files(Mutex<Option<Vec<Waiting>>>);

impl Files {
    fn wake(&self, name: Option<&OsStr>) {
        for (file, changed) in lock(&self.0).iter().flatten() {
            if name.is_none_or(|name| name.eq_ignore_ascii_case(file))
                && let Some(changed) = changed.upgrade()
            {
                changed.notify_one();
            }
        }
    }

    fn closed(&self) -> bool {
        lock(&self.0).is_none()
    }
}

/// Dropped with the task however it ends, its runtime going away included.
struct Close(Arc<Files>);

impl Drop for Close {
    fn drop(&mut self) {
        // Closed before anyone wakes, or one that looks in between would go on waiting.
        let files = lock(&self.0.0).take();
        for changed in files
            .iter()
            .flatten()
            .filter_map(|(_, file)| file.upgrade())
        {
            changed.notify_one();
        }
    }
}

struct Dir {
    files: Arc<Files>,
    #[cfg(target_vendor = "apple")]
    source: Arc<Source>,
    task: AbortHandle,
}

impl Dir {
    fn open(path: PathBuf) -> io::Result<Arc<Dir>> {
        let mut dirs = lock(&DIRS);
        dirs.retain(|_, dir| dir.strong_count() > 0);
        if let Some(dir) = dirs.get(&path).and_then(Weak::upgrade)
            && !dir.files.closed()
        {
            return Ok(dir);
        }
        let source = Arc::new(Source::open(&path)?);
        let files = Arc::new(Files(Mutex::new(Some(Vec::new()))));
        let (watching, close) = (source.clone(), Close(files.clone()));
        let watch = async move { while watching.next(|name| close.0.wake(name)).await.is_ok() {} };
        let dir = Arc::new(Dir {
            files,
            #[cfg(target_vendor = "apple")]
            source,
            task: tokio::spawn(watch).abort_handle(),
        });
        dirs.insert(path, Arc::downgrade(&dir));
        Ok(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Watched {
    dir: Arc<Dir>,
    changed: Arc<Notify>,
    #[cfg(target_vendor = "apple")]
    file: Option<(u64, std::fs::File)>,
}

impl Watched {
    fn new(path: &Path) -> io::Result<Self> {
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        let dir = Dir::open(parent.canonicalize()?)?;
        let changed = Arc::new(Notify::new());
        match &mut *lock(&dir.files.0) {
            Some(files) => {
                files.retain(|(_, changed)| changed.strong_count() > 0);
                files.push((name.into(), Arc::downgrade(&changed)));
            }
            None => return Err(io::ErrorKind::NotFound.into()),
        }
        Ok(Watched {
            dir,
            changed,
            #[cfg(target_vendor = "apple")]
            file: None,
        })
    }

    /// A kqueue reports names coming and going in a directory, not a write into one of its files.
    #[cfg(target_vendor = "apple")]
    fn follow(mut self, path: &Path) -> io::Result<Self> {
        let id = stamp(path).map(|(_, _, id)| id);
        if id != self.file.as_ref().map(|(id, _)| *id) {
            self.file = match self.dir.source.follow(path) {
                Err(err) if err.kind() == io::ErrorKind::NotFound => None,
                file => Some(file?),
            };
        }
        Ok(self)
    }
}

/// Notices a file being written or replaced, from the time it is made.
pub struct FileWatch {
    path: PathBuf,
    seen: Stamp,
    watched: Option<Watched>,
    poll: Duration,
    settle: Duration,
}

impl FileWatch {
    pub fn new(path: PathBuf) -> Self {
        FileWatch {
            seen: stamp(&path),
            path,
            watched: None,
            poll: POLL,
            settle: SETTLE,
        }
    }

    fn watch(&mut self) -> io::Result<()> {
        let watched = self.watched.take();
        // Its directory hears nothing of a write to the file it points at.
        if self.path.is_symlink() {
            return Err(io::Error::other("it is a symbolic link"));
        }
        let watched = match watched.filter(|watched| !watched.dir.files.closed()) {
            Some(watched) => watched,
            None => Watched::new(&self.path)?,
        };
        #[cfg(target_vendor = "apple")]
        let watched = watched.follow(&self.path)?;
        self.watched = Some(watched);
        Ok(())
    }

    async fn settled(&mut self) -> bool {
        let mut now = stamp(&self.path);
        while now.is_some() && now != self.seen {
            let written = async {
                match &self.watched {
                    Some(watched) if NAMED => watched.changed.notified().await,
                    _ => pending().await,
                }
            };
            let quiet = timeout(self.settle, written).await.is_err();
            let last = std::mem::replace(&mut now, stamp(&self.path));
            if quiet && now == last {
                self.seen = now;
                return true;
            }
        }
        false
    }

    /// Completes once the file differs from how it was last seen and has stopped changing
    /// for the settling time. A file that disappears is not a change; its return is.
    /// Safe to drop and call again.
    pub async fn changed(&mut self) {
        'watching: loop {
            // Watched first and looked at second: a change between the two is seen by one of them.
            if let Err(err) = self.watch() {
                let (path, poll) = (self.path.display(), self.poll);
                tracing::warn!("{path} cannot be watched, checking it every {poll:?}: {err}");
                while !self.settled().await {
                    sleep(self.poll).await;
                    if self.watch().is_ok() {
                        continue 'watching;
                    }
                }
                return;
            }
            if self.settled().await {
                return;
            }
            if let Some(watched) = &self.watched {
                if !NAMED {
                    // Bounds how often a busy neighbour has the file looked at.
                    sleep(self.settle).await;
                }
                watched.changed.notified().await;
                if NAMED && !watched.dir.files.closed() {
                    // Written, even if its time and size are what they were.
                    self.seen = None;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
