use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use concord_common::sync::lock;
use concord_config::mitm::modules::MITM_DIR;
use concord_platform::{HomeDir, StringMapFile};

/// Surge manual (`$persistentStore.write`): 4 MB on iOS, 32 MB on Mac; Concord uses 4 MiB on
/// both platforms.
const MAX_VALUE: usize = 4 << 20;
pub(crate) const MAX_SIZE: usize = 8 << 20;
const FLUSH_DELAY: Duration = Duration::from_millis(10);

pub struct Store {
    home: Arc<HomeDir>,
    /// What the values may take together.
    limit: usize,
    file: Mutex<Option<Arc<StringMapFile>>>,
    scheduled: AtomicBool,
}

impl Store {
    pub fn new(home: Arc<HomeDir>, limit: usize) -> Arc<Store> {
        Arc::new(Store {
            home,
            limit,
            file: Mutex::default(),
            scheduled: AtomicBool::new(false),
        })
    }

    fn file(&self) -> Option<Arc<StringMapFile>> {
        let mut slot = lock(&self.file);
        if slot.is_none() {
            let name = format!("{MITM_DIR}/store.json");
            match StringMapFile::open(self.home.clone(), &name, self.limit) {
                Ok(file) => *slot = Some(Arc::new(file)),
                Err(err) => tracing::warn!("[MITM] opening the script store: {err}"),
            }
        }
        slot.clone()
    }

    pub fn read(&self, key: &str) -> Option<String> {
        self.file()?.get(key)
    }

    pub fn write(self: &Arc<Self>, key: &str, value: &str) -> bool {
        if value.len() > MAX_VALUE {
            tracing::warn!(
                "[MITM] a script stored {} bytes under {key:?}, over the {} MB a value may take",
                value.len(),
                MAX_VALUE >> 20
            );
            return false;
        }
        self.update(key, Some(value))
    }

    pub fn remove(self: &Arc<Self>, key: &str) -> bool {
        self.update(key, None)
    }

    fn update(self: &Arc<Self>, key: &str, value: Option<&str>) -> bool {
        let Some(file) = self.file() else {
            return false;
        };
        if !file.update(key, value) {
            tracing::warn!(
                "[MITM] the script store is full at {} KiB",
                self.limit >> 10
            );
            return false;
        }
        if file.dirty() && !self.scheduled.swap(true, Ordering::AcqRel) {
            let store = self.clone();
            let spawned = std::thread::Builder::new()
                .name("mitm-store".into())
                .spawn(move || {
                    std::thread::sleep(FLUSH_DELAY);
                    store.scheduled.store(false, Ordering::Release);
                    store.flush();
                });
            if spawned.is_err() {
                self.scheduled.store(false, Ordering::Release);
                self.flush();
            }
        }
        true
    }

    pub fn flush(&self) {
        let file = lock(&self.file).clone();
        if let Some(file) = file
            && let Err(err) = file.flush()
        {
            tracing::warn!("[MITM] saving the script store: {err}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_persist_across_stores_and_obey_the_limits() {
        let dir = tempfile::tempdir().unwrap();
        let home = Arc::new(HomeDir::new(dir.path()));
        let store = Store::new(home.clone(), MAX_SIZE);
        assert!(store.write("k", "v"));
        assert!(!store.write("big", &"x".repeat(MAX_VALUE + 1)));
        store.flush();
        let again = Store::new(home, MAX_SIZE);
        assert_eq!(again.read("k").as_deref(), Some("v"));
        assert!(again.remove("k"));
        again.flush();
        assert_eq!(
            Store::new(Arc::new(HomeDir::new(dir.path())), MAX_SIZE).read("k"),
            None
        );
    }

    #[test]
    fn a_host_keeps_the_store_smaller() {
        let dir = tempfile::tempdir().unwrap();
        let most = 1 << 20;
        let engine = super::super::QuickJs::new(Arc::new(HomeDir::new(dir.path())), most);
        assert!(engine.store.write("a", &"x".repeat(most / 2)));
        assert!(!engine.store.write("b", &"x".repeat(most / 2)));
    }

    #[cfg(unix)]
    #[test]
    fn the_store_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(Arc::new(HomeDir::new(dir.path())), MAX_SIZE);
        store.write("k", "v");
        store.flush();
        let mode = std::fs::metadata(dir.path().join("mitm/store.json"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn an_older_json_store_is_read_and_rewritten_whole() {
        let dir = tempfile::tempdir().unwrap();
        let home = Arc::new(HomeDir::new(dir.path()));
        let file = dir.path().join("mitm/store.json");
        home.write_private(&file, br#"{"keep":"kept","remove":"old"}"#)
            .unwrap();
        let store = Store::new(home.clone(), MAX_SIZE);
        assert_eq!(store.read("remove").as_deref(), Some("old"));
        assert!(store.remove("remove"));
        store.flush();
        let again = Store::new(home, MAX_SIZE);
        assert_eq!(again.read("remove"), None);
        assert_eq!(again.read("keep").as_deref(), Some("kept"));
    }
}
