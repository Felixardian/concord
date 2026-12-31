use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use concord_common::sync::lock;
use tokio::sync::Notify;

type PickChange = (Arc<str>, Option<Arc<str>>);

type Map = HashMap<Arc<str>, Held>;

#[derive(Clone)]
pub(crate) struct Held {
    pub proxy: Arc<str>,
    pub probing: bool,
}

/// Picks by group name, so a pick survives a provider swapping the nodes behind
/// it. The engine owns one for every config it will ever run.
#[derive(Default)]
pub struct SelectionStore {
    map: ArcSwap<Map>,
    version: AtomicU64,
    /// The engine drains provider restorations and revocations to publish them in sequence with user choices.
    changes: Mutex<Vec<PickChange>>,
    changes_ready: Notify,
}

/// Marks a group's new pick as under test until dropped.
pub struct Probing {
    store: Arc<SelectionStore>,
    group: Arc<str>,
    proxy: Arc<str>,
}

impl Drop for Probing {
    fn drop(&mut self) {
        self.store.map.rcu(|map| {
            let mut next = Map::clone(map);
            if let Some(held) = next.get_mut(&self.group)
                && Arc::ptr_eq(&held.proxy, &self.proxy)
            {
                held.probing = false;
            }
            next
        });
        self.store.bump_version();
    }
}

impl SelectionStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn version(&self) -> u64 {
        self.version.load(Ordering::Acquire)
    }

    fn bump_version(&self) {
        self.version.fetch_add(1, Ordering::Release);
    }

    /// The saved names are not checked against any group's members.
    pub fn replace_all(&self, picks: impl IntoIterator<Item = (String, String)>) {
        let map: Map = picks
            .into_iter()
            .filter(|(_, proxy)| !proxy.is_empty())
            .map(|(group, proxy)| {
                let proxy = Arc::from(proxy);
                (
                    Arc::from(group),
                    Held {
                        proxy,
                        probing: false,
                    },
                )
            })
            .collect();
        self.map.store(Arc::new(map));
        self.bump_version();
    }

    pub fn get(&self, group: &str) -> Option<Arc<str>> {
        self.held(group).map(|held| held.proxy)
    }

    pub(crate) fn held(&self, group: &str) -> Option<Held> {
        self.map.load().get(group).cloned()
    }

    /// Every non-empty pick, by group name.
    pub fn entries(&self) -> Vec<(String, String)> {
        let mut entries: Vec<(String, String)> = self
            .map
            .load()
            .iter()
            .filter(|(_, held)| !held.proxy.is_empty())
            .map(|(group, held)| (group.to_string(), held.proxy.to_string()))
            .collect();
        entries.sort();
        entries
    }

    pub fn set(&self, group: &str, proxy: &str) {
        let proxy = Arc::from(proxy);
        self.hold(
            &Arc::from(group),
            Held {
                proxy,
                probing: false,
            },
        );
    }

    fn hold(&self, group: &Arc<str>, held: Held) {
        self.map.rcu(|map| {
            let mut next = Map::clone(map);
            next.insert(group.clone(), held.clone());
            next
        });
        self.bump_version();
    }

    pub fn remove(&self, group: &str) -> bool {
        self.remove_if(group, |_| true)
    }

    fn remove_if(&self, group: &str, goes: impl Fn(&Held) -> bool) -> bool {
        let mut removed = false;
        self.map.rcu(|map| {
            let mut next = Map::clone(map);
            removed = next.get(group).is_some_and(&goes) && next.remove(group).is_some();
            next
        });
        if removed {
            self.bump_version();
        }
        removed
    }

    /// While the guard lives, routing steers around the group's pick if its node
    /// is dead but keeps it, so the test decides.
    pub fn set_probing(self: &Arc<Self>, group: &Arc<str>, proxy: &str) -> Probing {
        let (group, proxy) = (group.clone(), Arc::<str>::from(proxy));
        self.hold(
            &group,
            Held {
                proxy: proxy.clone(),
                probing: true,
            },
        );
        Probing {
            store: Arc::clone(self),
            group,
            proxy,
        }
    }

    pub(crate) fn restore_provider_pick(&self, group: &Arc<str>, proxy: &str) {
        self.set(group, proxy);
        self.report(group, Some(Arc::from(proxy)));
    }

    /// Drops `pick`, as [`Self::get`] gave it, unless the group has another by now.
    pub fn revoke(&self, group: &Arc<str>, pick: &Arc<str>) -> bool {
        let removed = self.remove_if(group, |held| Arc::ptr_eq(&held.proxy, pick));
        if removed {
            self.report(group, None);
        }
        removed
    }

    fn report(&self, group: &Arc<str>, proxy: Option<Arc<str>>) {
        lock(&self.changes).push((group.clone(), proxy));
        self.changes_ready.notify_one();
    }

    pub async fn take_changes(&self) -> Vec<PickChange> {
        loop {
            let taken = std::mem::take(&mut *lock(&self.changes));
            if !taken.is_empty() {
                return taken;
            }
            self.changes_ready.notified().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replace_all_drops_the_previous_picks_and_checks_nothing() {
        let store = SelectionStore::new();
        store.set("a", "x");
        store.replace_all([("b".to_string(), "a name nobody has".to_string())]);
        assert_eq!(store.get("a"), None);
        assert_eq!(store.get("b").as_deref(), Some("a name nobody has"));
    }

    #[test]
    fn a_probe_ends_and_a_revocation_drops_only_the_pick_they_began_with() {
        let store = Arc::new(SelectionStore::new());
        let group: Arc<str> = Arc::from("g");
        let earlier = store.set_probing(&group, "n");
        let judged = store.get("g").unwrap();
        let later = store.set_probing(&group, "n");
        drop(earlier);
        assert!(store.held("g").unwrap().probing);
        assert!(!store.revoke(&group, &judged));
        drop(later);
        let held = store.held("g").unwrap();
        assert!(!held.probing);
        assert!(store.revoke(&group, &held.proxy));
    }

    #[test]
    fn remove_says_whether_there_was_a_pick() {
        let store = SelectionStore::new();
        store.set("g", "n");
        assert!(store.remove("g"));
        assert!(!store.remove("g"));
        assert!(store.map.load().is_empty());
    }
}
