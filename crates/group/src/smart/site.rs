use std::collections::{BTreeMap, HashMap, VecDeque};
use std::hash::{BuildHasherDefault, Hasher};
use std::sync::Arc;
use std::time::Duration;

use sha2::{Digest, Sha256};

use super::wait::{CLEARLY_SLOWER, Wait};
use super::{SITE_KEPT, SITE_LIMIT, SITE_PROBLEM_NODES, SITE_TTL, Salt, Stamp};

const SITE_WAITS: usize = 4;

/// The site of a flow as the memory knows it: a salted hash, so that no name is kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SiteKey(u64);

impl SiteKey {
    pub(super) fn new(salt: &Salt, name: &str) -> SiteKey {
        SiteKey(hashed(salt, name))
    }

    pub(super) fn from_raw(key: u64) -> SiteKey {
        SiteKey(key)
    }

    pub(super) fn raw(self) -> u64 {
        self.0
    }
}

pub(crate) fn hashed(salt: &Salt, name: &str) -> u64 {
    let digest = Sha256::new()
        .chain_update(salt)
        .chain_update(name)
        .finalize();
    let mut head = [0; 8];
    head.iter_mut()
        .zip(digest)
        .for_each(|(to, from)| *to = from);
    u64::from_be_bytes(head)
}

/// `SiteKey` is a hash already.
#[derive(Default)]
struct Hashed(u64);

impl Hasher for Hashed {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.0 = self.0.rotate_left(8) ^ u64::from(*byte);
        }
    }

    fn write_u64(&mut self, key: u64) {
        self.0 = key;
    }
}

pub(super) struct Unanswered {
    pub id: u64,
    pub node: Arc<str>,
    pub judged: bool,
}

pub(super) struct Site {
    seq: i64,
    used: Stamp,
    pub node: Arc<str>,
    pub demoted: Vec<Arc<str>>,
    pub problem: bool,
    /// Unused for an hour, or remembered from another network or run: it only says where to start.
    pub aged: bool,
    pub cut: bool,
    /// The last two waits through `node` since the site came to it, the newest first.
    recent: [Option<f32>; 2],
    /// The wait that sent the site to `node` untried, until `node` has shown its own.
    trial: Option<f32>,
    waits: Vec<Wait>,
    pub flows: Vec<Unanswered>,
}

impl Site {
    pub fn select(&mut self, node: &Arc<str>, trial: Option<f32>) {
        if self.node == *node {
            return;
        }
        self.node = node.clone();
        self.cut = false;
        self.recent = [None; 2];
        self.trial = trial;
    }

    pub fn has_waited(&self) -> bool {
        self.recent[0].is_some()
    }

    pub fn waited(&self, at_once: bool) -> Option<f32> {
        match self.recent {
            [Some(last), _] if at_once => Some(last),
            [Some(last), Some(before)] => Some(last.min(before)),
            _ => None,
        }
    }

    pub fn wait(&self, node: &str) -> Option<&Wait> {
        self.waits.iter().find(|wait| &*wait.node == node)
    }

    pub fn waits(&self) -> &[Wait] {
        &self.waits
    }

    pub fn is_demoted(&self, node: &str) -> bool {
        self.demoted.iter().any(|name| name.as_ref() == node)
    }

    /// Takes the flow out of its entry; `Some(judged)` when it was still there.
    pub fn unregister(&mut self, id: u64) -> Option<bool> {
        let at = self.flows.iter().position(|flow| flow.id == id)?;
        Some(self.flows.swap_remove(at).judged)
    }

    pub fn observe(&mut self, node: &Arc<str>, ms: f32) -> Option<bool> {
        match self.waits.iter_mut().find(|wait| wait.node == *node) {
            Some(wait) => wait.update(ms),
            None => {
                let all = self.waits.iter().enumerate();
                let others = all.filter(|(_, wait)| wait.node != self.node);
                if self.waits.len() >= SITE_WAITS
                    && let Some((at, _)) = others.min_by_key(|(_, wait)| !wait.is_aged())
                {
                    self.waits.remove(at);
                }
                self.waits.push(Wait::first(node.clone(), ms));
            }
        }
        if self.node != *node {
            return None;
        }
        self.aged = false;
        let [last, _] = self.recent;
        self.recent = [Some(ms), last];
        let before = self.trial.take()?;
        Some(before > ms * CLEARLY_SLOWER)
    }

    pub fn is_aged(&self, now: Stamp) -> bool {
        self.aged || now.since(&self.used) >= SITE_TTL
    }

    fn age(&mut self) {
        self.aged = true;
        self.cut = false;
        self.problem = false;
        self.demoted.clear();
        self.recent = [None; 2];
        self.trial = None;
        self.waits.iter_mut().for_each(Wait::age);
    }
}

/// The `older` waits take the room left and go first, where `Site::observe` drops from.
pub(super) fn fill<T>(waits: &mut Vec<T>, older: Vec<T>, same: impl Fn(&T, &T) -> bool) {
    for wait in older.into_iter().rev() {
        if waits.len() < SITE_WAITS && !waits.iter().any(|held| same(held, &wait)) {
            waits.insert(0, wait);
        }
    }
}

struct Watch {
    since: Stamp,
    site: SiteKey,
    id: u64,
}

#[derive(Default)]
pub(super) struct SiteBook {
    map: HashMap<SiteKey, Site, BuildHasherDefault<Hashed>>,
    order: BTreeMap<i64, SiteKey>,
    next: i64,
    watch: VecDeque<Watch>,
}

impl SiteBook {
    pub fn forgive(&mut self) {
        self.watch.clear();
        for site in self.map.values_mut() {
            site.demoted.clear();
            site.problem = false;
            site.cut = false;
            site.flows.clear();
        }
    }

    pub fn newest(&self) -> impl Iterator<Item = (SiteKey, &Site)> {
        let keys = self.order.values().rev();
        keys.filter_map(|key| Some((*key, self.map.get(key)?)))
    }

    /// Called with the newest first: a site that is new here goes before all there are, if there is room.
    pub fn recall(&mut self, site: SiteKey, node: &Arc<str>, waits: Vec<Wait>, now: Stamp) {
        if !self.map.contains_key(&site) && self.map.len() < SITE_LIMIT {
            let seq = self.order.keys().next().unwrap_or(&self.next) - 1;
            self.add(seq, site, node, now);
        }
        if let Some(entry) = self.map.get_mut(&site) {
            if entry.waits.is_empty() && entry.demoted.is_empty() {
                entry.select(node, None);
                entry.aged = true;
            }
            fill(&mut entry.waits, waits, |held, wait| held.node == wait.node);
        }
    }

    pub fn get(&self, site: SiteKey) -> Option<&Site> {
        self.map.get(&site)
    }

    pub fn get_mut(&mut self, site: SiteKey) -> Option<&mut Site> {
        self.map.get_mut(&site)
    }

    /// Keeps the `SITE_KEPT` sites used last, and beyond them those used within `SITE_TTL`.
    pub fn expire(&mut self, now: Stamp) {
        while self.map.len() > SITE_KEPT
            && let Some((_, key)) = self.order.first_key_value()
        {
            let key = *key;
            if self
                .map
                .get(&key)
                .is_some_and(|entry| now.since(&entry.used) < SITE_TTL)
            {
                break;
            }
            self.order.pop_first();
            self.map.remove(&key);
        }
    }

    pub fn renew(&mut self, site: SiteKey, now: Stamp) -> Option<&mut Site> {
        let entry = self.map.get_mut(&site)?;
        self.order.remove(&entry.seq);
        if !entry.aged && entry.is_aged(now) {
            entry.age();
        }
        entry.seq = self.next;
        entry.used = now;
        self.order.insert(self.next, site);
        self.next += 1;
        Some(entry)
    }

    pub fn insert(&mut self, site: SiteKey, node: &Arc<str>, now: Stamp) -> &mut Site {
        if let Some(old) = self.map.remove(&site) {
            self.order.remove(&old.seq);
        }
        while self.map.len() >= SITE_LIMIT {
            let Some((_, key)) = self.order.pop_first() else {
                break;
            };
            self.map.remove(&key);
        }
        let seq = self.next;
        self.next += 1;
        self.add(seq, site, node, now)
    }

    fn add(&mut self, seq: i64, site: SiteKey, node: &Arc<str>, now: Stamp) -> &mut Site {
        self.order.insert(seq, site);
        self.map.entry(site).or_insert_with(|| Site {
            seq,
            used: now,
            node: node.clone(),
            demoted: Vec::new(),
            problem: false,
            aged: false,
            cut: false,
            recent: [None; 2],
            trial: None,
            waits: Vec::new(),
            flows: Vec::new(),
        })
    }

    /// Demotes `node` for `site`; a third demoted node makes the site a problem and fixes it on the demoted
    /// node that answered fastest.
    pub fn demote(&mut self, site: SiteKey, node: &Arc<str>) {
        let Some(entry) = self.map.get_mut(&site) else {
            return;
        };
        // The failure is of now, and says more than what is remembered.
        entry.aged = false;
        if !entry.is_demoted(node) {
            entry.demoted.push(node.clone());
        }
        if entry.problem || entry.demoted.len() < SITE_PROBLEM_NODES {
            return;
        }
        entry.problem = true;
        let fastest = entry
            .demoted
            .iter()
            .filter_map(|name| entry.wait(name))
            .min_by(|a, b| a.ms().total_cmp(&b.ms()))
            .map(|wait| wait.node.clone());
        if let Some(name) = fastest {
            entry.select(&name, None);
        }
    }

    pub fn register(&mut self, site: SiteKey, node: &Arc<str>, id: u64, since: Stamp) {
        let Some(entry) = self.map.get_mut(&site) else {
            return;
        };
        entry.flows.push(Unanswered {
            id,
            node: node.clone(),
            judged: false,
        });
        self.watch.push_back(Watch { since, site, id });
    }

    /// Marks each flow that has gone `limit` without a download as judged and returns it once.
    pub fn overdue(&mut self, now: Stamp, limit: Duration) -> Vec<(Arc<str>, SiteKey, Duration)> {
        let mut out = Vec::new();
        while let Some(front) = self.watch.front() {
            let waited = now.since(&front.since);
            if waited < limit {
                break;
            }
            let Some(Watch { site, id, .. }) = self.watch.pop_front() else {
                break;
            };
            let Some(entry) = self.map.get_mut(&site) else {
                continue;
            };
            if let Some(flow) = entry
                .flows
                .iter_mut()
                .find(|flow| flow.id == id && !flow.judged)
            {
                flow.judged = true;
                out.push((flow.node.clone(), site, waited));
            }
        }
        out
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.map.len()
    }
}
