use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::fmt;
use std::hash::Hash;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use concord_common::sync::lock;
use tokio::time::Instant;

use crate::rules::BodyRewrite;
use crate::script::ScriptError;
use crate::undecrypted::Undecrypted;

const TELL_AGAIN: Duration = Duration::from_secs(60);

/// Hosts told of at once; past them the counts start over.
const MAX_TOLD_HOSTS: usize = 256;

/// The copies of a body alive at once while it is worked on: as it came, decoded, as the work
/// returned it, and on its way out.
pub(crate) const BODY_COPIES: usize = 4;

/// A script's heap before it touches a body: the prelude, and as much again to work in.
const SCRIPT_BASE: u64 = 4 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Shortage {
    Memory,
    Pressure,
    Bodies,
    Size,
    Encoding,
    Depth,
    Turn,
    Time,
    Failed,
    Rewrite,
}

impl fmt::Display for Shortage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Shortage::Memory => "it needs more memory than is left",
            Shortage::Pressure => "memory is short",
            Shortage::Bodies => "the bodies being worked on fill the buffer",
            Shortage::Size => "the body is too large to work on, or in an encoding not read here",
            Shortage::Encoding => "the body does not decode as its Content-Encoding says",
            Shortage::Depth => "what it gave is nested too deep",
            Shortage::Rewrite => "a rewrite of the body before it was left undone",
            Shortage::Turn => "it got no turn in time",
            Shortage::Time => "it did not finish in time",
            Shortage::Failed => "it failed",
        })
    }
}

#[derive(Debug)]
pub(crate) enum Unrun {
    Short(Shortage),
    Failed(ScriptError),
}

impl From<ScriptError> for Unrun {
    fn from(err: ScriptError) -> Unrun {
        Unrun::Failed(err)
    }
}

impl From<Unrun> for ScriptError {
    fn from(unrun: Unrun) -> ScriptError {
        match unrun {
            Unrun::Short(why) => ScriptError(why.to_string()),
            Unrun::Failed(err) => err,
        }
    }
}

struct Told {
    at: Instant,
    since: u32,
}

/// What to add to the line of `key`, `None` while the last one is under [`TELL_AGAIN`] old.
fn due<K: Eq + Hash>(told: &mut HashMap<K, Told>, key: K) -> Option<String> {
    let now = Instant::now();
    told.retain(|_, told| told.since > 0 || now.duration_since(told.at) < TELL_AGAIN);
    let first = Told { at: now, since: 0 };
    let since = match told.entry(key) {
        Entry::Vacant(new) => {
            new.insert(first);
            0
        }
        Entry::Occupied(mut told) if now.duration_since(told.get().at) < TELL_AGAIN => {
            let since = &mut told.get_mut().since;
            *since = since.saturating_add(1);
            return None;
        }
        Entry::Occupied(mut told) => told.insert(first).since,
    };
    Some(match since {
        0 => String::new(),
        more => format!(" ({more} more since last told)"),
    })
}

#[derive(Default)]
struct ToldAll {
    work: HashMap<(Shortage, String), Told>,
    hosts: HashMap<(Undecrypted, String), Told>,
}

pub struct MemoryLine {
    pub below: u64,
    pub armed: u64,
    pub reached: Box<dyn Fn() + Send + Sync>,
}

pub(crate) struct Room {
    line: Option<MemoryLine>,
    told: Mutex<ToldAll>,
}

impl Room {
    pub(crate) fn new(line: Option<MemoryLine>) -> Arc<Room> {
        Arc::new(Room {
            line,
            told: Mutex::default(),
        })
    }

    /// Where the host sets no memory limit, a body over a size limit is the user's own setting.
    pub(crate) fn minor(&self, why: Shortage) -> bool {
        self.line.is_none() && why == Shortage::Size
    }

    pub(crate) fn left(&self) -> Option<u64> {
        let line = self.line.as_ref()?;
        self.check();
        Some(
            line.below
                .saturating_sub(concord_platform::process_memory_reach()?),
        )
    }

    /// The host's watchdog reads the footprint, so this does too.
    pub(crate) fn check(&self) {
        if let Some(line) = &self.line
            && concord_platform::process_memory_footprint().is_some_and(|used| used >= line.armed)
        {
            (line.reached)();
        }
    }

    pub(crate) fn tell(&self, why: Shortage, work: &str, host: &str) {
        let Some(more) = due(&mut lock(&self.told).work, (why, work.to_owned())) else {
            return;
        };
        if self.minor(why) {
            tracing::info!("[MITM] {work} left {host} as it came: {why}{more}");
        } else {
            tracing::warn!("[MITM] {work} left {host} as it came: {why}{more}");
        }
    }

    pub(crate) fn tell_undecrypted(
        &self,
        why: Undecrypted,
        host: &str,
        error: Option<&dyn fmt::Display>,
    ) {
        let more = {
            let hosts = &mut lock(&self.told).hosts;
            let key = (why, host.to_owned());
            if hosts.len() >= MAX_TOLD_HOSTS && !hosts.contains_key(&key) {
                hosts.clear();
            }
            due(hosts, key)
        };
        let Some(more) = more else {
            return;
        };
        let error = error.map(|error| format!(": {error}")).unwrap_or_default();
        if why.is_shortage() {
            tracing::warn!("[MITM] {host} is not decrypted: {why}{error}{more}");
        } else {
            tracing::info!("[MITM] {host} is not decrypted: {why}{error}{more}");
        }
    }
}

pub(crate) fn fits(left: Option<u64>, bytes: usize) -> bool {
    left.is_none_or(|left| bytes as u64 <= left)
}

pub(crate) fn script_heap(left: Option<u64>, has_body: bool, slot: u64) -> Option<u64> {
    let left = match left {
        None => slot,
        Some(left) if has_body => left,
        Some(left) => left.max(SCRIPT_BASE),
    };
    (left > 0).then(|| left.min(slot))
}

pub(crate) fn rewrites(rules: &[Arc<BodyRewrite>]) -> String {
    let mut names: Vec<&str> = Vec::new();
    for rule in rules {
        let name = rule.module.as_deref().unwrap_or("the profile");
        if !names.contains(&name) {
            names.push(name);
        }
    }
    format!("body rewrite of {}", names.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(below: u64) -> Option<MemoryLine> {
        Some(MemoryLine {
            below,
            armed: below,
            reached: Box::new(|| {}),
        })
    }

    #[test]
    fn work_fits_up_to_the_line_and_anywhere_without_one() {
        assert!(fits(Some(12), 12));
        assert!(!fits(Some(12), 13));
        assert!(!fits(Some(0), 1));
        assert!(fits(None, usize::MAX));
        assert_eq!(Room::new(line(1)).left(), Some(0));
        assert_eq!(Room::new(None).left(), None);
    }

    #[tokio::test(start_paused = true)]
    async fn work_left_undone_is_told_once_a_minute_with_the_count() {
        let (logs, guard) = crate::testing::capture_warnings();
        let room = Room::new(None);
        for _ in 0..3 {
            room.tell(Shortage::Memory, "script Ads", "a.test");
        }
        room.tell(Shortage::Memory, "script Feed", "a.test");
        tokio::time::advance(TELL_AGAIN).await;
        room.tell(Shortage::Memory, "script Ads", "b.test");
        drop(guard);
        let lines = lock(&logs);
        assert_eq!(lines.len(), 3, "{lines:?}");
        assert!(lines[0].contains("script Ads left a.test"), "{lines:?}");
        assert!(lines[1].contains("script Feed"), "{lines:?}");
        assert!(lines[2].contains("(2 more since last told)"), "{lines:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn large_bodies_without_a_memory_limit_are_one_info_line_a_minute() {
        let said = crate::testing::Diagnostics::installed();
        let (warnings, guard) = crate::testing::capture_warnings();
        let bounded = Room::new(line(1));
        bounded.tell(Shortage::Size, "script Video", "a.test");
        drop(guard);
        assert_eq!(lock(&warnings).len(), 1);
        let room = Room::new(None);
        let lines = || said.text().matches("script Video left").count();
        let before = lines();
        for _ in 0..50 {
            room.tell(Shortage::Size, "script Video", "a.test");
        }
        assert_eq!(lines() - before, 1);
        tokio::time::advance(TELL_AGAIN).await;
        room.tell(Shortage::Size, "script Video", "a.test");
        assert_eq!(lines() - before, 2);
        tokio::time::advance(TELL_AGAIN).await;
        let (warnings, guard) = crate::testing::capture_warnings();
        room.tell(Shortage::Size, "script Video", "a.test");
        drop(guard);
        assert!(lock(&warnings).is_empty());
    }

    #[test]
    fn a_script_with_a_body_gets_what_is_left_and_one_without_always_runs() {
        const MIB: u64 = 1 << 20;
        let slot = 12 * MIB;
        let heap = |left: u64, has_body| script_heap(Some(left * MIB), has_body, slot);
        assert_eq!(heap(23, true), Some(slot));
        assert_eq!(heap(3, true), Some(3 * MIB));
        assert_eq!(heap(0, true), None);
        assert_eq!(heap(0, false), Some(SCRIPT_BASE));
        assert_eq!(heap(23, false), Some(slot));
        assert_eq!(script_heap(None, true, slot), Some(slot));
    }
}
