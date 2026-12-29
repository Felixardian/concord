use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use concord_common::sync::lock;
use tokio::time::Instant;

use crate::limits::SCRIPT_HEAP_PER_BODY;
use crate::rules::BodyRewrite;
use crate::script::ScriptError;

const TELL_AGAIN: Duration = Duration::from_secs(60);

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
    Sessions,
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
            Shortage::Sessions => "as many connections as allowed are decrypted already",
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

pub struct MemoryLine {
    pub below: u64,
    pub reached: Box<dyn Fn() + Send + Sync>,
}

pub(crate) struct Room {
    line: Option<MemoryLine>,
    told: Mutex<HashMap<(Shortage, String), Told>>,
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
            && concord_platform::process_memory_footprint().is_some_and(|used| used >= line.below)
        {
            (line.reached)();
        }
    }

    pub(crate) fn tell(&self, why: Shortage, work: &str, host: &str) {
        let now = Instant::now();
        let mut told = lock(&self.told);
        told.retain(|_, told| told.since > 0 || now.duration_since(told.at) < TELL_AGAIN);
        let since = match told.get_mut(&(why, work.to_owned())) {
            Some(told) if now.duration_since(told.at) < TELL_AGAIN => {
                told.since = told.since.saturating_add(1);
                return;
            }
            Some(told) => {
                told.at = now;
                std::mem::take(&mut told.since)
            }
            None => {
                let first = Told { at: now, since: 0 };
                told.insert((why, work.to_owned()), first);
                0
            }
        };
        drop(told);
        let more = match since {
            0 => String::new(),
            more => format!(" ({more} more since last told)"),
        };
        if self.minor(why) {
            tracing::info!("[MITM] {work} left {host} as it came: {why}{more}");
        } else {
            tracing::warn!("[MITM] {work} left {host} as it came: {why}{more}");
        }
    }
}

pub(crate) fn fits(left: Option<u64>, bytes: usize) -> bool {
    left.is_none_or(|left| bytes as u64 <= left)
}

/// The heap a script over `body` bytes gets of the `slot` it holds. One that works on a body
/// needs [`SCRIPT_HEAP_PER_BODY`] of it beside the body's copies, and does not run without.
/// One that has none may only reject or answer, so it runs whatever is `left`.
pub(crate) fn script_heap(left: Option<u64>, body: usize, slot: u64) -> Option<u64> {
    let Some(left) = left else {
        return Some(slot);
    };
    if body == 0 {
        return Some(left.max(SCRIPT_BASE).min(slot));
    }
    let left = left.checked_sub(body.saturating_mul(BODY_COPIES) as u64)?;
    let needed = body.saturating_mul(SCRIPT_HEAP_PER_BODY as usize) as u64;
    (left >= needed.saturating_add(SCRIPT_BASE).min(slot)).then(|| left.min(slot))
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
    fn a_script_with_a_body_needs_its_heap_and_one_without_always_runs() {
        const MIB: u64 = 1 << 20;
        let heap = |left: u64, body| script_heap(Some(left * MIB), body, 12 * MIB);
        let slot = 12 * MIB;
        assert_eq!(heap(23, 1 << 20), Some(slot));
        assert_eq!(heap(12, 1 << 20), None);
        assert_eq!(heap(12, 256 << 10), Some(11 * MIB));
        assert_eq!(heap(1, 0), Some(SCRIPT_BASE));
        assert_eq!(heap(23, 0), Some(slot));
        assert_eq!(script_heap(None, 1 << 30, slot), Some(slot));
    }
}
