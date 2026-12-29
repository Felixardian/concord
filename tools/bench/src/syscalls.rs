//! Per-process system call counts from the `syscalls:sys_enter_*` and `raw_syscalls:sys_enter` tracepoints,
//! counted per thread with `perf_event_open` and never sampled, so the measured binary stays as it is.
//!
//! Enabling any syscall tracepoint sends every system call on the machine through the kernel's slow entry path
//! while it is open, so this is opt-in (`--count-syscalls`) and its runs are for counts, not for timing. Reading
//! the tracepoint ids needs tracefs, which usually means root.

use std::sync::atomic::{AtomicBool, Ordering};

/// The calls a relay's data path is made of, and the two that show its wakeups.
pub const NAMES: [&str; 14] = [
    "read",
    "readv",
    "recvfrom",
    "recvmsg",
    "recvmmsg",
    "write",
    "writev",
    "sendto",
    "sendmsg",
    "sendmmsg",
    "splice",
    "epoll_pwait",
    "epoll_pwait2",
    "futex",
];
pub const RECV: [&str; 5] = ["read", "readv", "recvfrom", "recvmsg", "recvmmsg"];
pub const SEND: [&str; 5] = ["write", "writev", "sendto", "sendmsg", "sendmmsg"];

static ENABLED: AtomicBool = AtomicBool::new(false);

pub fn enable() -> Result<(), String> {
    imp::check()?;
    if Counters::open(std::process::id()).is_none() {
        return Err("--count-syscalls: perf_event_open refused the tracepoints (perf_event_paranoid, or not root)".into());
    }
    ENABLED.store(true, Ordering::Relaxed);
    Ok(())
}

pub fn enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

/// Calls over a window: all of them, and each of `NAMES` (zero where the kernel has no such tracepoint).
#[derive(Clone, Copy, Debug, Default)]
pub struct Counts {
    pub total: u64,
    pub by_name: [u64; NAMES.len()],
}

impl Counts {
    pub fn get(&self, name: &str) -> u64 {
        NAMES
            .iter()
            .position(|n| *n == name)
            .map_or(0, |i| self.by_name[i])
    }

    pub fn sum(&self, names: &[&str]) -> u64 {
        names.iter().map(|n| self.get(n)).sum()
    }
}

pub use imp::Counters;

#[cfg(any(target_os = "linux", target_os = "android"))]
mod imp {
    use std::sync::OnceLock;

    use super::{Counts, NAMES};
    use crate::perf;

    pub(super) struct Ids {
        total: Option<u64>,
        by_name: Vec<(&'static str, u64)>,
    }

    pub(super) fn check() -> Result<(), String> {
        match ids() {
            None => Err(
                "--count-syscalls needs the syscall tracepoints in tracefs (Linux, usually as root)".into(),
            ),
            Some(ids) if ids.total.is_none() => {
                Err("--count-syscalls: no raw_syscalls:sys_enter tracepoint".into())
            }
            Some(_) => Ok(()),
        }
    }

    pub(super) fn ids() -> Option<&'static Ids> {
        static IDS: OnceLock<Option<Ids>> = OnceLock::new();
        IDS.get_or_init(|| {
            let root = [
                "/sys/kernel/tracing/events",
                "/sys/kernel/debug/tracing/events",
            ]
            .into_iter()
            .find(|r| std::path::Path::new(r).join("syscalls").is_dir())?;
            let id = |path: String| -> Option<u64> {
                std::fs::read_to_string(format!("{root}/{path}/id"))
                    .ok()?
                    .trim()
                    .parse()
                    .ok()
            };
            let by_name: Vec<_> = NAMES
                .iter()
                .filter_map(|n| Some((*n, id(format!("syscalls/sys_enter_{n}"))?)))
                .collect();
            (!by_name.is_empty()).then(|| Ids {
                total: id("raw_syscalls/sys_enter".into()),
                by_name,
            })
        })
        .as_ref()
    }

    pub struct Counters {
        names: Vec<&'static str>,
        events: perf::Counters,
    }

    impl Counters {
        pub fn open(pid: u32) -> Option<Counters> {
            let ids = ids()?;
            let (names, by_name): (Vec<_>, Vec<_>) = ids.by_name.iter().copied().unzip();
            let configs = [vec![ids.total?], by_name].concat();
            let events = perf::Counters::open(pid, perf::TYPE_TRACEPOINT, &configs)?;
            Some(Counters { names, events })
        }

        pub fn read(self) -> Counts {
            let mut totals = self.events.read().into_iter();
            let mut counts = Counts {
                total: totals.next().unwrap_or_default(),
                ..Counts::default()
            };
            for (name, total) in self.names.iter().zip(totals) {
                if let Some(i) = NAMES.iter().position(|n| n == name) {
                    counts.by_name[i] = total;
                }
            }
            counts
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
mod imp {
    use super::Counts;

    pub(super) fn check() -> Result<(), String> {
        Err("--count-syscalls needs Linux".into())
    }

    pub struct Counters;

    impl Counters {
        pub fn open(_: u32) -> Option<Counters> {
            None
        }

        pub fn read(self) -> Counts {
            Counts::default()
        }
    }
}
