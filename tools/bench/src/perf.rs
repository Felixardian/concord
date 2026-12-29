//! `perf_event_open` in counting mode over the threads of another process. Counts only the threads alive when it
//! opens; the core's workers are all up before the first window.

#![allow(
    unsafe_code,
    reason = "perf_event_open has no safe wrapper; every pointer passed is a live local"
)]

use std::io::Read;
use std::os::fd::{FromRawFd, OwnedFd};

pub const TYPE_HARDWARE: u32 = 0;
pub const TYPE_TRACEPOINT: u32 = 2;
pub const HW_CPU_CYCLES: u64 = 0;
pub const HW_INSTRUCTIONS: u64 = 1;
const EXCLUDE_KERNEL: u64 = 1 << 5;
const EXCLUDE_HV: u64 = 1 << 6;
const PERF_FLAG_FD_CLOEXEC: libc::c_ulong = 8;

#[repr(C)]
struct Attr {
    kind: u32,
    size: u32,
    config: u64,
    sample_period: u64,
    sample_type: u64,
    read_format: u64,
    flags: u64,
    wakeup_events: u32,
    bp_type: u32,
    bp_addr: u64,
}

fn open(tid: u64, kind: u32, config: u64, flags: u64) -> Option<OwnedFd> {
    let attr = Attr {
        kind,
        size: std::mem::size_of::<Attr>() as u32,
        config,
        sample_period: 0,
        sample_type: 0,
        read_format: 0,
        flags,
        wakeup_events: 0,
        bp_type: 0,
        bp_addr: 0,
    };
    let fd = unsafe {
        libc::syscall(
            libc::SYS_perf_event_open,
            &raw const attr,
            tid as i32,
            -1i32,
            -1i32,
            PERF_FLAG_FD_CLOEXEC,
        )
    };
    (fd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

fn read(fd: OwnedFd) -> u64 {
    let mut bytes = [0u8; 8];
    match std::fs::File::from(fd).read_exact(&mut bytes) {
        Ok(()) => u64::from_ne_bytes(bytes),
        Err(_) => 0,
    }
}

/// One event per config, on every thread.
pub struct Counters(Vec<Vec<OwnedFd>>);

impl Counters {
    /// Falls back to user time alone when `perf_event_paranoid` forbids kernel counting.
    pub fn open(pid: u32, kind: u32, configs: &[u64]) -> Option<Counters> {
        let tids = crate::probe::tasks(pid);
        if tids.is_empty() {
            return None;
        }
        [EXCLUDE_HV, EXCLUDE_HV | EXCLUDE_KERNEL]
            .into_iter()
            .find_map(|flags| {
                let on_threads = |&config: &u64| {
                    tids.iter()
                        .map(|&tid| open(tid, kind, config, flags))
                        .collect()
                };
                configs.iter().map(on_threads).collect::<Option<_>>()
            })
            .map(Counters)
    }

    /// The total of each config, in the order they were given.
    pub fn read(self) -> Vec<u64> {
        self.0
            .into_iter()
            .map(|threads| threads.into_iter().map(read).sum())
            .collect()
    }
}
