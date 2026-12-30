//! What another process has used, read from outside it at nanosecond resolution.
//! Fields a platform cannot give stay `None`, so a report never shows a zero it
//! did not measure.

use std::collections::BTreeMap;
use std::sync::mpsc::{RecvTimeoutError, Sender, channel};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

#[cfg(any(target_os = "linux", target_os = "android"))]
use crate::perf;

#[derive(Clone, Debug, Default)]
pub struct Usage {
    pub user_ns: u64,
    pub sys_ns: u64,
    pub instructions: Option<u64>,
    pub cycles: Option<u64>,
    /// By thread id where the platform counts by thread, else one entry for the process.
    pub threads: BTreeMap<u64, Scheduled>,
    pub syscalls: Option<u64>,
    pub io: Option<IoCounts>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Scheduled {
    /// Time spent runnable but waiting for a CPU: the contention signal.
    pub wait_ns: u64,
    pub context_switches: u64,
}

/// Each thread against its own start; `None` once one of them has ended and taken its count with it.
fn scheduled(
    before: &BTreeMap<u64, Scheduled>,
    after: &BTreeMap<u64, Scheduled>,
) -> Option<Scheduled> {
    let all_left = !before.is_empty() && before.keys().all(|id| after.contains_key(id));
    all_left.then(|| {
        after.iter().fold(Scheduled::default(), |sum, (id, now)| {
            let start = before.get(id).copied().unwrap_or_default();
            Scheduled {
                wait_ns: sum.wait_ns + now.wait_ns.saturating_sub(start.wait_ns),
                context_switches: sum.context_switches
                    + now.context_switches.saturating_sub(start.context_switches),
            }
        })
    })
}

/// `/proc/<pid>/io` on Linux: calls and bytes of the read and write families that pass through the VFS
/// (`read`, `readv`, `write`, `writev`, `sendfile`, ...). `recv*`, `send*` and `splice` on a socket do
/// not count, so compare only cores that use the same calls.
#[derive(Clone, Copy, Debug, Default)]
pub struct IoCounts {
    pub read_calls: u64,
    pub write_calls: u64,
    pub read_bytes: u64,
    pub write_bytes: u64,
}

impl IoCounts {
    fn since(self, before: IoCounts) -> IoCounts {
        IoCounts {
            read_calls: self.read_calls.saturating_sub(before.read_calls),
            write_calls: self.write_calls.saturating_sub(before.write_calls),
            read_bytes: self.read_bytes.saturating_sub(before.read_bytes),
            write_bytes: self.write_bytes.saturating_sub(before.write_bytes),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Memory {
    /// Memory charged to the process: phys_footprint on Apple, PSS on Linux.
    pub footprint: u64,
    pub rss: u64,
    /// Highest footprint over the process's life (RSS high-water mark on Linux).
    pub peak: u64,
    pub threads: u64,
}

impl Memory {
    fn max(self, other: Memory) -> Memory {
        Memory {
            footprint: self.footprint.max(other.footprint),
            rss: self.rss.max(other.rss),
            peak: self.peak.max(other.peak),
            threads: self.threads.max(other.threads),
        }
    }
}

impl Usage {
    pub fn cpu_ns(&self) -> u64 {
        self.user_ns + self.sys_ns
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Delta {
    pub wall_ns: u64,
    pub user_ns: u64,
    pub sys_ns: u64,
    pub instructions: Option<u64>,
    pub cycles: Option<u64>,
    pub wait_ns: Option<u64>,
    pub context_switches: Option<u64>,
    pub syscalls: Option<u64>,
    pub io: Option<IoCounts>,
    pub syscall_counts: Option<crate::syscalls::Counts>,
}

impl Delta {
    pub fn cpu_ns(&self) -> u64 {
        self.user_ns + self.sys_ns
    }

    pub fn cores(&self) -> f64 {
        self.cpu_ns() as f64 / self.wall_ns.max(1) as f64
    }
}

fn sub(after: Option<u64>, before: Option<u64>) -> Option<u64> {
    Some(after?.saturating_sub(before?))
}

pub struct Window {
    pid: u32,
    started: Instant,
    before: Usage,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    counters: Option<perf::Counters>,
    syscalls: Option<crate::syscalls::Counters>,
}

impl Window {
    pub fn open(pid: u32) -> Window {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let counters = perf::Counters::open(
            pid,
            perf::TYPE_HARDWARE,
            &[perf::HW_INSTRUCTIONS, perf::HW_CPU_CYCLES],
        );
        Window {
            pid,
            started: Instant::now(),
            before: usage(pid).unwrap_or_default(),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            counters,
            syscalls: None,
        }
    }

    /// Also counts the process's system calls, when `--count-syscalls` is on.
    pub fn open_counting_syscalls(pid: u32) -> Window {
        let syscalls = crate::syscalls::enabled()
            .then(|| crate::syscalls::Counters::open(pid))
            .flatten();
        Window {
            syscalls,
            ..Window::open(pid)
        }
    }

    pub fn close(self) -> Delta {
        let after = usage(self.pid).unwrap_or_default();
        let wall_ns = self.started.elapsed().as_nanos() as u64;
        let scheduled = scheduled(&self.before.threads, &after.threads);
        let mut delta = Delta {
            wall_ns,
            user_ns: after.user_ns.saturating_sub(self.before.user_ns),
            sys_ns: after.sys_ns.saturating_sub(self.before.sys_ns),
            instructions: sub(after.instructions, self.before.instructions),
            cycles: sub(after.cycles, self.before.cycles),
            wait_ns: scheduled.map(|s| s.wait_ns),
            context_switches: scheduled.map(|s| s.context_switches),
            syscalls: sub(after.syscalls, self.before.syscalls),
            io: after.io.zip(self.before.io).map(|(a, b)| a.since(b)),
            syscall_counts: None,
        };
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if let Some(counters) = self.counters
            && let [instructions, cycles] = counters.read()[..]
            && cycles > 0
        {
            delta.instructions = Some(instructions);
            delta.cycles = Some(cycles);
        }
        if let Some(counters) = self.syscalls {
            let counts = counters.read();
            delta.syscalls = Some(counts.total);
            delta.syscall_counts = Some(counts);
        }
        delta
    }
}

/// Reads a process's memory on a thread of its own until finished or dropped.
pub struct Sampler {
    stop: Sender<()>,
    handle: JoinHandle<Memory>,
}

impl Sampler {
    pub fn start(pid: u32, every: Duration) -> Sampler {
        Sampler::reading(move || memory(pid, false), every)
    }

    fn reading(
        mut read: impl FnMut() -> Option<Memory> + Send + 'static,
        every: Duration,
    ) -> Sampler {
        let (stop, stopped) = channel();
        let handle = std::thread::spawn(move || {
            let mut peak = Memory::default();
            loop {
                peak = read().map_or(peak, |now| peak.max(now));
                if stopped.recv_timeout(every) != Err(RecvTimeoutError::Timeout) {
                    return peak;
                }
            }
        });
        Sampler { stop, handle }
    }

    /// The highest value each field reached.
    pub fn finish(self) -> Memory {
        drop(self.stop);
        self.handle.join().unwrap_or_default()
    }
}

pub const FOOTPRINT_KIND: &str = if cfg!(target_os = "macos") {
    "phys_footprint"
} else if cfg!(any(target_os = "linux", target_os = "android")) {
    "pss"
} else if cfg!(windows) {
    "private_working_set"
} else {
    "rss"
};

pub fn usage(pid: u32) -> Option<Usage> {
    imp::usage(pid)
}

/// `precise` asks for PSS on Linux, which walks every mapping; the sampler skips it.
pub fn memory(pid: u32, precise: bool) -> Option<Memory> {
    imp::memory(pid, precise)
}

pub fn open_fds(pid: u32) -> Option<u64> {
    imp::open_fds(pid)
}

#[cfg(target_os = "macos")]
use macos as imp;

#[cfg(any(target_os = "linux", target_os = "android"))]
use linux as imp;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use linux::tasks;

#[cfg(windows)]
use windows as imp;

#[cfg(not(any(
    target_os = "macos",
    target_os = "linux",
    target_os = "android",
    windows
)))]
mod imp {
    use super::{Memory, Usage};

    pub fn usage(_: u32) -> Option<Usage> {
        None
    }

    pub fn memory(_: u32, _: bool) -> Option<Memory> {
        None
    }

    pub fn open_fds(_: u32) -> Option<u64> {
        None
    }
}

#[cfg(target_os = "macos")]
#[allow(
    deprecated,
    reason = "libc deprecates its mach bindings in favour of the mach2 crate"
)]
#[allow(
    unsafe_code,
    reason = "proc_pid_rusage and proc_pidinfo fill zeroed caller-owned structs of the size passed"
)]
mod macos {
    use std::sync::OnceLock;

    use super::{Memory, Scheduled, Usage};

    fn timebase() -> (u64, u64) {
        static BASE: OnceLock<(u64, u64)> = OnceLock::new();
        *BASE.get_or_init(|| {
            let mut info = libc::mach_timebase_info { numer: 0, denom: 0 };
            let status = unsafe { libc::mach_timebase_info(&mut info) };
            if status != 0 || info.denom == 0 {
                (1, 1)
            } else {
                (u64::from(info.numer), u64::from(info.denom))
            }
        })
    }

    fn ns(ticks: u64) -> u64 {
        let (numer, denom) = timebase();
        (u128::from(ticks) * u128::from(numer) / u128::from(denom)) as u64
    }

    fn rusage(pid: u32) -> Option<libc::rusage_info_v4> {
        let mut info: libc::rusage_info_v4 = unsafe { std::mem::zeroed() };
        let status = unsafe {
            libc::proc_pid_rusage(
                pid as i32,
                libc::RUSAGE_INFO_V4,
                (&raw mut info).cast::<libc::rusage_info_t>(),
            )
        };
        (status == 0).then_some(info)
    }

    fn task(pid: u32) -> Option<libc::proc_taskinfo> {
        let mut info: libc::proc_taskinfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<libc::proc_taskinfo>() as i32;
        let written = unsafe {
            libc::proc_pidinfo(
                pid as i32,
                libc::PROC_PIDTASKINFO,
                0,
                (&raw mut info).cast(),
                size,
            )
        };
        (written == size).then_some(info)
    }

    pub fn usage(pid: u32) -> Option<Usage> {
        let info = rusage(pid)?;
        let task = task(pid);
        Some(Usage {
            user_ns: ns(info.ri_user_time),
            sys_ns: ns(info.ri_system_time),
            instructions: Some(info.ri_instructions).filter(|v| *v > 0),
            cycles: Some(info.ri_cycles).filter(|v| *v > 0),
            threads: task
                .map(|t| {
                    let whole = Scheduled {
                        wait_ns: ns(info.ri_runnable_time),
                        context_switches: t.pti_csw as u64,
                    };
                    (0, whole)
                })
                .into_iter()
                .collect(),
            syscalls: task.map(|t| t.pti_syscalls_unix as u64 + t.pti_syscalls_mach as u64),
            io: None,
        })
    }

    pub fn memory(pid: u32, _precise: bool) -> Option<Memory> {
        let info = rusage(pid)?;
        Some(Memory {
            footprint: info.ri_phys_footprint,
            rss: info.ri_resident_size,
            peak: info.ri_lifetime_max_phys_footprint,
            threads: task(pid).map_or(0, |t| t.pti_threadnum as u64),
        })
    }

    pub fn open_fds(pid: u32) -> Option<u64> {
        let bytes = unsafe {
            libc::proc_pidinfo(
                pid as i32,
                libc::PROC_PIDLISTFDS,
                0,
                std::ptr::null_mut(),
                0,
            )
        };
        (bytes > 0).then(|| bytes as u64 / std::mem::size_of::<libc::proc_fdinfo>() as u64)
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(
    unsafe_code,
    reason = "the process CPU clock has no safe wrapper; every pointer passed is a live local"
)]
mod linux {
    use super::{Memory, Scheduled, Usage};

    fn process_cpu_ns(pid: u32) -> Option<u64> {
        let mut clock: libc::clockid_t = 0;
        if unsafe { libc::clock_getcpuclockid(pid as libc::pid_t, &mut clock) } != 0 {
            return None;
        }
        let mut now = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        if unsafe { libc::clock_gettime(clock, &mut now) } != 0 {
            return None;
        }
        Some(now.tv_sec as u64 * 1_000_000_000 + now.tv_nsec as u64)
    }

    fn ticks_per_second() -> u64 {
        let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        if ticks > 0 { ticks as u64 } else { 100 }
    }

    fn stat_fields(pid: u32) -> Option<Vec<u64>> {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        // The command name may hold spaces and parentheses; fields resume after the last `)`.
        let (_, rest) = stat.rsplit_once(')')?;
        Some(
            rest.split_whitespace()
                .map(|f| f.parse().unwrap_or(0))
                .collect(),
        )
    }

    pub fn tasks(pid: u32) -> Vec<u64> {
        std::fs::read_dir(format!("/proc/{pid}/task"))
            .map(|dir| {
                dir.filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
                    .collect()
            })
            .unwrap_or_default()
    }

    fn kib(text: &str, key: &str) -> Option<u64> {
        text.lines()
            .find_map(|line| line.strip_prefix(key))?
            .split_whitespace()
            .next()?
            .parse::<u64>()
            .ok()
            .map(|v| v * 1024)
    }

    pub fn usage(pid: u32) -> Option<Usage> {
        let fields = stat_fields(pid)?;
        let (utime, stime) = (fields.get(11).copied()?, fields.get(12).copied()?);
        // utime and stime are clock ticks and only split the precise total; when the
        // CPU clock of another user's process is refused they are all there is.
        let total = process_cpu_ns(pid)
            .unwrap_or_else(|| (utime + stime) * 1_000_000_000 / ticks_per_second());
        let user_ns = if utime + stime == 0 {
            total
        } else {
            (u128::from(total) * u128::from(utime) / u128::from(utime + stime)) as u64
        };
        Some(Usage {
            user_ns,
            sys_ns: total - user_ns,
            instructions: None,
            cycles: None,
            threads: tasks(pid)
                .into_iter()
                .filter_map(|tid| Some((tid, scheduled(pid, tid)?)))
                .collect(),
            syscalls: None,
            io: io(pid),
        })
    }

    fn scheduled(pid: u32, tid: u64) -> Option<Scheduled> {
        let task = format!("/proc/{pid}/task/{tid}");
        let status = std::fs::read_to_string(format!("{task}/status")).ok()?;
        let switches = |key: &str| {
            status
                .lines()
                .find_map(|l| l.strip_prefix(key))
                .and_then(|v| v.trim().parse::<u64>().ok())
                .unwrap_or(0)
        };
        Some(Scheduled {
            wait_ns: std::fs::read_to_string(format!("{task}/schedstat"))
                .ok()
                .and_then(|text| text.split_whitespace().nth(1)?.parse().ok())
                .unwrap_or(0),
            context_switches: switches("voluntary_ctxt_switches:")
                + switches("nonvoluntary_ctxt_switches:"),
        })
    }

    fn io(pid: u32) -> Option<super::IoCounts> {
        let text = std::fs::read_to_string(format!("/proc/{pid}/io")).ok()?;
        let field = |key: &str| {
            text.lines()
                .find_map(|l| l.strip_prefix(key))
                .and_then(|v| v.trim().parse::<u64>().ok())
        };
        Some(super::IoCounts {
            read_calls: field("syscr:")?,
            write_calls: field("syscw:")?,
            read_bytes: field("rchar:")?,
            write_bytes: field("wchar:")?,
        })
    }

    pub fn memory(pid: u32, precise: bool) -> Option<Memory> {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        let rss = kib(&status, "VmRSS:")?;
        let threads = status
            .lines()
            .find_map(|l| l.strip_prefix("Threads:"))
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0);
        let footprint = if precise {
            std::fs::read_to_string(format!("/proc/{pid}/smaps_rollup"))
                .ok()
                .and_then(|text| kib(&text, "Pss:"))
                .unwrap_or(rss)
        } else {
            rss
        };
        Some(Memory {
            footprint,
            rss,
            peak: kib(&status, "VmHWM:").unwrap_or(rss),
            threads,
        })
    }

    pub fn open_fds(pid: u32) -> Option<u64> {
        Some(std::fs::read_dir(format!("/proc/{pid}/fd")).ok()?.count() as u64)
    }
}

#[cfg(windows)]
#[allow(
    unsafe_code,
    reason = "the Win32 process queries fill caller-owned structs through a handle closed on drop"
)]
mod windows {
    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
    };
    use windows_sys::Win32::System::ProcessStatus::{
        GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX2,
    };
    use windows_sys::Win32::System::Threading::{
        GetProcessHandleCount, GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    use windows_sys::Win32::System::WindowsProgramming::QueryProcessCycleTime;

    use super::{BTreeMap, Memory, Usage};

    struct Process(HANDLE);

    impl Process {
        fn open(pid: u32) -> Option<Process> {
            let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
            (!handle.is_null()).then_some(Process(handle))
        }
    }

    impl Drop for Process {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }

    fn hundred_ns(time: FILETIME) -> u64 {
        ((u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime)) * 100
    }

    pub fn usage(pid: u32) -> Option<Usage> {
        let process = Process::open(pid)?;
        let zero = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let (mut created, mut exited, mut kernel, mut user) = (zero, zero, zero, zero);
        if unsafe { GetProcessTimes(process.0, &mut created, &mut exited, &mut kernel, &mut user) }
            == 0
        {
            return None;
        }
        let mut cycles = 0u64;
        let cycles = (unsafe { QueryProcessCycleTime(process.0, &mut cycles) } != 0 && cycles > 0)
            .then_some(cycles);
        Some(Usage {
            user_ns: hundred_ns(user),
            sys_ns: hundred_ns(kernel),
            instructions: None,
            cycles,
            threads: BTreeMap::new(),
            syscalls: None,
            io: None,
        })
    }

    fn counters(process: &Process, threads: bool) -> Option<Memory> {
        let mut info: PROCESS_MEMORY_COUNTERS_EX2 = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX2>() as u32;
        info.cb = size;
        if unsafe {
            GetProcessMemoryInfo(
                process.0,
                (&raw mut info).cast::<PROCESS_MEMORY_COUNTERS>(),
                size,
            )
        } == 0
        {
            return None;
        }
        Some(Memory {
            footprint: info.PrivateWorkingSetSize as u64,
            rss: info.WorkingSetSize as u64,
            peak: info.PeakWorkingSetSize as u64,
            threads: if threads {
                thread_count(process_id(process))
            } else {
                0
            },
        })
    }

    fn process_id(process: &Process) -> u32 {
        unsafe { windows_sys::Win32::System::Threading::GetProcessId(process.0) }
    }

    /// Walks every thread on the system, so only the settled readings ask for it.
    fn thread_count(pid: u32) -> u64 {
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
        if snapshot.is_null() || snapshot as isize == -1 {
            return 0;
        }
        let snapshot = Process(snapshot);
        let mut entry: THREADENTRY32 = unsafe { std::mem::zeroed() };
        entry.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
        let mut count = 0;
        let mut more = unsafe { Thread32First(snapshot.0, &mut entry) } != 0;
        while more {
            if entry.th32OwnerProcessID == pid {
                count += 1;
            }
            more = unsafe { Thread32Next(snapshot.0, &mut entry) } != 0;
        }
        count
    }

    pub fn memory(pid: u32, precise: bool) -> Option<Memory> {
        counters(&Process::open(pid)?, precise)
    }

    pub fn open_fds(pid: u32) -> Option<u64> {
        let process = Process::open(pid)?;
        let mut count = 0u32;
        (unsafe { GetProcessHandleCount(process.0, &mut count) } != 0).then_some(u64::from(count))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn threads(counts: &[(u64, u64)]) -> BTreeMap<u64, Scheduled> {
        let one = |&(id, n): &(u64, u64)| {
            let (wait_ns, context_switches) = (n * 10, n);
            (
                id,
                Scheduled {
                    wait_ns,
                    context_switches,
                },
            )
        };
        counts.iter().map(one).collect()
    }

    #[test]
    fn switches_are_counted_only_while_every_thread_stays() {
        let before = threads(&[(1, 100), (2, 7)]);
        let grown = scheduled(&before, &threads(&[(1, 103), (2, 9), (3, 4)])).unwrap();
        assert_eq!((grown.context_switches, grown.wait_ns), (9, 90));
        assert_eq!(scheduled(&before, &threads(&[(1, 103), (3, 4)])), None);
        assert_eq!(scheduled(&BTreeMap::new(), &before), None);
    }

    #[test]
    fn a_dropped_sampler_ends_its_thread() {
        let (alive, ended) = channel::<()>();
        let sampler = Sampler::reading(
            move || {
                let _ = &alive;
                None
            },
            Duration::from_millis(1),
        );
        drop(sampler);
        assert_eq!(
            ended.recv_timeout(Duration::from_secs(5)),
            Err(RecvTimeoutError::Disconnected)
        );
    }
}
