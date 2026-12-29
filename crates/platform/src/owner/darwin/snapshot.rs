use std::collections::HashMap;
use std::time::{Duration, Instant};

use concord_common::{FlowKey, ProcessInfo};

use super::{Fit, Pcb, select};

pub const SNAPSHOT_LIFETIME: Duration = Duration::from_millis(200);

pub trait Tables {
    fn listed(&self) -> Vec<Pcb>;
    fn pids(&self) -> Vec<u32>;
    fn held_by(&self, pid: u32) -> Vec<Pcb>;
    fn process(&self, pid: u32) -> Option<ProcessInfo>;
}

#[derive(Default)]
pub struct Snapshots {
    listed: Option<(Instant, Vec<Pcb>)>,
    /// Of the processes the last descriptor walk read before it had its answers.
    held: Option<(Instant, Vec<Pcb>)>,
    /// The process that walk ended at, where the next one starts: a browser opens its connections
    /// in bursts from one process.
    last: Option<u32>,
}

impl Snapshots {
    pub fn expire(&mut self) {
        for kept in [&mut self.listed, &mut self.held] {
            kept.take_if(|(read, _)| read.elapsed() >= SNAPSHOT_LIFETIME);
        }
    }

    /// As in sing-box, a kept snapshot answers only for a socket connected from the source to the
    /// destination whose process still runs: anything else may have changed since.
    ///
    /// macOS 27 lists in `pcblist_n` only the caller's own sockets when a third-party app started
    /// the caller, as a desktop host app starts Concord. libproc still reads the descriptors of
    /// every process of the same user, as lsof does, so a miss there falls back to walking them.
    pub fn owners(&mut self, flows: &[FlowKey], tables: &impl Tables) -> Vec<Option<ProcessInfo>> {
        self.expire();
        let mut processes = HashMap::new();
        let mut process = |pid: u32| {
            let named = processes.entry(pid).or_insert_with(|| tables.process(pid));
            named.clone()
        };
        let kept = || [&self.listed, &self.held].into_iter().flatten();
        let connects = |pcb: &Pcb, flow: &FlowKey| pcb.fit(flow) == Some(Fit::Connected);
        let mut pids: Vec<_> = flows
            .iter()
            .map(|flow| {
                let mut sockets = kept().flat_map(|(_, sockets)| sockets);
                let pid = sockets.find(|pcb| connects(pcb, flow))?.pid;
                process(pid).map(|_| pid)
            })
            .collect();
        let mut settle = |find: &dyn Fn(&FlowKey) -> Option<u32>| {
            for (pid, flow) in pids.iter_mut().zip(flows) {
                *pid = pid.or_else(|| find(flow));
            }
            pids.contains(&None)
        };

        let mut open = settle(&|_| None);
        if open {
            let (_, listed) = self.listed.insert((Instant::now(), tables.listed()));
            open = settle(&|flow| select(listed, flow));
        }
        if open {
            let (read, mut held) = (Instant::now(), Vec::new());
            let others = std::iter::once_with(|| tables.pids()).flatten();
            for holder in self.last.into_iter().chain(others) {
                let sockets = tables.held_by(holder);
                let holds = |flow: &FlowKey| sockets.iter().any(|pcb| connects(pcb, flow));
                open = settle(&|flow| holds(flow).then_some(holder));
                held.extend(sockets);
                if !open {
                    self.last = Some(holder);
                    break;
                }
            }
            if open {
                settle(&|flow| select(&held, flow));
            }
            self.held = Some((read, held));
        }
        pids.into_iter().map(|pid| process(pid?)).collect()
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU32, Ordering};

    use concord_common::{Network, sync};

    use super::super::{End, INP_IPV4};
    use super::*;

    #[derive(Default)]
    struct System {
        sockets: Mutex<Vec<Pcb>>,
        hidden: bool,
        reads: AtomicU32,
        walks: AtomicU32,
    }

    impl Tables for System {
        fn listed(&self) -> Vec<Pcb> {
            self.reads.fetch_add(1, Ordering::Relaxed);
            let sockets = sync::lock(&self.sockets).clone();
            if self.hidden { Vec::new() } else { sockets }
        }

        fn pids(&self) -> Vec<u32> {
            self.walks.fetch_add(1, Ordering::Relaxed);
            let sockets = sync::lock(&self.sockets);
            sockets.iter().map(|pcb| pcb.pid).collect()
        }

        fn held_by(&self, pid: u32) -> Vec<Pcb> {
            let sockets = sync::lock(&self.sockets);
            let held = sockets.iter().filter(|pcb| pcb.pid == pid);
            held.copied().collect()
        }

        fn process(&self, pid: u32) -> Option<ProcessInfo> {
            Some(ProcessInfo {
                uid: None,
                name: pid.to_string(),
                path: String::new(),
            })
        }
    }

    fn flow(network: Network, src: u16, dst: u16) -> FlowKey {
        let at = |port| SocketAddr::from(([127, 0, 0, 1], port));
        FlowKey {
            network,
            src: at(src),
            dst: at(dst),
        }
    }

    fn pcb(src: u16, dst: u16, pid: u32) -> Pcb {
        let mut addr = [0; 16];
        addr[12..].copy_from_slice(&[127, 0, 0, 1]);
        let end = |port| End {
            port,
            families: INP_IPV4,
            addr,
        };
        Pcb {
            local: end(src),
            remote: end(dst),
            pid,
        }
    }

    fn owner(kept: &mut Snapshots, system: &System, flow: FlowKey) -> Option<String> {
        kept.owners(&[flow], system).pop()?.map(|owner| owner.name)
    }

    #[test]
    fn lookups_at_once_read_the_table_once() {
        for hidden in [false, true] {
            let system = System {
                sockets: Mutex::new((1..=50).map(|port| pcb(port, 443, 7)).collect()),
                hidden,
                ..System::default()
            };
            let flows: Vec<_> = (1..=50).map(|port| flow(Network::Tcp, port, 443)).collect();
            let mut kept = Snapshots::default();
            for asked in [&flows[..], &flows[..1]] {
                let owners = kept.owners(asked, &system);
                assert!(owners.iter().all(Option::is_some));
            }
            assert_eq!(system.reads.load(Ordering::Relaxed), 1);
            assert_eq!(system.walks.load(Ordering::Relaxed), u32::from(hidden));
        }
    }

    #[test]
    fn of_two_processes_on_one_source_the_one_connected_to_the_destination_owns_the_flow() {
        for hidden in [false, true] {
            let system = System {
                sockets: Mutex::new(vec![pcb(1, 80, 7), pcb(1, 443, 8)]),
                hidden,
                ..System::default()
            };
            let owned = |dst| {
                let flow = flow(Network::Udp, 1, dst);
                owner(&mut Snapshots::default(), &system, flow).unwrap()
            };
            assert_eq!([owned(80), owned(443)], ["7", "8"]);
            assert_eq!(owned(53), "7");
        }
    }

    #[test]
    fn a_connection_newer_than_the_snapshot_is_found() {
        for hidden in [false, true] {
            let system = System {
                sockets: Mutex::new(vec![pcb(1, 443, 7)]),
                hidden,
                ..System::default()
            };
            let mut kept = Snapshots::default();
            let first = owner(&mut kept, &system, flow(Network::Tcp, 1, 443));
            assert_eq!(first.as_deref(), Some("7"));
            sync::lock(&system.sockets).push(pcb(2, 443, 8));
            let new = owner(&mut kept, &system, flow(Network::Tcp, 2, 443));
            assert_eq!(new.as_deref(), Some("8"));
        }
    }

    #[test]
    fn a_port_another_process_took_is_not_answered_from_the_snapshot() {
        // A UDP socket that is not connected gives no destination to tell the two apart by.
        for (network, before, after) in [(Network::Tcp, 443, 80), (Network::Udp, 0, 0)] {
            for hidden in [false, true] {
                let system = System {
                    sockets: Mutex::new(vec![pcb(1, before, 7)]),
                    hidden,
                    ..System::default()
                };
                let mut kept = Snapshots::default();
                let old = owner(&mut kept, &system, flow(network, 1, 443));
                assert_eq!(old.as_deref(), Some("7"));
                *sync::lock(&system.sockets) = vec![pcb(1, after, 8)];
                let new = owner(&mut kept, &system, flow(network, 1, 80));
                assert_eq!(new.as_deref(), Some("8"));
            }
        }
    }
}
