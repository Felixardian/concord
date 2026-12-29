use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Mutex;

use concord_common::sync::lock;
use ipnetwork::IpNetwork;

/// The addresses of one network that clients get, in turn, so that one given back rests longest.
pub(super) struct Pool {
    own: IpNetwork,
    state: Mutex<State>,
}

struct State {
    next: IpAddr,
    taken: HashSet<IpAddr>,
}

impl Pool {
    /// `None` where the server's own address leaves none.
    pub(super) fn new(own: IpNetwork) -> Option<Self> {
        let pool = || Pool {
            own,
            state: Mutex::new(State {
                next: own.network(),
                taken: HashSet::new(),
            }),
        };
        pool().take().map(|_| pool())
    }

    pub(super) fn contains(&self, addr: IpAddr) -> bool {
        self.own.contains(addr)
    }

    pub(super) fn take(&self) -> Option<IpAddr> {
        let mut state = lock(&self.state);
        let start = state.next;
        loop {
            let candidate = state.next;
            state.next = if candidate == self.own.broadcast() {
                self.own.network()
            } else {
                after(candidate)
            };
            if self.usable(candidate) && state.taken.insert(candidate) {
                return Some(candidate);
            }
            if state.next == start {
                return None;
            }
        }
    }

    pub(super) fn give_back(&self, addr: IpAddr) {
        lock(&self.state).taken.remove(&addr);
    }

    fn usable(&self, addr: IpAddr) -> bool {
        let broadcast = addr.is_ipv4() && addr == self.own.broadcast();
        addr != self.own.ip() && addr != self.own.network() && !broadcast
    }
}

fn after(addr: IpAddr) -> IpAddr {
    match addr {
        IpAddr::V4(addr) => IpAddr::V4(u32::from(addr).wrapping_add(1).into()),
        IpAddr::V6(addr) => IpAddr::V6(u128::from(addr).wrapping_add(1).into()),
    }
}
