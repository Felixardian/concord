use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use concord_common::sync;

use super::select::{Subnet, by_addr};
use crate::InterfaceInfo;

/// mihomo keeps its interface table this long (`component/iface/iface.go`), a bound for
/// changes no monitor reports.
const MAX_AGE: Duration = Duration::from_secs(20);

/// One reading of the interfaces and the default route. A dial answers from it: reading
/// them live dumps the kernel's interface, address and route tables on every connection.
pub struct Tables {
    subnets: Vec<Subnet>,
    lan: Vec<(IpAddr, u8)>,
    interfaces: Vec<InterfaceInfo>,
    local: Vec<IpAddr>,
    default: Option<InterfaceInfo>,
    /// Windows' `IfType` of the default adapter, 0 elsewhere.
    default_if_type: u32,
    excluded: Vec<String>,
}

impl Tables {
    #[cfg(unix)]
    pub fn read(excluded: Vec<String>) -> Self {
        let mut subnets = Vec::new();
        let mut lan = Vec::new();
        let mut local = Vec::new();
        let mut named: Vec<(String, Vec<IpAddr>)> = Vec::new();
        super::ifaces::walk(|name, flags, addr, prefix| {
            let name = name.to_string_lossy();
            if flags & libc::IFF_UP as u32 != 0 {
                subnets.push(Subnet {
                    name: name.to_string(),
                    addr,
                    prefix,
                });
            }
            if on_lan(flags) {
                lan.push((addr, prefix));
            }
            local.push(addr);
            match named.iter_mut().find(|(known, _)| *known == name) {
                Some((_, addrs)) => addrs.push(addr),
                None => named.push((name.into_owned(), vec![addr])),
            }
        });
        let interfaces = named
            .into_iter()
            .filter_map(|(name, addrs)| {
                Some(InterfaceInfo {
                    index: super::ifaces::index_of(&name)?,
                    name: name.into(),
                    addrs,
                })
            })
            .collect();
        Self {
            subnets,
            lan,
            interfaces,
            local,
            default: super::default_interface(&excluded),
            default_if_type: 0,
            excluded,
        }
    }

    #[cfg(windows)]
    pub fn read(excluded: Vec<String>) -> Self {
        let mut adapters = super::win::every_adapter();
        let local = adapters
            .iter()
            .flat_map(|adapter| adapter.info.addrs.iter().copied())
            .collect();
        adapters.retain(|adapter| !adapter.loopback);
        let default = super::win::default_among(&adapters, &excluded);
        let default_if_type = default
            .as_ref()
            .and_then(|info| {
                adapters
                    .iter()
                    .find(|adapter| adapter.info.index == info.index)
            })
            .map_or(0, |adapter| adapter.if_type);
        Self {
            subnets: super::win::subnets(&adapters),
            lan: super::win::subnets(adapters.iter().filter(|adapter| adapter.lan))
                .into_iter()
                .map(|subnet| (subnet.addr, subnet.prefix))
                .collect(),
            local,
            default,
            interfaces: adapters.into_iter().map(|adapter| adapter.info).collect(),
            default_if_type,
            excluded,
        }
    }

    /// An interface without an address is missing from the table, so it is looked up live.
    pub fn by_name(&self, name: &str) -> Option<InterfaceInfo> {
        self.interfaces
            .iter()
            .find(|info| &*info.name == name)
            .cloned()
            .or_else(|| super::interface_by_name(name))
    }

    pub fn default_interface(&self) -> Option<InterfaceInfo> {
        self.default.clone()
    }

    /// What kind of network the default interface is, when it can be told.
    pub fn network_identity(&self) -> Option<concord_common::NetworkIdentity> {
        let default = self.default.as_ref()?;
        super::classify(&default.name, self.default_if_type)
    }

    pub fn interface_for(&self, dest: IpAddr) -> Option<InterfaceInfo> {
        by_addr(&self.subnets, dest)
            .filter(|found| !self.excluded.contains(&found.name))
            .and_then(|found| self.by_name(&found.name))
            .or_else(|| self.default_interface())
    }

    pub fn is_local_ip(&self, ip: IpAddr) -> bool {
        self.local.contains(&ip)
    }

    pub fn lan_prefixes(&self) -> Vec<(IpAddr, u8)> {
        self.lan.clone()
    }

    pub fn local_prefixes(&self) -> Vec<(IpAddr, u8)> {
        self.subnets
            .iter()
            .filter(|subnet| !self.excluded.contains(&subnet.name))
            .map(|subnet| (subnet.addr, subnet.prefix))
            .collect()
    }
}

/// Wi-Fi, Ethernet and the device's hotspot broadcast; a tunnel or a plain cellular link does not.
#[cfg(unix)]
fn on_lan(flags: u32) -> bool {
    let lan = (libc::IFF_UP | libc::IFF_BROADCAST) as u32;
    flags & lan == lan
}

/// The last `Tables`, read again by the first lookup after a change or `MAX_AGE`, so a
/// burst of route events costs one reading.
#[derive(Default)]
pub struct Cache {
    held: RwLock<Option<Held>>,
    changed: AtomicU64,
}

struct Held {
    tables: Arc<Tables>,
    epoch: (u64, u64),
    at: Instant,
}

impl Cache {
    pub fn invalidate(&self) {
        self.changed.fetch_add(1, Ordering::Release);
    }

    pub fn get(&self, read: impl FnOnce() -> Tables) -> Arc<Tables> {
        self.get_at(Instant::now(), super::watch::epoch(), read)
    }

    fn get_at(&self, now: Instant, network: u64, read: impl FnOnce() -> Tables) -> Arc<Tables> {
        let epoch = (network, self.changed.load(Ordering::Acquire));
        let fresh = |held: &Option<Held>| {
            held.as_ref()
                .filter(|held| held.epoch == epoch && now.duration_since(held.at) < MAX_AGE)
                .map(|held| Arc::clone(&held.tables))
        };
        if let Some(tables) = fresh(&sync::read(&self.held)) {
            return tables;
        }
        let mut held = sync::write(&self.held);
        if let Some(tables) = fresh(&held) {
            return tables;
        }
        let tables = Arc::new(read());
        *held = Some(Held {
            tables: Arc::clone(&tables),
            epoch,
            at: now,
        });
        tables
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    fn info(name: &str, index: u32, addr: &str) -> InterfaceInfo {
        InterfaceInfo {
            name: name.into(),
            index,
            addrs: vec![addr.parse().unwrap()],
        }
    }

    fn sample(excluded: &[&str]) -> Tables {
        Tables {
            subnets: vec![Subnet {
                name: "eth0".into(),
                addr: "192.168.1.5".parse().unwrap(),
                prefix: 24,
            }],
            lan: Vec::new(),
            interfaces: vec![info("eth0", 2, "192.168.1.5"), info("wlan0", 3, "10.0.0.7")],
            local: vec!["192.168.1.5".parse().unwrap(), "10.0.0.7".parse().unwrap()],
            default: Some(info("wlan0", 3, "10.0.0.7")),
            default_if_type: 0,
            excluded: excluded.iter().map(|name| name.to_string()).collect(),
        }
    }

    #[test]
    fn a_destination_off_every_subnet_takes_the_default_interface() {
        let tables = sample(&[]);
        let on = tables
            .interface_for("192.168.1.80".parse().unwrap())
            .unwrap();
        assert_eq!((&*on.name, on.index), ("eth0", 2));
        let off = tables.interface_for("10.211.1.2".parse().unwrap()).unwrap();
        assert_eq!(&*off.name, "wlan0");
        let excluded = sample(&["eth0"]);
        let on = excluded
            .interface_for("192.168.1.80".parse().unwrap())
            .unwrap();
        assert_eq!(&*on.name, "wlan0");
        assert!(tables.is_local_ip("10.0.0.7".parse().unwrap()));
        assert!(!tables.is_local_ip("10.0.0.8".parse().unwrap()));
    }

    #[cfg(unix)]
    #[test]
    fn the_loopback_subnet_is_read_with_its_mask() {
        let loopback = if cfg!(target_os = "macos") {
            "lo0"
        } else {
            "lo"
        };
        let read = Tables::read(Vec::new());
        assert!(read.subnets.iter().any(|subnet| subnet.name == loopback
            && subnet.addr == IpAddr::from([127, 0, 0, 1])
            && subnet.prefix == 8));
        assert!(read.is_local_ip(IpAddr::from([127, 0, 0, 1])));
        assert_eq!(
            read.by_name(loopback).map(|info| info.name),
            Some(loopback.into())
        );
    }

    fn counted(cache: &Cache, reads: &Cell<u32>, now: Instant, network: u64) -> Arc<Tables> {
        cache.get_at(now, network, || {
            reads.set(reads.get() + 1);
            sample(&[])
        })
    }

    #[test]
    fn the_tables_are_read_again_only_after_a_change_or_their_age() {
        let cache = Cache::default();
        let reads = Cell::new(0);
        let start = Instant::now();
        for _ in 0..3 {
            counted(&cache, &reads, start, 0);
        }
        assert_eq!(reads.get(), 1);
        counted(&cache, &reads, start, 1);
        assert_eq!(reads.get(), 2);
        cache.invalidate();
        cache.invalidate();
        counted(&cache, &reads, start, 1);
        counted(&cache, &reads, start + MAX_AGE / 2, 1);
        assert_eq!(reads.get(), 3);
        counted(&cache, &reads, start + MAX_AGE, 1);
        assert_eq!(reads.get(), 4);
    }

    #[cfg(unix)]
    #[test]
    fn only_an_interface_that_is_up_and_broadcasts_is_on_a_lan() {
        let (up, broadcast) = (libc::IFF_UP, libc::IFF_BROADCAST);
        for (what, flags, lan) in [
            ("Wi-Fi", up | broadcast | libc::IFF_MULTICAST, true),
            ("Wi-Fi that is down", broadcast | libc::IFF_MULTICAST, false),
            (
                "a tunnel",
                up | libc::IFF_POINTOPOINT | libc::IFF_NOARP,
                false,
            ),
            ("a cellular link", up | libc::IFF_NOARP, false),
            ("loopback", up | libc::IFF_LOOPBACK, false),
            ("flags withheld", 0, false),
        ] {
            assert_eq!(on_lan(flags as u32), lan, "{what}");
        }
    }
}
