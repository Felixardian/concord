use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};

use concord_common::Tasks;
use concord_common::budget::BudgetExceeded;
use concord_common::sync::lock;
use concord_group::{Outbounds, SmartMemory};
use concord_platform::HomeDir;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::fake_ip_store::save_coalesced;

const FILE: &str = "smart.cache";

/// What the smart groups learned, in a file of the home they run in. As for the fake-ip files, one config's saver
/// writes at a time: the next config `retire`s it before it starts its own, which then finds what it wrote.
#[derive(Default)]
pub(crate) struct SmartStore {
    servers: Mutex<Servers>,
    /// Of the home opened last.
    opened: Mutex<Option<(Arc<HomeDir>, Arc<SmartMemory>)>>,
    saver: Mutex<Option<JoinHandle<()>>>,
}

#[derive(Default)]
struct Servers {
    dns: Vec<IpAddr>,
    /// Those our own VPN names, which some hosts report as the network's.
    vpn_dns: Vec<IpAddr>,
}

/// `None` when the file is there and cannot be read now. One too large is as good as damaged.
fn read(home: &HomeDir) -> Option<Vec<u8>> {
    match home.read_bounded(home.join(FILE), SmartMemory::LIMIT as u64) {
        Ok(file) => Some(file),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Some(Vec::new()),
        Err(err) if BudgetExceeded::from_io(&err).is_some() => Some(Vec::new()),
        Err(err) => {
            tracing::warn!("[Smart] read {FILE} failed: {err}");
            None
        }
    }
}

impl SmartStore {
    pub fn set_dns(&self, servers: Vec<IpAddr>) {
        lock(&self.servers).dns = servers;
    }

    #[cfg(any(unix, test))]
    pub fn set_vpn_dns(&self, servers: Vec<IpAddr>) {
        lock(&self.servers).vpn_dns = servers;
    }

    /// What tells the network the device is on from others: the address of its router, or else of its DNS servers.
    pub fn network(&self, gateway: Option<Ipv4Addr>) -> Option<String> {
        if let Some(gateway) = gateway {
            return Some(format!("gateway {gateway}"));
        }
        let held = lock(&self.servers);
        let mut servers = held.dns.clone();
        servers.retain(|server| !held.vpn_dns.contains(server));
        servers.sort_unstable();
        servers.dedup();
        (!servers.is_empty()).then(|| format!("dns {servers:?}"))
    }

    /// Reads the file unless it is of the home opened last.
    pub fn open(&self, home: &Arc<HomeDir>) -> Arc<SmartMemory> {
        let of_home = |(of, _): &&(Arc<HomeDir>, Arc<SmartMemory>)| Arc::ptr_eq(of, home);
        if let Some((_, memory)) = lock(&self.opened).as_ref().filter(of_home) {
            return memory.clone();
        }
        let memory = Arc::new(SmartMemory::open(read(home).as_deref()));
        let mut opened = lock(&self.opened);
        if let Some((_, first)) = opened.as_ref().filter(of_home) {
            return first.clone();
        }
        *opened = Some((home.clone(), memory.clone()));
        memory
    }

    pub async fn retire(&self) {
        let last = lock(&self.saver).take();
        if let Some(last) = last {
            let _ = last.await;
        }
    }

    pub fn start(
        &self,
        tasks: &Tasks,
        home: Arc<HomeDir>,
        outbounds: Arc<Outbounds>,
        stop: CancellationToken,
    ) {
        if !outbounds.keeps_smart() {
            return;
        }
        let of = outbounds.clone();
        let save = move || {
            let (home, outbounds) = (home.clone(), of.clone());
            async move {
                let _ = tokio::task::spawn_blocking(move || sync(&home, &outbounds)).await;
            }
        };
        let saver = async move {
            save().await;
            let (learned, moved) = (|| outbounds.smart_learned(), || outbounds.smart_moved());
            save_coalesced(stop, learned, moved, save).await;
        };
        *lock(&self.saver) = Some(tasks.spawn_to_end_join(saver));
    }
}

fn sync(home: &HomeDir, outbounds: &Outbounds) {
    let Some(file) = read(home).and_then(|held| outbounds.sync_smart(&held)) else {
        return;
    };
    if let Err(err) = home.write_private(home.join(FILE), &file) {
        tracing::warn!("[Smart] save {FILE} failed: {err}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addresses(list: &[&str]) -> Vec<IpAddr> {
        list.iter().map(|text| text.parse().unwrap()).collect()
    }

    #[test]
    fn a_network_is_known_by_its_router_or_else_by_its_dns_servers() {
        let store = SmartStore::default();
        let place = |router: Option<[u8; 4]>, dns: &[&str]| {
            store.set_dns(addresses(dns));
            store.network(router.map(Into::into))
        };
        let home = place(Some([192, 168, 1, 1]), &["9.9.9.9"]);
        assert!(home.is_some());
        assert_eq!(place(Some([192, 168, 1, 1]), &["1.1.1.1"]), home);
        assert_ne!(place(Some([10, 0, 0, 1]), &["9.9.9.9"]), home);
        let cellular = place(None, &["9.9.9.9", "1.1.1.1"]);
        assert!(cellular.is_some());
        assert_eq!(place(None, &["1.1.1.1", "9.9.9.9", "1.1.1.1"]), cellular);
        assert_ne!(place(None, &["1.1.1.1"]), cellular);
        assert_eq!(place(None, &[]), None);
    }

    #[test]
    fn the_dns_server_of_our_own_vpn_does_not_name_a_network() {
        let store = SmartStore::default();
        store.set_dns(addresses(&["9.9.9.9"]));
        let without = store.network(None);
        store.set_vpn_dns(addresses(&["172.19.0.2"]));
        store.set_dns(addresses(&["172.19.0.2", "9.9.9.9"]));
        assert_eq!(store.network(None), without);
        store.set_dns(addresses(&["172.19.0.2"]));
        assert_eq!(store.network(None), None);
    }
}
