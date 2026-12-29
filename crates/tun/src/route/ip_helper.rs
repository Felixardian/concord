use std::io;
use std::ptr::null_mut;
use std::sync::mpsc::sync_channel;
use std::thread::JoinHandle;

use concord_platform::NetworkChanges;
use windows_sys::Win32::Foundation::NO_ERROR;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceLuidToAlias, FreeMibTable, GetIpInterfaceEntry, GetIpInterfaceTable,
    InitializeIpInterfaceEntry, MIB_IPINTERFACE_ROW, MIB_IPINTERFACE_TABLE, SetIpInterfaceEntry,
};
use windows_sys::Win32::NetworkManagement::Ndis::{IF_MAX_STRING_SIZE, NET_LUID_LH};
use windows_sys::Win32::Networking::WinSock::{ADDRESS_FAMILY, AF_INET, AF_INET6};

use super::Family;
use super::binding::{DefaultRoute, Enforcer, InterfaceBinding, IpInterface, IpInterfaces, Notice};

fn check(code: u32) -> io::Result<()> {
    if code == NO_ERROR {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

fn address_family(family: Family) -> ADDRESS_FAMILY {
    match family {
        Family::V4 => AF_INET,
        Family::V6 => AF_INET6,
    }
}

fn row_of(luid: u64, family: Family) -> MIB_IPINTERFACE_ROW {
    MIB_IPINTERFACE_ROW {
        Family: address_family(family),
        InterfaceLuid: NET_LUID_LH { Value: luid },
        ..Default::default()
    }
}

/// Writes what `change` sets and leaves every other setting of the interface as it is.
fn update(
    luid: u64,
    family: Family,
    change: impl FnOnce(&mut MIB_IPINTERFACE_ROW),
) -> io::Result<()> {
    let mut row = MIB_IPINTERFACE_ROW::default();
    // `InitializeIpInterfaceEntry` fills every field with the value `SetIpInterfaceEntry`
    // leaves unchanged.
    // SAFETY: `row` is a valid, writable MIB_IPINTERFACE_ROW.
    unsafe { InitializeIpInterfaceEntry(&mut row) };
    let key = row_of(luid, family);
    row.Family = key.Family;
    row.InterfaceLuid = key.InterfaceLuid;
    change(&mut row);
    // SAFETY: `row` was initialized above and names the interface.
    check(unsafe { SetIpInterfaceEntry(&mut row) })
}

struct System;

impl IpInterfaces for System {
    fn list(&mut self, family: Family) -> io::Result<Vec<IpInterface>> {
        let mut table: *mut MIB_IPINTERFACE_TABLE = null_mut();
        // SAFETY: `table` receives a table the call allocates.
        check(unsafe { GetIpInterfaceTable(address_family(family), &mut table) })?;
        // SAFETY: a successful call leaves `NumEntries` rows from `Table` on, readable until
        // `FreeMibTable`.
        let rows = unsafe {
            std::slice::from_raw_parts(
                (&raw const (*table).Table).cast::<MIB_IPINTERFACE_ROW>(),
                (*table).NumEntries as usize,
            )
        };
        let listed = rows
            .iter()
            .map(|row| IpInterface {
                // SAFETY: every bit pattern of the union is a valid `u64`.
                luid: unsafe { row.InterfaceLuid.Value },
                index: row.InterfaceIndex,
                forwarding: row.ForwardingEnabled,
                weak_host_send: row.WeakHostSend,
                default_route: DefaultRoute {
                    disabled: row.DisableDefaultRoutes,
                    automatic_metric: row.UseAutomaticMetric,
                    metric: row.Metric,
                },
            })
            .collect();
        // SAFETY: the table came from `GetIpInterfaceTable` and `rows` is not read again.
        unsafe { FreeMibTable(table.cast()) };
        Ok(listed)
    }

    fn default_index(&mut self, excluded: &str) -> Option<u32> {
        concord_platform::default_interface(&[excluded.to_owned()]).map(|found| found.index)
    }

    fn name(&mut self, interface: IpInterface) -> String {
        let luid = NET_LUID_LH {
            Value: interface.luid,
        };
        let mut alias = [0u16; IF_MAX_STRING_SIZE as usize + 1];
        // SAFETY: `alias` is writable for the length passed.
        let code = unsafe { ConvertInterfaceLuidToAlias(&luid, alias.as_mut_ptr(), alias.len()) };
        if code != NO_ERROR {
            return interface.index.to_string();
        }
        String::from_utf16_lossy(alias.split(|&unit| unit == 0).next().unwrap_or_default())
    }

    fn exists(&mut self, luid: u64, family: Family) -> bool {
        let mut row = row_of(luid, family);
        // SAFETY: the key fields the call reads are filled in.
        unsafe { GetIpInterfaceEntry(&mut row) == NO_ERROR }
    }

    fn set_weak_host_send(&mut self, luid: u64, family: Family, enabled: bool) -> io::Result<()> {
        update(luid, family, |row| row.WeakHostSend = enabled)
    }

    fn restore_default_route(&mut self, luid: u64, family: Family) -> io::Result<()> {
        update(luid, family, |row| {
            row.DisableDefaultRoutes = DefaultRoute::OF_TUN.disabled;
            row.UseAutomaticMetric = DefaultRoute::OF_TUN.automatic_metric;
            row.Metric = DefaultRoute::OF_TUN.metric;
        })
    }
}

/// [`InterfaceBinding`] enforced until dropped.
pub struct Enforcement {
    changes: Option<NetworkChanges>,
    worker: Option<JoinHandle<()>>,
}

/// Returns once the first pass is done, and passes again on every interface change. A route
/// change passes too: it is what moves the default interface, on which sing-tun `611d83b7`
/// runs its pass as well (`tun_windows.go:201-203`).
pub fn enforce(binding: InterfaceBinding) -> io::Result<Enforcement> {
    let (sender, wakes) = sync_channel(1);
    let changes = NetworkChanges::watch(move || {
        // A wake already waiting covers this change too.
        let _ = sender.try_send(());
    })?;
    let mut enforcer = Enforcer::new(binding, System);
    enforcer.enforce().iter().for_each(Notice::log);
    let worker = std::thread::Builder::new()
        .name("concord-tun-bind".into())
        .spawn(move || {
            while wakes.recv().is_ok() {
                enforcer.enforce().iter().for_each(Notice::log);
            }
        })?;
    Ok(Enforcement {
        changes: Some(changes),
        worker: Some(worker),
    })
}

impl Drop for Enforcement {
    fn drop(&mut self) {
        // Its sender goes with it, which ends the worker, whose enforcer restores as it goes.
        self.changes = None;
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
