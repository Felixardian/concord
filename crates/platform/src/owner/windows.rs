use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;

use concord_common::addr::unmap_socket;
use concord_common::{FlowKey, Network, ProcessInfo};
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, TCP_TABLE_OWNER_PID_CONNECTIONS, UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};

use super::batch::Batch;
use super::mib::{Table, find_pid};
use super::nsi::established_owner;

const SYSTEM_IDLE_PID: u32 = 0;
const SYSTEM_PID: u32 = 4;
const MAX_LONG_PATH: usize = 32_768;

/// # Safety
/// `out` must point to a writable buffer of at least `*size` bytes.
unsafe fn call_table(
    network: Network,
    family: u32,
    out: *mut core::ffi::c_void,
    size: &mut u32,
) -> u32 {
    // SAFETY: caller upholds the `out`/`*size` contract required by `GetExtended{Tcp,Udp}Table`.
    unsafe {
        match network {
            Network::Tcp => {
                GetExtendedTcpTable(out, size, 0, family, TCP_TABLE_OWNER_PID_CONNECTIONS, 0)
            }
            Network::Udp => GetExtendedUdpTable(out, size, 0, family, UDP_TABLE_OWNER_PID, 0),
        }
    }
}

/// `capacity` outlives the call because probing for the size costs as much as the read.
fn read_table(network: Network, v6: bool, capacity: &mut usize) -> Option<Vec<u8>> {
    let family = u32::from(if v6 { AF_INET6 } else { AF_INET });
    loop {
        let mut buf = vec![0u8; *capacity];
        let mut size = u32::try_from(buf.len()).ok()?;
        // SAFETY: `buf` is writable for `size` bytes, its length.
        match unsafe { call_table(network, family, buf.as_mut_ptr().cast(), &mut size) } {
            NO_ERROR => return Some(buf),
            ERROR_INSUFFICIENT_BUFFER if size as usize > *capacity => {
                *capacity = super::next_capacity(*capacity, size as usize, u32::MAX as usize)?;
            }
            _ => return None,
        }
    }
}

fn image_path(pid: u32) -> Option<String> {
    match pid {
        SYSTEM_IDLE_PID => return Some(":System Idle Process".to_string()),
        SYSTEM_PID => return Some(":System".to_string()),
        _ => {}
    }
    let mut buf = vec![0u16; MAX_LONG_PATH];
    let mut size = buf.len() as u32;
    // SAFETY: the handle is closed before returning and `buf` holds `size` code units.
    let ok = unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return None;
        }
        let ok = QueryFullProcessImageNameW(process, 0, buf.as_mut_ptr(), &mut size);
        CloseHandle(process);
        ok
    };
    (ok != 0).then(|| String::from_utf16_lossy(buf.get(..size as usize).unwrap_or_default()))
}

fn process(pid: u32) -> Option<ProcessInfo> {
    let path = image_path(pid)?;
    let name = Path::new(&path)
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.clone());
    Some(ProcessInfo {
        uid: None,
        name,
        path,
    })
}

fn owners_in_table(
    network: Network,
    v6: bool,
    capacity: &mut usize,
    sources: &[SocketAddr],
) -> Vec<Option<ProcessInfo>> {
    let Some(rows) = read_table(network, v6, capacity) else {
        return vec![None; sources.len()];
    };
    let mut processes = HashMap::new();
    sources
        .iter()
        .map(|src| {
            let pid = find_pid(Table::of(network, v6), &rows, src.ip(), src.port())?;
            processes.entry(pid).or_insert_with(|| process(pid)).clone()
        })
        .collect()
}

#[derive(Default)]
pub struct Owners {
    tables: [Batch<SocketAddr, Option<ProcessInfo>, usize>; 4],
}

impl Owners {
    /// The UDP table refuses keyed reads (`ERROR_NOT_SUPPORTED`).
    pub async fn find(&self, flow: &FlowKey) -> Option<ProcessInfo> {
        let FlowKey { network, src, dst } = *flow;
        if network == Network::Tcp {
            let keyed = move || established_owner(src, unmap_socket(dst)).map(process);
            if let Some(found) = super::blocking(keyed).await? {
                return found;
            }
        }
        let v6 = src.is_ipv6();
        self.tables[Table::of(network, v6) as usize]
            .ask(src, move |capacity, sources| {
                owners_in_table(network, v6, capacity, sources)
            })
            .await
            .flatten()
    }
}

#[cfg(test)]
mod tests {
    use std::net::UdpSocket;

    use super::*;

    #[test]
    #[allow(
        clippy::disallowed_methods,
        reason = "the test binds a loopback socket directly"
    )]
    fn this_process_owns_its_udp_socket() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let src = socket.local_addr().unwrap();
        let found = owners_in_table(Network::Udp, false, &mut 0, &[src]);
        let info = found[0].as_ref().unwrap();
        let exe = std::env::current_exe().unwrap();
        assert_eq!(Path::new(&info.path).file_name(), exe.file_name());
    }
}
