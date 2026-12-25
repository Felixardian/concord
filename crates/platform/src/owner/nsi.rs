//! `NsiGetParameter` is undocumented: the module id, table, parameter kinds and layouts are
//! Wine 10.0's (`include/wine/nsi.h`), and sing-box `v1.15.0-alpha.13` reads the pid the same
//! way (sing `common/winiphlpapi/nsi.go`).

use std::ffi::c_void;
use std::mem::size_of;
use std::net::SocketAddr;
use std::sync::LazyLock;

use windows_sys::Win32::Foundation::NO_ERROR;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0, SOCKADDR_IN, SOCKADDR_IN6,
    SOCKADDR_IN6_0, SOCKADDR_INET,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows_sys::core::GUID;

use super::mib::MIB_TCP_STATE_ESTAB;

const STORE_ACTIVE: u32 = 1;
const TCP_CONNECTION_TABLE: u32 = 4;
const PARAMETER_DYNAMIC: u32 = 1;
const PARAMETER_STATIC: u32 = 2;
const MODULE_ID_GUID: u32 = 1;

#[repr(C)]
struct ModuleId {
    length: u16,
    kind: u32,
    guid: GUID,
}

const TCP_MODULE: ModuleId = ModuleId {
    length: size_of::<ModuleId>() as u16,
    kind: MODULE_ID_GUID,
    guid: GUID::from_u128(0xeb004a03_9b1a_11d4_9123_0050047759bc),
};

#[repr(C)]
struct ConnectionKey {
    local: SOCKADDR_INET,
    remote: SOCKADDR_INET,
}

#[repr(C)]
#[derive(Default)]
struct ConnectionStatic {
    unknown: [u32; 3],
    pid: u32,
    created: u64,
    module: u64,
}

type GetParameter = unsafe extern "system" fn(
    store: u32,
    module: *const ModuleId,
    table: u32,
    key: *const ConnectionKey,
    key_size: u32,
    kind: u32,
    data: *mut c_void,
    data_size: u32,
    data_offset: u32,
) -> u32;

static GET_PARAMETER: LazyLock<Option<GetParameter>> = LazyLock::new(|| {
    // SAFETY: both names are NUL-terminated, and the module is never unloaded.
    let address = unsafe {
        let module = LoadLibraryExW(
            windows_sys::w!("nsi.dll"),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        );
        if module.is_null() {
            return None;
        }
        GetProcAddress(module, windows_sys::s!("NsiGetParameter"))?
    };
    // SAFETY: `GetParameter` is the export's signature (Wine 10.0 `dlls/nsi/nsi.c:292`).
    Some(unsafe {
        std::mem::transmute::<unsafe extern "system" fn() -> isize, GetParameter>(address)
    })
});

fn sockaddr(addr: SocketAddr) -> SOCKADDR_INET {
    let mut out = SOCKADDR_INET::default();
    match addr {
        SocketAddr::V4(addr) => {
            out.Ipv4 = SOCKADDR_IN {
                sin_family: AF_INET,
                sin_port: addr.port().to_be(),
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(addr.ip().octets()),
                    },
                },
                sin_zero: [0; 8],
            }
        }
        SocketAddr::V6(addr) => {
            out.Ipv6 = SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_port: addr.port().to_be(),
                sin6_flowinfo: 0,
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 {
                        Byte: addr.ip().octets(),
                    },
                },
                Anonymous: SOCKADDR_IN6_0 {
                    sin6_scope_id: addr.scope_id(),
                },
            }
        }
    }
    out
}

/// # Safety
/// `T` must be plain data valid for any bit pattern, laid out as `kind`'s parameter begins.
unsafe fn read<T: Default>(key: &ConnectionKey, kind: u32) -> Option<T> {
    let get = (*GET_PARAMETER)?;
    let mut data = T::default();
    // SAFETY: `key` and `data` outlive the call, which gets their exact sizes.
    let status = unsafe {
        get(
            STORE_ACTIVE,
            &TCP_MODULE,
            TCP_CONNECTION_TABLE,
            key,
            size_of::<ConnectionKey>() as u32,
            kind,
            (&raw mut data).cast(),
            size_of::<T>() as u32,
            0,
        )
    };
    (status == NO_ERROR).then_some(data)
}

/// `None` does not mean the table has no owner: this Windows may not answer the call.
pub fn established_owner(local: SocketAddr, remote: SocketAddr) -> Option<u32> {
    let key = ConnectionKey {
        local: sockaddr(local),
        remote: sockaddr(remote),
    };
    // SAFETY: the static parameter is `ConnectionStatic`; the dynamic one begins with the state.
    let (connection, state) = unsafe {
        (
            read::<ConnectionStatic>(&key, PARAMETER_STATIC)?,
            read::<u32>(&key, PARAMETER_DYNAMIC)?,
        )
    };
    (state == MIB_TCP_STATE_ESTAB && connection.pid != 0).then_some(connection.pid)
}
