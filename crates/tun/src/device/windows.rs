use super::*;
use crate::options::TunOptions;

/// tun-rs answers from wintun's rings without drawing on Tokio's cooperative budget, which only
/// its wait on an empty read ring does (`vendor/tun-rs/src/async_device/windows/mod.rs`,
/// `poll_recv`, `poll_send`). The driver ends a busy pass on that budget, so each call draws one
/// unit, as Tokio's own I/O does.
impl Device for TunDevice {
    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let budget = ready!(tokio::task::coop::poll_proceed(cx));
        let read = ready!(self.inner.poll_recv(cx, buf));
        budget.made_progress();
        Poll::Ready(read)
    }

    fn poll_send(&self, cx: &mut Context<'_>, packet: &[u8]) -> Poll<io::Result<usize>> {
        let budget = ready!(tokio::task::coop::poll_proceed(cx));
        let sent = ready!(self.inner.poll_send(cx, packet));
        budget.made_progress();
        Poll::Ready(sent)
    }

    fn sends_parts(&self, _len: usize) -> bool {
        true
    }

    fn try_send_parts(&self, parts: &[IoSlice<'_>], _segment: u16) -> io::Result<usize> {
        self.inner.try_send_parts(parts)
    }
}

pub(super) fn in_step(step: &str, err: io::Error) -> io::Error {
    io::Error::new(err.kind(), format!("{step}: {err}"))
}

/// The interface resolves through the DNS hijack address only with `auto-route`, as in sing-tun.
pub(super) fn set_windows_dns(
    device: &tun_rs::AsyncDevice,
    options: &TunOptions,
) -> io::Result<()> {
    for (addresses, is_v4) in [
        (&options.inet4_address, true),
        (&options.inet6_address, false),
    ] {
        let Some(first) = addresses.first() else {
            continue;
        };
        match first.next_host().filter(|_| options.auto_route) {
            Some(server) => device.set_dns_servers(&[server]),
            None => device.clear_dns_servers(is_v4),
        }
        .map_err(|err| in_step("set the DNS servers", err))?;
    }
    Ok(())
}

/// Wintun 0.14.1 gives a failed create's problem code and NTSTATUS as an error (`api/adapter.c:762`).
#[allow(unsafe_code, reason = "wintun calls it with a C string")]
pub(super) unsafe extern "C" fn wintun_log(level: i32, _timestamp: u64, message: *const u16) {
    // SAFETY: the caller passes a NUL-terminated string that outlives the call.
    let message = unsafe {
        let length = (0..).take_while(|&at| *message.add(at) != 0).count();
        String::from_utf16_lossy(std::slice::from_raw_parts(message, length))
    };
    match level {
        0 => tracing::debug!("wintun: {message}"),
        1 => tracing::warn!("wintun: {message}"),
        _ => tracing::error!("wintun: {message}"),
    }
}

pub(super) fn wintun_path(options: &TunOptions) -> io::Result<String> {
    let path = match &options.wintun_path {
        Some(path) => path.clone(),
        None => crate::wintun::install().map_err(|err| in_step("write wintun.dll", err))?,
    };
    Ok(path.to_string_lossy().into_owned())
}

/// Adds the IPv4 prefixes after the first through IP Helper, as tun-rs does for IPv6
/// (`vendor/tun-rs/src/platform/windows/ffi.rs`, `add_address`); tun-rs reaches it for IPv4
/// only through its `address-management` feature.
pub(super) fn add_ipv4_addresses(
    index: u32,
    prefixes: &[crate::options::Prefix],
) -> io::Result<()> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        CreateUnicastIpAddressEntry, InitializeUnicastIpAddressEntry, MIB_UNICASTIPADDRESS_ROW,
    };
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, IN_ADDR, IN_ADDR_0, IpDadStatePreferred, SOCKADDR_IN,
    };

    for prefix in prefixes.iter().skip(1) {
        let std::net::IpAddr::V4(addr) = prefix.addr() else {
            continue;
        };
        let mut row = MIB_UNICASTIPADDRESS_ROW::default();
        #[allow(unsafe_code, reason = "IP Helper fills the row's defaults")]
        // SAFETY: `row` is a valid, writable MIB_UNICASTIPADDRESS_ROW.
        unsafe {
            InitializeUnicastIpAddressEntry(&mut row);
        }
        row.InterfaceIndex = index;
        row.Address.Ipv4 = SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: 0,
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes(addr.octets()),
                },
            },
            sin_zero: [0; 8],
        };
        row.OnLinkPrefixLength = prefix.len();
        row.DadState = IpDadStatePreferred;
        #[allow(unsafe_code, reason = "IP Helper adds the address")]
        // SAFETY: `row` was initialized above and outlives the call, which only reads it.
        let status = unsafe { CreateUnicastIpAddressEntry(&row) };
        if status != 0 {
            let err = io::Error::from_raw_os_error(status as i32);
            return Err(in_step("add an IPv4 address", err));
        }
    }
    Ok(())
}
