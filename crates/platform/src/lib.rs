#![allow(
    unsafe_code,
    reason = "socket options, process tables, rlimits and ownership syscalls have no safe std wrapper"
)]

mod certs;
mod clock;
mod connected_udp;
mod cpus;
mod exhaustion;
mod home;
mod hostname;
mod icmp;
mod identity;
mod limits;
mod listen;
mod mem;
pub mod mmap;
#[cfg(target_os = "macos")]
mod msg_x;
mod native;
mod netinfo;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
mod nosplice;
mod observer;
pub mod owner;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod process;
#[cfg(unix)]
mod sigmask;
#[cfg(unix)]
mod sigpipe;
mod sockopt;
mod sparse;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod splice;
mod tproxy_udp;
mod transparent;
mod udp_batch;
mod udpbuf;
#[cfg(target_os = "macos")]
mod utun;
mod watch;

#[cfg(all(test, target_os = "macos"))]
pub(crate) static SPAWN_GUARD: std::sync::Mutex<()> = std::sync::Mutex::new(());

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use async_trait::async_trait;
use concord_common::{FlowKey, NetworkIdentity, ProcessInfo, RawSocket};

pub use certs::system_root_certs;
pub use clock::{local_utc_offset, set_system_time};
pub use connected_udp::{is_icmp_report, is_source_gone, is_unconnected_icmp_report};
pub use cpus::{assignable_cpus, available_cpus};
pub use exhaustion::is_local_exhaustion;
pub use home::{
    CallerScope, HomeDir, HomeEntry, HomeReadDir, ReplaceError, StringMapFile, is_setuid_elevated,
};
pub use hostname::hostname;
pub use icmp::{IcmpSocket, icmp_echo_socket};
pub use identity::{SocketIdentity, with_same_socket};
pub use limits::{FdPressure, fd_pressure_ceiling, raise_fd_limit};
pub use listen::{
    LISTEN_BACKLOG, accept_loop, bind_wildcard, is_lost_datagram, listen_wildcard, listener_socket,
    next_backoff,
};
pub use mem::{
    ProcessMemory, available_memory, disable_thp, process_memory, process_memory_footprint,
    process_memory_reach, release_free_memory, resident_memory,
};
pub use native::NativePlatform;
#[cfg(windows)]
pub use netinfo::NetworkChanges;
pub use netinfo::{HostGateway, default_interface, interface_addrs, interface_by_name};
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub use nosplice::SplicePipe;
pub use observer::SocketObserver;
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub use process::run_quiet;
#[cfg(linux_host)]
pub use process::{Firewall, FirewallTable, runs_as_root};
#[cfg(unix)]
pub use sigmask::unblock_control_signals;
#[cfg(unix)]
pub use sigpipe::ignore_sigpipe;
pub use sockopt::{
    BATCH_TCP_COPY, KEEP_ALIVE, KEEP_ALIVE_IDLE, KEEP_ALIVE_INTERVAL, SEND_TCP_VECTORED,
    TRY_SEND_VECTORED, bind_to_interface, enable_tfo, is_global_unicast, keep_alive_or,
    mptcp_protocol, preconnect, prepare_udp_socket, raw_socket_of, send_space, send_tcp_vectored,
    set_brutal, set_routing_mark, try_send_vectored,
};
pub use sparse::SparseBuf;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use splice::SplicePipe;
pub use tproxy_udp::{TproxyDatagram, bind_foreign_udp, prepare_tproxy_udp, recv_original_dst};
pub use transparent::{make_transparent, original_dst, prepare_listener};
pub use udp_batch::{SplitDatagram, UDP_BATCH, UdpBatch};
pub use udpbuf::{UDP_BUFFER, grow_udp_buffers};
#[cfg(target_os = "macos")]
pub use utun::{UTUN_BATCH, UTUN_BATCH_FRAME, utun_recv_batch, utun_send_batch, utun_tune};
pub use watch::FileWatch;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterfaceInfo {
    pub name: Arc<str>,
    pub index: u32,
    pub addrs: Vec<IpAddr>,
}

/// What [`Platform::protect`] did for a socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protection {
    /// The socket is outside the host's VPN, or there is none to keep it out of.
    Protected,
    /// It could not be done now and the socket may be used meanwhile, as while no VPN is
    /// established. The caller retries on the next one.
    Deferred,
    /// The socket would go through the host's VPN, and must not be used.
    Refused,
}

/// What the OS or the embedding app answers for the core. Nothing here may
/// create a socket of its own: a lookup that did would loop back into the VPN.
#[async_trait]
pub trait Platform: Send + Sync + 'static {
    /// Keeps `socket` out of the host's VPN.
    fn protect(&self, socket: RawSocket) -> Protection;

    async fn find_owner(&self, flow: &FlowKey) -> Option<ProcessInfo>;

    /// An app on a phone names none: its VPN service picks the network.
    fn default_interface(&self) -> Option<InterfaceInfo> {
        None
    }

    /// What auto-detect binds a socket for `dest` to.
    fn interface_for(&self, _dest: IpAddr) -> Option<InterfaceInfo> {
        self.default_interface()
    }

    /// The home router and this device's address on its network, as Go's `LikelyHomeRouterIP`
    /// gives them: both private.
    fn gateway(&self) -> Option<(Ipv4Addr, Ipv4Addr)> {
        None
    }

    /// The default network's router, from a host whose system does not show it to the core.
    fn set_gateway(&self, _gateway: Option<Ipv4Addr>) {}

    /// What a socket that dials the loopback address `dest` is bound to, whatever interface its
    /// options name. `None` leaves it unbound, as mihomo does.
    fn loopback_interface(&self, _dest: IpAddr) -> Option<InterfaceInfo> {
        None
    }

    fn interface_by_name(&self, name: &str) -> Option<InterfaceInfo> {
        interface_by_name(name)
    }

    /// `None` when every server the system names is the core's own TUN. An app on a phone names
    /// none: the system's resolver is the TUN's while it is up, and the host sends the network's.
    fn system_dns(&self) -> Option<Vec<SocketAddr>> {
        Some(Vec::new())
    }

    fn fd_pressure(&self) -> bool {
        false
    }

    /// Whether `ip` is assigned to any interface of this machine.
    fn is_local_ip(&self, _ip: IpAddr) -> bool {
        false
    }

    /// Address prefixes of the device's own non-excluded interfaces.
    fn local_prefixes(&self) -> Vec<(IpAddr, u8)> {
        Vec::new()
    }

    /// Interfaces that never count as the default one, such as the TUN device.
    fn set_excluded_interfaces(&self, _names: Vec<String>) {}

    /// The addresses a TUN of the core's points the system resolver at, which are no upstream
    /// of the core's own.
    fn set_tun_dns_servers(&self, _servers: Vec<IpAddr>) {}

    /// The host saw the network change: interfaces and routes read before are stale.
    fn network_changed(&self) {}

    /// What is known of the current default network, for `SUBNET` rules.
    /// `None` is unknown: a host that knows better reports it through
    /// `network.update`, which the engine prefers over this.
    fn network_identity(&self) -> Option<NetworkIdentity> {
        None
    }
}
