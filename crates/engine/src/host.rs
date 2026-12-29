use std::num::{NonZeroU8, NonZeroU32, NonZeroU64, NonZeroUsize};

pub use concord_common::{H2WindowLimit, QuicWindowLimit};
pub use concord_config::Platform;
pub use concord_mesh::NodeLimits;
pub use concord_mitm::{HostCeilings, Limits as MitmLimits};
pub use concord_tun::TcpBufferCeilings;

/// What the embedding host's platform lets the core do, and what it does for the core.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostProfile {
    /// Which platform's rules a profile is read and reported by, and what `core.hello` names.
    pub platform: Platform,
    /// Off where the core's own sockets are kept out of the TUN by the host.
    pub loopback_guard: bool,
    pub resources: ResourceProfile,
}

/// What the core's tables and buffers may grow to. The default is what a process with no
/// memory limit of its own runs with.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResourceProfile {
    /// TCP connections the TUN stack holds at once.
    pub tcp_flows: Option<NonZeroUsize>,
    /// UDP flows the tunnel's NAT holds, and sources the TUN's reply table remembers.
    pub udp_flows: Option<NonZeroUsize>,
    /// Per connection of a userspace TCP stack: the TUN's, and each outbound's that runs one.
    pub tcp_buffers: Option<TcpBufferCeilings>,
    /// Free packet chunks the TUN stack keeps for reuse.
    pub pool_chunks: Option<usize>,
    /// Answers each resolver caches when the profile sets no `cache-max-size`.
    pub dns_cache_entries: Option<NonZeroUsize>,
    /// Send and receive buffer asked for on a UDP socket that carries a tunnel.
    pub udp_socket_buffer: Option<NonZeroUsize>,
    pub events: Option<EventCapacities>,
    /// On the QUIC connections an outbound dials.
    pub quic_windows: Option<QuicWindowLimit>,
    /// On the HTTP/2 connections an outbound dials.
    pub h2_windows: Option<H2WindowLimit>,
    /// On what decryption and scripts take.
    pub mitm: Option<HostCeilings>,
    /// On the Tailscale library, which has a memory of its own.
    pub tailscale: Option<NodeLimits>,
    /// Set where the system kills the process at a memory limit.
    pub memory: Option<MemoryBudget>,
}

/// What the memory watchdog runs under from the start. The host's `core.options` take precedence
/// over it, and it over the profile's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryBudget {
    pub limit: NonZeroU64,
    /// The watchdog triggers this far below `limit`.
    pub safety_margin: NonZeroU64,
}

const IOS_MEMORY_LIMIT: NonZeroU64 = NonZeroU64::new(50 * 1024 * 1024).unwrap();
const IOS_SAFETY_MARGIN: NonZeroU64 = NonZeroU64::new(6 * 1024 * 1024).unwrap();
const IOS_TCP_FLOWS: NonZeroUsize = NonZeroUsize::new(1024).unwrap();
const IOS_UDP_FLOWS: NonZeroUsize = NonZeroUsize::new(4096).unwrap();
const IOS_TCP_RECEIVE_BUFFER: NonZeroU32 = NonZeroU32::new(256 << 10).unwrap();
const IOS_TCP_SEND_BUFFER: NonZeroU32 = NonZeroU32::new(512 << 10).unwrap();
const IOS_POOL_CHUNKS: usize = 8;
const IOS_DNS_CACHE_ENTRIES: NonZeroUsize = NonZeroUsize::new(1024).unwrap();
const IOS_LOG_CAPACITY: NonZeroUsize = NonZeroUsize::new(512).unwrap();
const IOS_DNS_CAPACITY: NonZeroUsize = NonZeroUsize::new(512).unwrap();
const IOS_CONN_CAPACITY: NonZeroUsize = NonZeroUsize::new(1024).unwrap();
const IOS_STREAM_WINDOW: NonZeroU32 = NonZeroU32::new(1 << 20).unwrap();
const IOS_CONNECTION_WINDOW: NonZeroU32 = NonZeroU32::new(4 << 20).unwrap();
const IOS_TAILSCALE_READ_BATCH: NonZeroU8 = NonZeroU8::new(1).unwrap();
const IOS_TAILSCALE_SEND_SLOTS: NonZeroU8 = NonZeroU8::new(2).unwrap();
const IOS_TAILSCALE_GC_PERCENT: NonZeroU8 = NonZeroU8::new(50).unwrap();
const IOS_TAILSCALE_PROCESSORS: NonZeroU8 = NonZeroU8::new(2).unwrap();
const IOS_MITM_BODY: i64 = 1 << 20;
const IOS_MITM_BODIES: i64 = 2 * IOS_MITM_BODY;
const IOS_MITM_CERTIFICATES: usize = 128;
const IOS_MITM_SESSIONS: usize = 48;
const IOS_MITM_SCRIPTS: usize = 1;
const IOS_MITM_SCRIPT_HEAP: u64 = 12 * IOS_MITM_BODY as u64;
const IOS_MITM_CAPTURE_ENTRIES: usize = 500;
const IOS_MITM_CAPTURE_BYTES: i64 = 2 << 20;
const IOS_MITM_STORE: usize = 1 << 20;
const IOS_MITM_STREAM_WINDOW: u32 = 512 << 10;
const IOS_MITM_CONNECTION_WINDOW: u32 = 1 << 20;

const LOG_CAPACITY: NonZeroUsize = NonZeroUsize::new(1024).unwrap();
const DNS_CAPACITY: NonZeroUsize = NonZeroUsize::new(1024).unwrap();
const EVENT_CAPACITY: NonZeroUsize = NonZeroUsize::new(1024).unwrap();
const CONN_CAPACITY: NonZeroUsize = NonZeroUsize::new(4096).unwrap();

/// How many undelivered items one subscription holds before its stream's policy applies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventCapacities {
    pub log: NonZeroUsize,
    pub dns: NonZeroUsize,
    pub events: NonZeroUsize,
    /// Opens and closes of `connection.watch`, together.
    pub connections: NonZeroUsize,
}

impl Default for EventCapacities {
    fn default() -> Self {
        EventCapacities {
            log: LOG_CAPACITY,
            dns: DNS_CAPACITY,
            events: EVENT_CAPACITY,
            connections: CONN_CAPACITY,
        }
    }
}

impl ResourceProfile {
    pub(crate) fn startup_options(&self) -> concord_common::CoreOptions {
        concord_common::CoreOptions {
            memory_limit: self.memory.map(|memory| memory.limit.get()),
            memory_safety_margin: self.memory.map(|memory| memory.safety_margin.get()),
            ..Default::default()
        }
    }

    /// What MITM work may take the process to: a margin below where the watchdog acts.
    pub(crate) fn mitm_memory(&self) -> Option<u64> {
        let MemoryBudget {
            limit,
            safety_margin,
        } = self.memory?;
        Some(limit.get().saturating_sub(2 * safety_margin.get()))
    }

    pub(crate) fn stack_limits(&self) -> concord_tun::StackLimits {
        concord_tun::StackLimits {
            tcp_flows: self.tcp_flows,
            udp_flows: self.udp_flows,
            tcp_buffers: self.tcp_buffers,
            pool_chunks: self.pool_chunks,
        }
    }
}

impl HostProfile {
    /// A process of the system it was built for, with nothing between it and that system.
    pub fn native() -> Self {
        HostProfile {
            platform: Platform::TARGET,
            loopback_guard: true,
            resources: ResourceProfile::default(),
        }
    }

    /// The core inside an Android app's `VpnService` process.
    pub fn android() -> Self {
        HostProfile {
            platform: Platform::Android,
            loopback_guard: false,
            resources: ResourceProfile::default(),
        }
    }

    /// The core inside a HarmonyOS app's VPN extension process.
    pub fn ohos() -> Self {
        HostProfile {
            platform: Platform::Ohos,
            ..Self::android()
        }
    }

    /// The core inside an iOS Packet Tunnel extension, which the system kills at 50 MiB: what
    /// sing-tun's iOS build limits is limited the same here, and what has no reference there is
    /// held to the share of the memory budget its row in the tunables explains.
    pub fn ios() -> Self {
        let (stream, connection) = (IOS_STREAM_WINDOW, IOS_CONNECTION_WINDOW);
        HostProfile {
            platform: Platform::Ios,
            loopback_guard: false,
            resources: ResourceProfile {
                tcp_flows: Some(IOS_TCP_FLOWS),
                udp_flows: Some(IOS_UDP_FLOWS),
                tcp_buffers: Some(TcpBufferCeilings {
                    receive: IOS_TCP_RECEIVE_BUFFER,
                    send: IOS_TCP_SEND_BUFFER,
                }),
                pool_chunks: Some(IOS_POOL_CHUNKS),
                dns_cache_entries: Some(IOS_DNS_CACHE_ENTRIES),
                events: Some(EventCapacities {
                    log: IOS_LOG_CAPACITY,
                    dns: IOS_DNS_CAPACITY,
                    connections: IOS_CONN_CAPACITY,
                    ..EventCapacities::default()
                }),
                quic_windows: Some(QuicWindowLimit { stream, connection }),
                h2_windows: H2WindowLimit::new(stream.get(), connection.get()),
                mitm: ios_mitm(),
                tailscale: Some(NodeLimits {
                    read_batch: IOS_TAILSCALE_READ_BATCH,
                    send_slots: IOS_TAILSCALE_SEND_SLOTS,
                    gc_percent: IOS_TAILSCALE_GC_PERCENT,
                    processors: IOS_TAILSCALE_PROCESSORS,
                }),
                memory: Some(MemoryBudget {
                    limit: IOS_MEMORY_LIMIT,
                    safety_margin: IOS_SAFETY_MARGIN,
                }),
                ..ResourceProfile::default()
            },
        }
    }
}

fn ios_mitm() -> Option<HostCeilings> {
    let upstream_windows = H2WindowLimit::new(IOS_MITM_STREAM_WINDOW, IOS_MITM_CONNECTION_WINDOW)?;
    Some(HostCeilings {
        limits: MitmLimits {
            max_body_size: IOS_MITM_BODY,
            body_buffer: IOS_MITM_BODIES,
            certificate_cache: IOS_MITM_CERTIFICATES,
            max_sessions: IOS_MITM_SESSIONS,
            script_concurrency: IOS_MITM_SCRIPTS,
            script_memory: IOS_MITM_SCRIPT_HEAP,
            capture_entries: IOS_MITM_CAPTURE_ENTRIES,
            capture_bytes: IOS_MITM_CAPTURE_BYTES,
            script_body: IOS_MITM_BODY,
        },
        store: IOS_MITM_STORE,
        module: concord_config::mitm::module::ModuleLimit::of(Platform::Ios),
        upstream_windows,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ios_h2_windows() -> Option<H2WindowLimit> {
        H2WindowLimit::new(IOS_STREAM_WINDOW.get(), IOS_CONNECTION_WINDOW.get())
    }

    #[test]
    fn the_ios_profile_limits_the_quic_windows() {
        assert_eq!(
            HostProfile::ios().resources.quic_windows,
            Some(QuicWindowLimit {
                stream: IOS_STREAM_WINDOW,
                connection: IOS_CONNECTION_WINDOW,
            })
        );
    }

    #[test]
    fn the_ios_profile_limits_the_h2_transport_windows() {
        let limit = ios_h2_windows();
        assert!(limit.is_some());
        assert_eq!(HostProfile::ios().resources.h2_windows, limit);
    }

    #[test]
    fn the_ios_profile_limits_what_a_reference_limits_and_leaves_the_rest_alone() {
        let ios = HostProfile::ios();
        let resources = &ios.resources;
        assert_eq!(resources.tcp_flows, Some(IOS_TCP_FLOWS));
        assert_eq!(resources.udp_flows, Some(IOS_UDP_FLOWS));
        assert_eq!(resources.pool_chunks, Some(IOS_POOL_CHUNKS));
        assert_eq!(resources.dns_cache_entries, Some(IOS_DNS_CACHE_ENTRIES));
        assert_eq!(
            resources.tcp_buffers,
            Some(TcpBufferCeilings {
                receive: IOS_TCP_RECEIVE_BUFFER,
                send: IOS_TCP_SEND_BUFFER,
            })
        );
        assert_eq!(
            resources.events,
            Some(EventCapacities {
                log: IOS_LOG_CAPACITY,
                dns: IOS_DNS_CAPACITY,
                events: EVENT_CAPACITY,
                connections: IOS_CONN_CAPACITY,
            })
        );
        assert!(resources.tailscale.is_some());
        assert!(resources.memory.is_some());
        assert_eq!(resources.mitm, ios_mitm());
        assert!(resources.mitm.is_some());
        assert_eq!(resources.mitm_memory(), Some(38 << 20));
        let mut smaller = resources.clone();
        smaller.memory.as_mut().unwrap().limit = NonZeroU64::new(30 << 20).unwrap();
        assert_eq!(smaller.mitm_memory(), Some(18 << 20));
        let leaves = ResourceProfile {
            tcp_flows: None,
            udp_flows: None,
            tcp_buffers: None,
            pool_chunks: None,
            dns_cache_entries: None,
            events: None,
            quic_windows: None,
            h2_windows: None,
            mitm: None,
            tailscale: None,
            memory: None,
            ..resources.clone()
        };
        assert_eq!(leaves, ResourceProfile::default());
        for host in [
            HostProfile::native(),
            HostProfile::android(),
            HostProfile::ohos(),
        ] {
            assert_eq!(host.resources, ResourceProfile::default());
        }
    }
}
