use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use concord_common::{BoxStream, IpVersion, PacketSession};
use concord_platform::HomeDir;
use concord_tls::TrustStore;
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use ts_keys::{DiscoPublicKey, NodeKeyPair, NodePublicKey};

use crate::digest::Digest;
use crate::wire::Prefix;

/// The version announced to the control server and, through it, to peers. A Go peer uses its
/// post-quantum handshake with a node of 152 or later, and no session forms unless both do.
pub(crate) const CAPABILITY_VERSION: u16 = 130;

#[derive(Clone, Default, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    pub fn new(text: impl Into<String>) -> Self {
        Self(text.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.0.is_empty() { "unset" } else { "***" })
    }
}

#[derive(Clone)]
pub struct NodeConfig {
    pub hostname: String,
    pub auth_key: Secret,
    pub control_url: String,
    pub home: Arc<HomeDir>,
    pub state_dir: PathBuf,
    pub ephemeral: bool,
    pub accept_routes: bool,
    pub exit_node: String,
    pub exit_node_allow_lan_access: bool,
}

#[async_trait]
pub trait Env: Send + Sync + 'static {
    /// Control and relay servers. A name is resolved to `family`; the node's dialer-proxy, if
    /// any, gets it unresolved.
    async fn dial(&self, host: &str, port: u16, family: IpVersion) -> io::Result<BoxStream>;

    fn by_proxy(&self) -> bool;

    async fn bind_udp(&self, v6: bool, port: u16) -> io::Result<UdpSocket>;

    fn gateway(&self) -> Option<(Ipv4Addr, Ipv4Addr)>;

    /// From the device itself, whatever the node's dialer-proxy.
    async fn dial_gateway(&self, to: SocketAddr) -> io::Result<BoxStream>;

    async fn lookup(&self, host: &str) -> io::Result<Vec<IpAddr>>;

    async fn dial_tailnet(&self, to: SocketAddr) -> io::Result<BoxStream>;

    async fn udp_tailnet(&self) -> io::Result<Arc<dyn PacketSession>>;

    async fn ping(&self, to: IpAddr) -> io::Result<Duration>;

    /// What the certificates of control, relay and DNS servers are checked against.
    fn trust(&self) -> &Arc<TrustStore>;

    fn device_dns(&self) -> DeviceDns;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeviceDns {
    Servers(Vec<SocketAddr>),
    Lookup,
}

/// Grows when the node becomes another node (a logout, another account, a new node ID), never
/// for a new key of the same one. It tells two runs on the same addresses apart.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdentityEpoch(u64);

impl IdentityEpoch {
    #[must_use]
    pub(crate) fn next(self) -> Self {
        Self(self.0 + 1)
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
pub enum LoginPhase {
    #[default]
    Idle,
    Fetching,
    Ready(String),
    Failed(String),
}

impl fmt::Debug for LoginPhase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Idle => f.write_str("Idle"),
            Self::Fetching => f.write_str("Fetching"),
            Self::Ready(_) => f.write_str("Ready(***)"),
            Self::Failed(why) => f.debug_tuple("Failed").field(why).finish(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BackendState {
    #[default]
    Starting,
    NeedsLogin,
    NeedsApproval,
    Running,
}

#[derive(Clone, Debug, Default)]
pub struct NodeView {
    pub login: LoginPhase,
    pub digest: Arc<Digest>,
    pub addrs: Vec<IpAddr>,
    pub epoch: IdentityEpoch,
    pub complaint: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum NodeError {
    #[error(transparent)]
    Retry(#[from] io::Error),
    #[error("{0}")]
    NeedsLogin(String),
    #[error("{0}")]
    Fatal(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct NodeId(pub(crate) i64);

pub(crate) type RegionId = u16;

#[derive(Clone, Default)]
pub(crate) struct Install {
    pub(crate) version: u64,
    pub(crate) epoch: IdentityEpoch,
    pub(crate) map: Option<Arc<Netmap>>,
}

/// The last [`Install`] whose tables are in place, with the streams of an older identity sealed.
/// It does not wait for a stack to attach: the stack in turn waits for the view this releases.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Installed {
    pub(crate) version: u64,
}

pub(crate) struct Netmap {
    pub(crate) key: NodeKeyPair,
    pub(crate) own: Own,
    pub(crate) peers: Vec<Peer>,
    pub(crate) exit: Option<NodeId>,
    pub(crate) rules: Vec<Rule>,
    pub(crate) dns: Arc<DnsPlan>,
    pub(crate) withheld: Vec<String>,
    pub(crate) relays: Arc<RelayMap>,
    pub(crate) silent: bool,
    pub(crate) transport: Transport,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Transport {
    #[default]
    Any,
    WithoutUpnp,
    RelayOnly,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Own {
    pub(crate) addrs: Vec<IpAddr>,
    pub(crate) local: Vec<Prefix>,
}

#[derive(Clone, Debug)]
pub(crate) struct Peer {
    pub(crate) id: NodeId,
    pub(crate) stable_id: Arc<str>,
    pub(crate) key: NodePublicKey,
    pub(crate) disco: Option<DiscoPublicKey>,
    pub(crate) addrs: Vec<Prefix>,
    /// Its subnets and default routes as far as the profile accepts them.
    pub(crate) routes: Vec<Prefix>,
    pub(crate) endpoints: Vec<SocketAddr>,
    pub(crate) home_relay: Option<RegionId>,
    pub(crate) masquerade_v4: Option<Ipv4Addr>,
    pub(crate) masquerade_v6: Option<Ipv6Addr>,
    pub(crate) jailed: bool,
    pub(crate) wireguard_only: bool,
    pub(crate) owner: bool,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Rule {
    pub(crate) protocols: Vec<u8>,
    pub(crate) sources: Vec<Prefix>,
    pub(crate) targets: Vec<Target>,
}

#[derive(Clone, Debug)]
pub(crate) struct Target {
    pub(crate) net: Prefix,
    pub(crate) first: u16,
    pub(crate) last: u16,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct LocalReport {
    pub(crate) disco: Option<DiscoPublicKey>,
    pub(crate) endpoints: Vec<LocalEndpoint>,
    pub(crate) nearest_relay: Option<RegionId>,
    pub(crate) home_relay: Option<RegionId>,
    pub(crate) udp: Option<bool>,
    pub(crate) mapping_varies: Option<bool>,
    pub(crate) mappers: Mappers,
    /// By region and whether over IPv6. A change from here on alone wakes nobody.
    pub(crate) relay_latency: BTreeMap<(RegionId, bool), Duration>,
    pub(crate) recent_latency: BTreeMap<RegionId, Duration>,
    pub(crate) v6: bool,
}

impl LocalReport {
    pub(crate) fn is_measured(&self) -> bool {
        self.udp.is_some()
    }

    pub(crate) fn has_nearest(&self) -> bool {
        self.nearest_relay.is_some()
    }

    pub(crate) fn has_port_map(&self) -> bool {
        let mut endpoints = self.endpoints.iter();
        endpoints.any(|own| own.kind == EndpointKind::PortMapped)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Mappers {
    pub(crate) upnp: bool,
    pub(crate) pmp: bool,
    pub(crate) pcp: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LocalEndpoint {
    pub(crate) addr: SocketAddr,
    pub(crate) kind: EndpointKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum EndpointKind {
    Local = 1,
    Stun = 2,
    PortMapped = 3,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct RelayMap {
    pub(crate) regions: BTreeMap<RegionId, Region>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Region {
    pub(crate) code: String,
    pub(crate) no_measure_no_home: bool,
    pub(crate) score: f64,
    pub(crate) nodes: Vec<RelayNode>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct RelayNode {
    pub(crate) name: String,
    pub(crate) host: String,
    /// The name to verify, or `sha256-raw:` and the certificate's digest.
    pub(crate) cert_name: String,
    pub(crate) v4: Option<Ipv4Addr>,
    pub(crate) v6: Option<Ipv6Addr>,
    pub(crate) stun_port: Option<u16>,
    pub(crate) stun_only: bool,
    pub(crate) port: u16,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct DnsPlan {
    pub(crate) hosts: BTreeMap<String, Vec<IpAddr>>,
    /// The devices that also answer for every name below their own.
    pub(crate) subdomains: BTreeMap<String, Vec<IpAddr>>,
    pub(crate) routes: Vec<(String, Vec<Upstream>)>,
    pub(crate) search: Vec<String>,
}

/// A resolver, and how long the others have before it is asked too.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Upstream {
    pub(crate) resolver: Resolver,
    pub(crate) after: Duration,
}

impl From<Resolver> for Upstream {
    fn from(resolver: Resolver) -> Self {
        Self {
            resolver,
            after: Duration::ZERO,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Resolver {
    Plain(SocketAddr),
    Http { url: String, addrs: Vec<IpAddr> },
}

pub(crate) type Reply<T> = oneshot::Sender<Result<T, NodeError>>;

pub(crate) enum ControlCommand {
    Login(Reply<()>),
    Logout(Reply<()>),
}

pub(crate) enum WireCommand {
    Ping { to: IpAddr, reply: Reply<PingReply> },
    Traffic(Reply<Vec<Traffic>>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PingReply {
    pub latency: Duration,
    pub path: PingPath,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PingPath {
    Direct(SocketAddr),
    Relay(String),
}

/// Bytes on the wire of authenticated `WireGuard` messages, handshakes and keepalives included.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Traffic {
    pub id: String,
    pub rx: u64,
    pub tx: u64,
}
