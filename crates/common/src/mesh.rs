//! What a network the device joined takes for itself. The tunnel, the resolver and the dialers
//! ask through `MeshClaims` before any mode or rule; the engine injects the network.

use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::{fmt, io};

/// The built-in policy that sends traffic out through the tailnet.
pub const TAILSCALE: &str = "TAILSCALE";

pub const SERVICE_V4: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 100);
pub const SERVICE_V6: Ipv6Addr = Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0x53);

/// `IsTailscaleIP` of `net/tsaddr`: the CGNAT range less the one ChromeOS uses, or its ULA.
pub fn assigned_by_tailscale(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            matches!(ip.octets(), [100, 64..=127, ..])
                && !matches!(ip.octets(), [100, 115, 92..=93, _])
        }
        IpAddr::V6(ip) => matches!(ip.segments(), [0xfd7a, 0x115c, 0xa1e0, ..]),
    }
}

/// A name as the network tells names apart: ASCII case and a trailing dot do not count.
pub fn name_key(host: &str) -> Cow<'_, str> {
    let host = host.trim_end_matches('.');
    if host.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(host.to_ascii_lowercase())
    } else {
        Cow::Borrowed(host)
    }
}

pub fn same_name(a: &str, b: &str) -> bool {
    name_key(a) == name_key(b)
}

/// The network turning away what routing gave it, carried inside the `io::Error` the dial fails
/// with. The flow ends there: routed again, a name the network gave up would be asked of
/// whoever answers names outside it.
#[derive(Debug)]
pub struct Refused(String);

impl Refused {
    pub fn error(kind: io::ErrorKind, why: impl Into<String>) -> io::Error {
        io::Error::new(kind, Refused(why.into()))
    }

    pub fn is(err: &io::Error) -> bool {
        err.get_ref().is_some_and(|inner| inner.is::<Refused>())
    }
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Refused {}

#[cfg(feature = "io")]
pub use claims::{
    MeshClaims, NameClaim, NameClaimOutcome, Placed, ask_completed, policy_for, resolve_name_claim,
};
#[cfg(feature = "io")]
pub use control::{
    CONTROL_TIMEOUT, MeshControl, MeshLogin, MeshLoginBy, MeshPath, MeshPeer, MeshPing, MeshState,
    MeshStatus,
};

/// A file a network keeps what it remembers in. The engine gives one that reads and replaces
/// it inside the home directory, under that directory's checks. One network writes it, from
/// one task at a time.
pub trait StateFile: Send + Sync {
    fn read(&self) -> std::io::Result<Option<Vec<u8>>>;

    /// Puts `content` in place of the file whole: a reader sees the old content or the new,
    /// and a failure leaves the old.
    fn replace(&self, content: &[u8]) -> std::io::Result<()>;

    fn remove(&self) -> std::io::Result<()>;
}

#[cfg(feature = "io")]
mod claims {
    use std::io;
    use std::net::IpAddr;
    use std::sync::Arc;

    use async_trait::async_trait;

    use crate::{Address, LookupIps};

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum NameClaim {
        No,
        Yes,
        /// The name was the network's when it was last up, and the network has not said yet
        /// what it holds now.
        Unsettled,
        /// The name was held by the predecessor during a slot handover (`Guarded`); if withdrawn
        /// when the successor confirms, the in-flight request that waited on it must fail rather
        /// than leaking to profile DNS or fallback rules, while subsequent requests see `No`.
        Guarded,
    }

    #[derive(Clone, Debug)]
    pub struct Placed {
        pub ips: LookupIps,
        pub outside: bool,
    }

    #[async_trait]
    pub trait MeshClaims: Send + Sync {
        fn name(&self, host: &str) -> NameClaim;

        fn addr(&self, ip: IpAddr) -> Option<Arc<str>>;

        /// The accepted subnet route that holds `ip`, not a peer's own address.
        fn subnet(&self, ip: IpAddr) -> Option<Arc<str>>;

        /// Whether the network routes subnets, which a name outside it may resolve into.
        fn has_subnets(&self) -> bool;

        /// Whether the network is sure `ip` is not its own; any doubt is a no.
        fn outside(&self, ip: IpAddr) -> bool {
            let _ = ip;
            false
        }

        /// Asks the network for `host`; `None` when it was not asked, which the dial then does.
        async fn place(
            &self,
            host: &str,
            deadline: tokio::time::Instant,
        ) -> Option<io::Result<Placed>> {
            let _ = (host, deadline);
            None
        }

        /// The names a single label stands for in the network, in the order its resolver
        /// tries them; none for any other name. `answer` takes each as it is written.
        fn completions(&self, host: &str) -> Vec<String> {
            let _ = host;
            Vec::new()
        }

        async fn answer(&self, host: &str, query: &[u8]) -> io::Result<Vec<u8>>;

        /// Returns once the network has said what it holds, however long that takes.
        async fn settled(&self);
    }

    /// Asks as each of `completions` until `found` accepts an answer, else keeps the last. A
    /// name with completions is never asked bare, as in sing-box's `exchangeWithSearchDomains`.
    pub async fn ask_completed<T, E, F>(
        host: &str,
        completions: Vec<String>,
        found: impl Fn(&T) -> bool,
        ask: impl Fn(String) -> F,
    ) -> Result<T, E>
    where
        F: Future<Output = Result<T, E>>,
    {
        let mut names = completions.into_iter();
        let mut answer = ask(names.next().unwrap_or_else(|| host.to_string())).await;
        for name in names {
            if matches!(&answer, Ok(answer) if found(answer)) {
                break;
            }
            answer = ask(name).await;
        }
        answer
    }

    /// Settled outcome of waiting on a tailnet name claim up to a deadline.
    /// Both DNS and routing share this single decision so `Guarded -> No` withdrawal always
    /// returns `Withdrawn`, while each caller maps `TimedOut` per its own policy.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum NameClaimOutcome {
        Claimed,
        NotMine,
        Withdrawn,
        TimedOut,
    }

    pub async fn resolve_name_claim(
        mesh: &dyn MeshClaims,
        host: &str,
        timeout: std::time::Duration,
    ) -> NameClaimOutcome {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut waited_guarded = false;
        loop {
            match mesh.name(host) {
                NameClaim::Yes => return NameClaimOutcome::Claimed,
                NameClaim::No if waited_guarded => return NameClaimOutcome::Withdrawn,
                NameClaim::No => return NameClaimOutcome::NotMine,
                claim @ (NameClaim::Unsettled | NameClaim::Guarded) => {
                    waited_guarded |= claim == NameClaim::Guarded;
                    let timed_out = tokio::select! {
                        biased;
                        () = tokio::time::sleep_until(deadline) => true,
                        () = mesh.settled() => tokio::time::Instant::now() >= deadline,
                    };
                    if timed_out {
                        return NameClaimOutcome::TimedOut;
                    }
                }
            }
        }
    }

    /// The policy that carries `peer` when `mesh` holds it.
    pub fn policy_for(mesh: Option<&dyn MeshClaims>, peer: &Address) -> Option<&'static str> {
        let mesh = mesh?;
        let held = match peer {
            Address::Socket(addr) => mesh.addr(addr.ip()).is_some(),
            Address::Domain(host, _) => mesh.name(host) == NameClaim::Yes,
        };
        held.then_some(super::TAILSCALE)
    }
}

#[cfg(feature = "io")]
mod control {
    use std::net::IpAddr;
    use std::time::Duration;
    use std::{fmt, io};

    use async_trait::async_trait;
    use tokio::sync::watch;

    /// Upper bound on a single runtime control call (`logout`, `ping`, `traffic`).
    pub const CONTROL_TIMEOUT: Duration = Duration::from_secs(30);

    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub enum MeshState {
        #[default]
        Starting,
        /// The user has to log in; `MeshStatus::login` says where that stands.
        NeedsLogin,
        /// Logged in, and waiting for the network's admin to let the device in.
        NeedsApproval,
        Running,
        Stopped,
        /// The network could not be started; `MeshStatus::error` says why.
        Failed,
    }

    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct MeshPeer {
        pub id: String,
        pub name: String,
        pub dns_name: String,
        pub addrs: Vec<IpAddr>,
        pub os: String,
        pub online: bool,
        pub exit_option: bool,
        /// Unix milliseconds, zero when unknown.
        pub last_seen: i64,
        /// Unix milliseconds, zero when the key does not expire.
        pub key_expiry: i64,
        pub routes: Vec<String>,
        pub rx: u64,
        pub tx: u64,
    }

    /// What the user signs in with.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub enum MeshLoginBy {
        #[default]
        Link,
        /// The configured auth key, even one a logout set aside.
        AuthKey,
    }

    /// Where a login stands.
    #[derive(Clone, Default, PartialEq, Eq)]
    pub enum MeshLogin {
        #[default]
        Idle,
        Fetching,
        /// The link the user has to open.
        Ready(String),
        /// Why. A bad key, a refusal or a browser login ends one by `AuthKey`; all else is retried.
        Failed(String),
    }

    impl fmt::Debug for MeshLogin {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::Idle => f.write_str("Idle"),
                Self::Fetching => f.write_str("Fetching"),
                Self::Ready(_) => f.write_str("Ready(***)"),
                Self::Failed(why) => f.debug_tuple("Failed").field(why).finish(),
            }
        }
    }

    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct MeshStatus {
        pub state: MeshState,
        pub login: MeshLogin,
        pub error: String,
        pub network: String,
        pub own: Option<MeshPeer>,
        pub exit_node: String,
        pub peers: Vec<MeshPeer>,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum MeshPath {
        Direct(String),
        Relay(String),
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct MeshPing {
        pub latency: Duration,
        pub path: MeshPath,
    }

    /// The host's view of a joined network and the runtime controls on it.
    #[async_trait]
    pub trait MeshControl: Send + Sync {
        /// Carries the traffic sampled so far and asks for a new sample, which a later call returns.
        async fn status(&self) -> MeshStatus;

        /// Bumps whenever `status` may have changed (excluding live traffic counters).
        fn changes(&self) -> watch::Receiver<u64>;

        async fn logout(&self) -> io::Result<()>;

        /// Starts a login anew; its link or its failure arrives through `status`. `Unsupported`
        /// for a network that has no interactive login.
        async fn login(&self, _by: MeshLoginBy) -> io::Result<()> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "this network has no interactive login",
            ))
        }

        async fn ping(&self, peer: IpAddr, deadline: tokio::time::Instant) -> io::Result<MeshPing>;
    }
}

/// The ports of this device's loopback that peers of the joined network may reach at the same
/// number of the device's own address on that network.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InboundPorts {
    pub tcp: std::collections::BTreeSet<u16>,
    pub udp: std::collections::BTreeSet<u16>,
}

impl InboundPorts {
    pub fn is_empty(&self) -> bool {
        self.tcp.is_empty() && self.udp.is_empty()
    }
}

/// Where a node serves its PeerAPI, which no port table may take over.
pub const PEERAPI_PORT: u16 = 1;

#[cfg(all(test, feature = "io"))]
mod tests {
    use super::*;

    #[test]
    fn a_printed_login_does_not_show_its_link() {
        let status = MeshStatus {
            login: MeshLogin::Ready("https://login.test/secret".into()),
            ..MeshStatus::default()
        };
        let printed = format!("{status:?}");
        assert!(printed.contains("Ready(***)"), "{printed}");
        assert!(!printed.contains("login.test"), "{printed}");
    }
}
