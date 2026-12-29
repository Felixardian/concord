use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, RwLock};

use concord_common::serve::InboundCx;
pub(crate) use concord_common::serve::{HANDSHAKE_TIMEOUT, Peer};
use concord_common::sync;
use concord_common::{
    Address, Answer, BoxStream, FlowHandler, FlowKey, FlowMeta, IcmpAnswer, InboundInfo,
    InboundKind, Network, Special, UdpAssoc, UdpFlow, UdpPayload, UdpReply,
};
use concord_platform::Platform;
use tokio_util::sync::CancellationToken;

use crate::listener::{Service, Settings};
use crate::socks_udp::AssocGate;
use crate::spec::{Asks, Authenticated, Authenticator, CredentialPolicy, Policy};

pub type TlsFuture = Pin<Box<dyn Future<Output = io::Result<BoxStream>> + Send>>;

/// Client TLS handshake used by the HTTP forward proxy for `https://` requests
/// and `https://` / `wss://` upgrades.
pub trait TlsDialer: Send + Sync + 'static {
    fn connect(&self, stream: BoxStream, server_name: String) -> TlsFuture;
}

/// The policy, flow handler and optional client TLS dialer a reload gives its ports as one
/// unit.
pub(crate) struct Snapshot {
    pub(crate) handler: Arc<dyn FlowHandler>,
    pub(crate) policy: Arc<Policy>,
    pub(crate) tls: Option<Arc<dyn TlsDialer>>,
}

#[derive(Clone, Default, PartialEq)]
pub(crate) struct Terms {
    pub(crate) settings: Settings,
    pub(crate) authentication: std::collections::HashMap<String, String>,
}

/// The clients a port let in under the same terms, which a reload that leaves those as they are
/// keeps. `until` ends them once the terms change or a reload drops the port; those of a port
/// that only stopped listening stay until the next start compares its terms.
#[derive(Default)]
pub(crate) struct Admission {
    terms: Terms,
    pub(crate) until: CancellationToken,
}

impl Admission {
    pub(crate) fn new(terms: &Terms, until: CancellationToken) -> Arc<Self> {
        Arc::new(Admission {
            terms: terms.clone(),
            until,
        })
    }
}

pub(crate) struct Admitted {
    pub(crate) handler: Arc<dyn FlowHandler>,
    pub(crate) until: CancellationToken,
}

impl FlowHandler for Admitted {
    fn handle_tcp(&self, meta: FlowMeta, stream: BoxStream) {
        self.handler
            .handle_tcp_scoped(meta, stream, self.until.clone());
    }

    fn handle_tcp_scoped(&self, meta: FlowMeta, stream: BoxStream, scope: CancellationToken) {
        self.handler.handle_tcp_scoped(meta, stream, scope);
    }

    fn handle_tcp_answering(
        &self,
        meta: FlowMeta,
        stream: BoxStream,
        answer: Box<dyn Answer>,
        scope: CancellationToken,
    ) {
        self.handler
            .handle_tcp_answering(meta, stream, answer, scope);
    }

    fn handle_udp(&self, flow: UdpFlow<'_>, payload: UdpPayload<'_>, reply: &Arc<dyn UdpReply>) {
        self.handler.handle_udp(flow, payload, reply);
    }

    fn handle_icmp(&self, dst: IpAddr, message: &[u8], answer: IcmpAnswer) -> bool {
        self.handler.handle_icmp(dst, message, answer)
    }

    fn udp_round(&self, round: &mut dyn FnMut()) {
        self.handler.udp_round(round);
    }

    fn open_udp_assoc(&self) -> Option<Arc<dyn UdpAssoc>> {
        self.handler.open_udp_assoc()
    }

    fn handle_tcp_fixed(&self, meta: FlowMeta, stream: BoxStream, scope: CancellationToken) {
        self.handler.handle_tcp_fixed(meta, stream, scope);
    }

    fn open_udp_assoc_fixed(&self) -> Option<Arc<dyn UdpAssoc>> {
        self.handler.open_udp_assoc_fixed()
    }
}

/// One listener's view: its inbound name (`in-name`), its `rule` and `proxy`, and the
/// reload snapshot pinned when its [`Live`] generation was published.
pub(crate) struct ListenCtx {
    pub(crate) snapshot: Arc<Snapshot>,
    pub(crate) admission: Arc<Admission>,
    pub(crate) name: Arc<str>,
    pub(crate) special: Option<Arc<Special>>,
    pub(crate) shown: Option<SocketAddr>,
}

#[derive(Clone, Copy)]
pub(crate) enum LanCheck {
    Bypass,
    Global,
}

impl LanCheck {
    pub(crate) fn allows(self, policy: &Policy, ip: IpAddr) -> bool {
        matches!(self, Self::Bypass) || policy.admits(ip)
    }

    pub(crate) fn enforces_policy_auth(self, policy: &Policy, ip: IpAddr) -> bool {
        matches!(self, Self::Global) && policy.authenticator(ip).is_some()
    }
}

pub(crate) enum Auth {
    /// `authentication`, `skip-auth-prefixes`, the LAN lists and the host credential.
    Global,
    Open,
    Own(Authenticator),
    ByApp(Arc<dyn Platform>),
}

impl Auth {
    pub(crate) fn lan_check(&self) -> LanCheck {
        match self {
            Self::Global => LanCheck::Global,
            Self::Open | Self::Own(_) | Self::ByApp(_) => LanCheck::Bypass,
        }
    }

    pub(crate) fn credentials<'a>(
        &'a self,
        policy: &'a Policy,
        ip: IpAddr,
    ) -> CredentialPolicy<'a> {
        let (auth, host) = match self {
            Auth::Global => (policy.authenticator(ip), policy.host(ip)),
            Auth::Open => (None, None),
            Auth::Own(own) => (Some(own), None),
            Auth::ByApp(_) => (None, policy.host(ip)),
        };
        CredentialPolicy::from_parts(auth, host)
    }

    pub(crate) async fn serves(&self, peer: &Peer) -> bool {
        let flow = FlowKey {
            network: Network::Tcp,
            src: peer.src,
            dst: peer.local,
        };
        match self {
            Self::ByApp(platform) => platform.find_owner(&flow).await.is_some(),
            Self::Global | Self::Open | Self::Own(_) => true,
        }
    }
}

/// The logins a client of one listener is checked against, read from the port it came in on
/// each time it is asked: none once a reload has retired the port.
#[derive(Clone, Copy)]
pub(crate) struct Credentials<'a> {
    pub(crate) port: &'a Slot,
    pub(crate) ip: IpAddr,
}

impl Asks for Credentials<'_> {
    fn requires(self) -> bool {
        self.port
            .admitting()
            .is_none_or(|live| live.credentials(self.ip).requires())
    }

    fn authenticate(self, credentials: Option<(&[u8], &[u8])>) -> Option<Authenticated> {
        let live = self.port.admitting()?;
        live.credentials(self.ip).authenticate(credentials)
    }
}

/// What one port serves now; a reload that keeps the port swaps it whole.
pub(crate) struct Live {
    pub(crate) tcp: Arc<ListenCtx>,
    /// mihomo names the UDP of a global mixed port `DEFAULT-SOCKS` and that of a redirect
    /// port `DEFAULT-TPROXY`.
    pub(crate) udp: Arc<ListenCtx>,
    pub(crate) auth: Auth,
    pub(crate) service: Arc<Service>,
    pub(crate) mark: u32,
    pub(crate) assoc_gate: AssocGate,
    pub(crate) cx: Arc<InboundCx>,
}

impl Live {
    /// The logins this endpoint checks a client from `ip` against.
    pub(crate) fn credentials(&self, ip: IpAddr) -> CredentialPolicy<'_> {
        self.auth.credentials(&self.tcp.snapshot.policy, ip)
    }
}

/// What a port serves, until `retired` is cancelled as a reload drops it.
pub(crate) struct Slot {
    live: RwLock<Arc<Live>>,
    retired: CancellationToken,
}

impl Slot {
    pub(crate) fn new(live: Arc<Live>, retired: CancellationToken) -> Self {
        Slot {
            live: RwLock::new(live),
            retired,
        }
    }

    pub(crate) fn load(&self) -> Arc<Live> {
        sync::read(&self.live).clone()
    }

    /// What the port serves, read whole before its lifetime is checked: none once it is
    /// retired, so a client is never let in by one reload's endpoint and another's policy.
    pub(crate) fn admitting(&self) -> Option<Arc<Live>> {
        let live = self.load();
        (!self.retired.is_cancelled()).then_some(live)
    }

    /// The admission in force, unless `terms` are others or its clients were ended.
    pub(crate) fn admission(&self, terms: &Terms) -> Option<Arc<Admission>> {
        let current = &self.load().tcp.admission;
        (current.terms == *terms && !current.until.is_cancelled()).then(|| current.clone())
    }

    pub(crate) fn cut_off(&self) {
        self.load().tcp.admission.until.cancel();
    }

    pub(crate) fn retire(&self) {
        self.retired.cancel();
    }

    /// Cuts off the clients an admission `live` does not keep let in, with `live` in force first
    /// so that none comes in under the old one after.
    pub(crate) fn store(&self, live: Arc<Live>) {
        let admission = live.tcp.admission.clone();
        let old = std::mem::replace(&mut *sync::write(&self.live), live);
        if !Arc::ptr_eq(&old.tcp.admission, &admission) {
            old.tcp.admission.until.cancel();
        }
    }
}

/// Who a proxy client proved to be: the user it named, or the host itself, which names none.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Client {
    pub(crate) user: Option<Arc<str>>,
    pub(crate) host: bool,
}

impl Default for Client {
    fn default() -> Self {
        Self::ANONYMOUS
    }
}

impl Client {
    pub(crate) const ANONYMOUS: Self = Client {
        user: None,
        host: false,
    };

    pub(crate) fn host() -> Self {
        Client {
            user: None,
            host: true,
        }
    }
}

impl ListenCtx {
    pub(crate) fn tcp_meta(
        &self,
        kind: InboundKind,
        peer: &Peer,
        dst: Address,
        client: Client,
    ) -> FlowMeta {
        FlowMeta {
            dscp: 0,
            network: Network::Tcp,
            inbound: self.inbound_for(kind, Some(peer.local), &client),
            src: peer.src,
            dst,
        }
    }

    pub(crate) fn inbound_for(
        &self,
        kind: InboundKind,
        local: Option<SocketAddr>,
        client: &Client,
    ) -> InboundInfo {
        let mut inbound = self.inbound(kind, local, client.user.clone());
        inbound.host = client.host;
        inbound
    }

    pub(crate) fn inbound(
        &self,
        kind: InboundKind,
        local: Option<SocketAddr>,
        user: Option<Arc<str>>,
    ) -> InboundInfo {
        InboundInfo {
            kind,
            name: self.name.clone(),
            addr: self.shown.or(local),
            arrived: self.shown.and(local),
            user,
            host: false,
            user_agent: None,
            special: self.special.clone(),
            tcp_carried: false,
        }
    }

    pub(crate) fn hand_off(&self, meta: FlowMeta, stream: BoxStream) {
        let scope = self.admission.until.clone();
        self.snapshot.handler.handle_tcp_scoped(meta, stream, scope);
    }

    pub(crate) fn hand_off_answering(
        &self,
        meta: FlowMeta,
        stream: BoxStream,
        answer: Box<dyn Answer>,
    ) {
        let scope = self.admission.until.clone();
        self.snapshot
            .handler
            .handle_tcp_answering(meta, stream, answer, scope);
    }

    pub(crate) fn tls(&self) -> Option<&Arc<dyn TlsDialer>> {
        self.snapshot.tls.as_ref()
    }
}

pub(crate) fn user_of(user: &str) -> Option<Arc<str>> {
    (!user.is_empty()).then(|| Arc::from(user))
}

#[cfg(test)]
impl Client {
    pub(crate) fn named(user: &str) -> Self {
        Client {
            user: user_of(user),
            host: false,
        }
    }
}

#[cfg(test)]
mod fixtures {
    use std::sync::Arc;

    use concord_common::{BoxStream, FlowHandler, FlowMeta, UdpFlow, UdpPayload, UdpReply};

    use super::Snapshot;
    use crate::spec::Policy;

    /// A handler that drops every flow, for a fixture that serves none.
    struct Unset;

    impl FlowHandler for Unset {
        fn handle_tcp(&self, _meta: FlowMeta, _stream: BoxStream) {}

        fn handle_udp(
            &self,
            _flow: UdpFlow<'_>,
            _payload: UdpPayload<'_>,
            _reply: &Arc<dyn UdpReply>,
        ) {
        }
    }

    impl Snapshot {
        pub(crate) fn unset() -> Arc<Snapshot> {
            Arc::new(Snapshot {
                handler: Arc::new(Unset),
                policy: Arc::new(Policy::from_spec(&crate::ListenSpec::default())),
                tls: None,
            })
        }
    }
}
