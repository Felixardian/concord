use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt::Display;
use std::io;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use concord_common::intercept::{
    ConnInterceptor, FlowName, InterceptFlow, Offer, SERVER_NAME_WAIT, UpstreamDialer,
};
use concord_common::sync::lock;
use concord_common::{BoxStream, CoreEvent, EventSink, ScriptNotification, Undecrypted};
use concord_config::mitm::ScriptKind;
use concord_tls::{ClientConfig, TlsError, TrustStore};
use rustls::AlertDescription;
use tokio::time::{Instant, timeout, timeout_at};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

use crate::body_pool::BodyPool;
use crate::ca::Authority;
use crate::capture::CaptureStore;
use crate::clienthello::{
    Alpn, ClientHello, HelloError, Peeker, RECORD_TYPE_HANDSHAKE, peek_client_hello,
};
use crate::config::Config;
use crate::cron::LocalClock;
use crate::leave::{Authorization, Section};
use crate::limits::{
    HttpCeilings, JqGate, Limits, PRESSURE_NO_SCRIPTS, PRESSURE_RELAY, Pressure, ScriptPermit,
    ScriptPool,
};
use crate::regexes::RegexPool;
use crate::script::{Grant, OUT_OF_MEMORY, Script, ScriptHost, ScriptInvocation, ScriptResult};
use crate::session::{Scheme, Session, Unopened};
use crate::shortage::{self, Room, Shortage, Unrun};
use crate::target::{HTTP_PORT, HTTPS_PORT};
use crate::task::Tasks;

const FIRST_BYTE_WAIT: Duration = Duration::from_secs(5);
const HEAD_WAIT: Duration = Duration::from_secs(10);
pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
pub(crate) const ACCEPT_TIMEOUT: Duration = Duration::from_secs(15);
const QUIC_CACHE_SIZE: usize = 4096;
const HTTP_METHODS: [&[u8]; 8] = [
    b"GET ",
    b"POST ",
    b"PUT ",
    b"HEAD ",
    b"DELETE ",
    b"OPTIONS ",
    b"PATCH ",
    b"TRACE ",
];

pub(crate) const ALPN_HTTP1: &str = "http/1.1";
pub(crate) const ALPN_H2: &str = "h2";

/// What every engine of a process shares: the CA, the captures and the host's
/// services. It outlives the configs.
pub(crate) struct Shared {
    pub authority: Arc<Authority>,
    pub captures: Arc<CaptureStore>,
    pub pressure: Arc<Pressure>,
    pub regexes: RegexPool,
    pub dialer: Arc<dyn UpstreamDialer>,
    pub scripts: Arc<ScriptHost>,
    pub clock: Arc<dyn LocalClock>,
    pub events: Arc<dyn EventSink>,
    pub script_pool: ScriptPool,
    /// Cross-reload gate for dedicated `"mitm-jq"` OS threads: a timed-out thread keeps its permit
    /// until it exits, even after a reload tightens the limit.
    pub jq: JqGate,
    pub http: Option<HttpCeilings>,
    pub room: Arc<Room>,
    /// Cross-reload dynamic byte budget shared across winding-down and active engines.
    pub bodies: Arc<BodyPool>,
}

impl Shared {
    /// Runs already under way keep what they hold.
    pub(crate) fn apply_limits(&self, limits: &Limits) {
        self.authority.set_cache_size(limits.certificate_cache);
        self.captures.limit(
            limits.capture_entries,
            limits.capture_bytes,
            limits.max_body_size,
        );
        self.script_pool
            .configure(limits.script_memory as usize, limits.script_concurrency);
        self.jq.slots.set_limit(limits.script_concurrency);
        self.bodies
            .set_limit(usize::try_from(limits.body_buffer).unwrap_or(1));
    }
}

#[derive(Default)]
struct QuicCache {
    drops: HashMap<(IpAddr, u16), bool>,
}

impl QuicCache {
    fn get(&self, key: &(IpAddr, u16)) -> Option<bool> {
        self.drops.get(key).copied()
    }

    fn set(&mut self, key: (IpAddr, u16), drop: bool) {
        if self.drops.len() >= QUIC_CACHE_SIZE {
            self.drops.clear();
        }
        self.drops.insert(key, drop);
    }
}

pub(crate) struct Core {
    pub config: Config,
    /// What `config` lets decrypt.
    section: Section,
    pub shared: Arc<Shared>,
    /// Where this section's sessions, scripts and schedule run; the engine stops them.
    pub tasks: concord_common::Tasks,
    /// Cancelled once another section's engine takes over or MITM is turned off: each
    /// session finishes the requests it is serving and takes no new one.
    pub replaced: CancellationToken,
    sessions: AtomicUsize,
    quic: Mutex<QuicCache>,
    trust: Arc<TrustStore>,
    client_h2: OnceLock<Result<Arc<ClientConfig>, Arc<TlsError>>>,
    client_h1: OnceLock<Result<Arc<ClientConfig>, Arc<TlsError>>>,
    unverified_h2: OnceLock<Result<Arc<ClientConfig>, Arc<TlsError>>>,
    unverified_h1: OnceLock<Result<Arc<ClientConfig>, Arc<TlsError>>>,
}

pub(crate) struct SessionSlot {
    core: Arc<Core>,
}

impl Drop for SessionSlot {
    fn drop(&mut self) {
        self.core.sessions.fetch_sub(1, Ordering::Relaxed);
    }
}

pub(crate) fn host_of(flow: &InterceptFlow) -> String {
    match (flow.domain(), flow.dst_ip) {
        ("", Some(ip)) => ip.to_string(),
        (domain, _) => domain.to_string(),
    }
}

/// Formats `ip` into a stack buffer (RFC 4291 IPv6 text form is at most 45 bytes).
fn fmt_ip(ip: std::net::IpAddr, buf: &mut [u8; 45]) -> &str {
    use std::io::Write as _;
    let mut cur = io::Cursor::new(&mut buf[..]);
    let _ = write!(cur, "{ip}");
    let len = cur.position() as usize;
    std::str::from_utf8(&buf[..len]).unwrap_or_default()
}

fn looks_like_http(data: &[u8]) -> bool {
    HTTP_METHODS.iter().any(|method| data.starts_with(method))
}

fn may_become_http(data: &[u8]) -> bool {
    HTTP_METHODS.iter().any(|method| method.starts_with(data))
}

fn refused_certificate(err: &io::Error) -> bool {
    let Some(rustls::Error::AlertReceived(alert)) = err
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
    else {
        return false;
    };
    matches!(
        alert,
        AlertDescription::BadCertificate
            | AlertDescription::UnsupportedCertificate
            | AlertDescription::CertificateRevoked
            | AlertDescription::CertificateExpired
            | AlertDescription::CertificateUnknown
            | AlertDescription::UnknownCA
    )
}

impl Core {
    pub fn client_protocols(&self) -> &'static [&'static str] {
        if self.config.h2 {
            &[ALPN_H2, ALPN_HTTP1]
        } else {
            &[ALPN_HTTP1]
        }
    }

    /// The TLS client for a server, which checks its certificate unless the switch or the
    /// list of hosts it is skipped for says otherwise.
    pub fn client_config(
        &self,
        protocols: &[&str],
        host: &str,
        port: u16,
    ) -> io::Result<Arc<ClientConfig>> {
        let skip = self.config.skip_server_cert_verify
            || self.config.skip_verify_hosts.matches(host, port);
        let slot = match (protocols.contains(&ALPN_H2), skip) {
            (true, false) => &self.client_h2,
            (false, false) => &self.client_h1,
            (true, true) => &self.unverified_h2,
            (false, true) => &self.unverified_h1,
        };
        slot.get_or_init(|| {
            concord_tls::http_client_config(self.trust.clone(), skip, protocols).map_err(Arc::new)
        })
        .clone()
        .map_err(io::Error::other)
    }

    /// Fast check for whether TLS decryption currently has the leave, avoiding `Arc<Ca>` clone.
    fn has_authority(&self) -> bool {
        self.shared.authority.may_decrypt(&self.section)
    }

    /// The CA decrypted connections are signed with and the leave to use it, `None` while
    /// TLS is not to be decrypted.
    pub fn authority(&self) -> Option<Authorization> {
        self.shared.authority.authorize(&self.section)
    }

    /// Runs for every TCP connection, so it has to be cheap. Without TLS
    /// decryption only plain HTTP is offered, which never runs on 443.
    pub(crate) fn covers(&self, flow: &InterceptFlow) -> Result<bool, Undecrypted> {
        let left = |why: Option<Undecrypted>| why.map_or(Ok(false), Err);
        if !self.admits(flow) {
            return Ok(false);
        }
        if self.shared.pressure.level() >= PRESSURE_RELAY {
            return left(self.tell_listed(flow, Undecrypted::Pressure));
        }
        let hosts = &self.config.hosts;
        let port = flow.port;
        let domain = flow.domain();
        if port == HTTP_PORT && (self.config.plain_http || self.shared.dialer.reads_http(flow)) {
            return Ok(true);
        }
        if port == HTTPS_PORT && !self.has_authority() {
            return left(self.tell_listed(flow, Undecrypted::Untrusted));
        }
        if !domain.is_empty() {
            let listed = self.lists(flow);
            if !listed && port == HTTPS_PORT && flow.name.is_sniffed() {
                return left(self.tell_unlisted(flow, domain));
            }
            return Ok(listed);
        }
        let Some(ip) = flow.dst_ip else {
            return Ok(false);
        };
        if port == HTTPS_PORT && hosts.includes_any() {
            return Ok(true);
        }
        let mut buf = [0u8; 45];
        Ok(hosts.matches(fmt_ip(ip, &mut buf), port))
    }

    /// Neither a name of `flow` nor, where no server name is to come, its address is left out.
    fn admits(&self, flow: &InterceptFlow) -> bool {
        let excludes = |host: &str| self.config.hosts.excludes(host, flow.port);
        let excluded = match (&flow.name, flow.dst_ip) {
            (FlowName::Given(name), _) => excludes(name),
            (FlowName::Sniffed { name, dialed }, _) => {
                excludes(name) || dialed.as_deref().is_some_and(excludes)
            }
            (FlowName::Unnamed, Some(ip)) if flow.port != HTTPS_PORT => {
                excludes(fmt_ip(ip, &mut [0u8; 45]))
            }
            (FlowName::Unnamed, _) => false,
        };
        !excluded && !flow.is_own() && self.config.sources.allows(flow.meta.src.ip())
    }

    fn may_decrypt(&self) -> bool {
        self.shared.pressure.level() < PRESSURE_RELAY && self.has_authority()
    }

    /// Whether the server name its client sends could list a flow its own name does not.
    fn reads_server_name(&self, flow: &InterceptFlow) -> bool {
        flow.port == HTTPS_PORT
            && !flow.name.is_sniffed()
            && self.config.hosts.includes_port(HTTPS_PORT)
            && self.may_decrypt()
            && self.admits(flow)
    }

    /// By when the rest of the ClientHello is due, `None` for a connection to leave to the tunnel.
    fn asks_for_listed(&self, flow: &InterceptFlow, peeker: &Peeker) -> Option<Instant> {
        let listed = match peeker.buffered_hello().ok()? {
            Some(hello) => self
                .config
                .hosts
                .matches_sniffed(&hello.server_name, flow.port),
            None => true,
        };
        listed.then(|| Instant::now() + HEAD_WAIT)
    }

    /// `flow` and the server to decrypt it as, an error when that server is not listed.
    fn server_of(
        &self,
        flow: &InterceptFlow,
        sent: Cow<'_, str>,
    ) -> Result<(InterceptFlow, String), Option<Undecrypted>> {
        let named = !sent.is_empty();
        let server_name = if named {
            sent.into_owned()
        } else {
            host_of(flow)
        };
        let hosts = &self.config.hosts;
        if !hosts.matches_sniffed(&server_name, flow.port) {
            return Err(self.tell_unlisted(flow, &server_name));
        }
        let mut flow = flow.clone();
        if named && !self.lists(&flow) {
            if !flow.domain().is_empty() {
                tracing::debug!(
                    "[MITM] {} is listed as {server_name}, the server name its client sent",
                    flow.domain()
                );
            }
            flow.name.sniff(&server_name);
        }
        Ok((flow, server_name))
    }

    /// Whether the section decrypts the name `flow` is known by.
    fn lists(&self, flow: &InterceptFlow) -> bool {
        let (hosts, domain) = (&self.config.hosts, flow.domain());
        if domain.is_empty() {
            false
        } else if flow.name.is_sniffed() {
            hosts.matches_sniffed(domain, flow.port)
        } else {
            hosts.matches(domain, flow.port)
        }
    }

    fn tell_listed(&self, flow: &InterceptFlow, why: Undecrypted) -> Option<Undecrypted> {
        (self.config.decrypt_tls && self.lists(flow)).then(|| self.tell(why, flow.domain(), None))
    }

    fn tell_unlisted(&self, flow: &InterceptFlow, sent: &str) -> Option<Undecrypted> {
        let dialed = flow.name.dialed()?;
        let listed = self.config.hosts.matches(dialed, flow.port);
        listed.then(|| self.tell(Undecrypted::Unlisted, dialed, Some(&sent.escape_debug())))
    }

    fn tell(&self, why: Undecrypted, host: &str, error: Option<&dyn Display>) -> Undecrypted {
        self.shared.room.tell_undecrypted(why, host, error);
        why
    }

    pub fn drop_quic(&self, flow: &InterceptFlow) -> bool {
        if !self.config.auto_quic_block || !self.may_decrypt() || !self.admits(flow) {
            return false;
        }
        let (None, Some(ip)) = (flow.name.rule(), flow.dst_ip) else {
            return self.config.hosts.matches(flow.domain(), flow.port);
        };
        let key = (ip, flow.port);
        let cached = lock(&self.quic).get(&key);
        if let Some(drop) = cached {
            return drop;
        }
        let host = host_of(flow);
        let drop = self.config.hosts.matches(&host, flow.port);
        lock(&self.quic).set(key, drop);
        if drop {
            tracing::debug!(
                "[MITM] drop UDP to {host}:{}, its client falls back to TCP",
                flow.port
            );
        }
        drop
    }

    pub fn reads_quic_name(&self, flow: &InterceptFlow) -> bool {
        self.config.auto_quic_block && self.reads_server_name(flow)
    }

    #[cfg(test)]
    pub(crate) fn open_sessions(&self) -> usize {
        self.sessions.load(Ordering::Relaxed)
    }

    /// Tells why a connection opened besides `open` others is left to the tunnel, if it is.
    fn check_room(&self, open: usize, host: &str) -> Result<(), Undecrypted> {
        let limit = self.config.limits.max_sessions;
        let why = if self.shared.room.check() {
            Undecrypted::Pressure
        } else if limit > 0 && open >= limit {
            Undecrypted::Sessions
        } else {
            return Ok(());
        };
        Err(self.tell(why, host, None))
    }

    pub fn enter_session(self: &Arc<Self>, host: &str) -> Result<SessionSlot, Undecrypted> {
        let open = self.sessions.fetch_add(1, Ordering::Relaxed);
        let slot = SessionSlot { core: self.clone() };
        self.check_room(open, host).map(|()| slot)
    }

    pub(crate) fn check_script_pressure(&self, kind: ScriptKind) -> Result<(), Shortage> {
        match kind {
            // Skipping a routing script could bypass what it rejects.
            ScriptKind::Rule | ScriptKind::Dns => return Ok(()),
            ScriptKind::HttpRequest
            | ScriptKind::HttpResponse
            | ScriptKind::Cron
            | ScriptKind::Event
            | ScriptKind::Generic => {}
        }
        if self.shared.pressure.level() >= PRESSURE_NO_SCRIPTS {
            return Err(Shortage::Pressure);
        }
        Ok(())
    }

    pub async fn invoke(
        &self,
        script: &Script,
        mut invocation: ScriptInvocation,
    ) -> Result<(ScriptResult, Arc<ScriptPermit>), Unrun> {
        let deadline = Instant::now() + script.timeout;
        let Some(slot) = self.shared.script_pool.enter(script.timeout).await else {
            return Err(Unrun::Short(Shortage::Turn));
        };
        self.check_script_pressure(script.kind)
            .map_err(Unrun::Short)?;
        invocation.kind = script.kind;
        let has_body = invocation.body().is_some_and(|body| !body.is_empty());
        let left = self.shared.room.left();
        let Some(heap) = shortage::script_heap(left, has_body, slot.memory_limit()) else {
            return Err(Unrun::Short(Shortage::Memory));
        };
        invocation.name.clone_from(&script.name);
        invocation.path.clone_from(&script.path);
        invocation.argument.clone_from(&script.argument);
        invocation.body_mode = script.body_mode;
        invocation.full_header = script.full_header;
        invocation.max_body_size = self.config.limits.max_body_size;
        let slot = Arc::new(slot);
        let grant = Grant {
            slot: slot.clone(),
            memory: heap,
            bodies: self.shared.bodies.clone(),
            trust: self.trust.clone(),
        };
        let events = self.shared.events.clone();
        let (connection, exchange) = (invocation.connection, invocation.exchange);
        invocation.notify = Some(Arc::new(move |mut notice: ScriptNotification| {
            if events.enabled() {
                notice.connection = connection;
                notice.exchange = exchange;
                events.publish(CoreEvent::ScriptNotification(notice));
            }
        }));
        match timeout_at(deadline, script.program.run(invocation, grant)).await {
            Ok(Err(err)) if heap < slot.memory_limit() && err.0.starts_with(OUT_OF_MEMORY) => {
                Err(Unrun::Short(Shortage::Memory))
            }
            // The slot bounds what was returned until the caller has taken it.
            Ok(result) => Ok((result?, slot)),
            Err(_) => Err(Unrun::Short(Shortage::Time)),
        }
    }
}

/// The engine of one `mitm` section. The host keeps it while the section stays the same.
pub struct MitmEngine {
    pub(crate) core: Arc<Core>,
    pub(crate) tasks: Arc<Tasks>,
    /// Tells this engine's scripts from those of every engine before it.
    pub(crate) generation: u64,
}

impl MitmEngine {
    pub(crate) fn new(
        config: Config,
        shared: Arc<Shared>,
        trust: Arc<TrustStore>,
        tasks: concord_common::Tasks,
    ) -> MitmEngine {
        let core = Arc::new(Core {
            section: Section::of(config.decrypt_tls, &config.ca_fingerprint),
            config,
            shared,
            trust,
            tasks,
            replaced: CancellationToken::new(),
            sessions: AtomicUsize::new(0),
            quic: Mutex::default(),
            client_h2: OnceLock::new(),
            client_h1: OnceLock::new(),
            unverified_h2: OnceLock::new(),
            unverified_h1: OnceLock::new(),
        });
        static ENGINES: AtomicU64 = AtomicU64::new(0);
        MitmEngine {
            core,
            tasks: Arc::default(),
            generation: ENGINES.fetch_add(1, Ordering::Relaxed) + 1,
        }
    }

    /// Lets its sessions finish what they serve and close, as [Core::replaced] says.
    pub(crate) fn wind_down(&self) {
        self.core.replaced.cancel();
    }

    pub fn config(&self) -> &Config {
        &self.core.config
    }

    pub(crate) fn trusts(&self, store: &Arc<TrustStore>) -> bool {
        Arc::ptr_eq(&self.core.trust, store)
    }

    pub(crate) fn trust_store(&self) -> Arc<TrustStore> {
        self.core.trust.clone()
    }

    async fn offer_tls(
        &self,
        flow: &InterceptFlow,
        mut peeker: Peeker,
        deadline: Instant,
    ) -> Offer {
        let core = &self.core;
        if !core.has_authority() {
            return declined(peeker, core.tell_listed(flow, Undecrypted::Untrusted));
        }
        let protocols = core.client_protocols();
        let hello = match read_hello(&mut peeker, protocols, deadline).await {
            Ok(hello) => hello,
            Err(why) => {
                return declined(peeker, core.tell_listed(flow, why));
            }
        };
        let (flow, server_name) = match core.server_of(flow, hello.server_name) {
            Ok(server) => server,
            Err(why) => return declined(peeker, why),
        };
        if hello.alpn == Alpn::Unserved {
            let why = core.tell(Undecrypted::Protocol, &server_name, None);
            return declined(peeker, Some(why));
        }
        let open = core.sessions.load(Ordering::Relaxed);
        if let Err(why) = core.check_room(open, &server_name) {
            return declined(peeker, Some(why));
        }
        let session = Session::new(
            core.clone(),
            Scheme::Https,
            server_name.clone(),
            flow.clone(),
        );
        tokio::select! {
            biased;
            opened = session.connect() => if let Err(unopened) = opened {
                return self.unopened(&server_name, peeker, unopened);
            },
            () = peeker.closed() => {
                session.release();
                return Offer::Taken;
            }
        }
        // Taken only now, so that connections waiting for their servers keep no other out.
        let slot = match core.enter_session(&server_name) {
            Ok(slot) => slot,
            Err(why) => {
                session.release();
                return declined(peeker, Some(why));
            }
        };
        // Taken only now, so trust withdrawn while the hello and the upstream were awaited holds.
        let Some(authorized) = core.authority() else {
            let why = core.tell(Undecrypted::Untrusted, &server_name, None);
            session.release();
            return declined(peeker, Some(why));
        };
        let ca = &authorized.ca;
        let deadline = Instant::now() + ACCEPT_TIMEOUT;
        let handshake = async {
            let signing = ca.server_config_async(&server_name, protocols, &core.tasks);
            let config = match timeout_at(deadline, signing).await {
                Ok(Ok(config)) => config,
                Ok(Err(err)) => {
                    return Err(core.tell(Undecrypted::Unsigned, &server_name, Some(&err)));
                }
                Err(late) => {
                    return Err(core.tell(Undecrypted::Unsigned, &server_name, Some(&late)));
                }
            };
            let io = peeker.into_replay();
            let accepted = timeout_at(deadline, TlsAcceptor::from(config).accept(io)).await;
            Ok(accepted.unwrap_or_else(|late| Err(late.into())))
        };
        let handshake = authorized.revoked.run_until_cancelled(handshake).await;
        let Some(accepted) = authorized.admits(handshake) else {
            session.failed(core.tell(Undecrypted::Untrusted, &server_name, None));
            return Offer::Taken;
        };
        let accepted = match accepted {
            Ok(accepted) => accepted,
            Err(why) => {
                session.failed(why);
                return Offer::Taken;
            }
        };
        match accepted {
            Ok(tls) => {
                session.decrypted();
                let h2 = tls.get_ref().1.alpn_protocol() == Some(ALPN_H2.as_bytes());
                let retired = ca.retired().clone();
                return Offer::Serve(Box::pin(async move {
                    let _slot = slot;
                    session.serve_until_retired(tls, h2, &retired).await;
                }));
            }
            Err(err) if refused_certificate(&err) => {
                tracing::warn!(
                    "[MITM] {} refused the certificate for {server_name}: install the CA, or exclude the host if the app pins its certificate",
                    flow.meta.src
                );
                session.failed(Undecrypted::Refused);
            }
            Err(err) => {
                session.failed(core.tell(Undecrypted::Unfinished, &server_name, Some(&err)));
            }
        }
        Offer::Taken
    }

    /// A client whose server was never reached is closed, so that it connects again and is
    /// decrypted; relayed, it could stay undecrypted for as long as the server then answers it.
    fn unopened(&self, server_name: &str, peeker: Peeker, unopened: Unopened) -> Offer {
        let core = &self.core;
        let (why, err) = match unopened {
            Unopened::Rejected => return Offer::Taken,
            Unopened::Unreached(failure) => {
                core.tell(Undecrypted::Unreached, server_name, Some(&failure.error));
                if let Some(record) = failure.record {
                    core.shared.dialer.list_failed(record);
                }
                return Offer::Taken;
            }
            Unopened::Cut(err) => (Undecrypted::Cut, err),
            Unopened::Unaccepted(err) => (Undecrypted::Unaccepted, err),
        };
        declined(peeker, Some(core.tell(why, server_name, Some(&err))))
    }
}

enum Sniffed {
    /// A TLS record, whose ClientHello is due by the deadline.
    Tls(Instant),
    Http,
    Other(Option<Undecrypted>),
}

/// False for a failed read, which is left to whoever reads next.
async fn is_silent(peeker: &mut Peeker, listed: bool) -> bool {
    let first = async {
        if listed {
            peeker.fill(1).await
        } else {
            peeker.read_ahead().await
        }
    };
    let read = timeout(SERVER_NAME_WAIT, first).await;
    if peeker.buf.is_empty() {
        peeker.buf = Vec::new();
    }
    read.is_err()
}

/// What a connection's first bytes begin: a TLS record, an HTTP request, or neither.
async fn sniff(peeker: &mut Peeker) -> Sniffed {
    match timeout(FIRST_BYTE_WAIT, peeker.fill(1)).await {
        Ok(Ok(())) => {}
        Ok(Err(_)) => return Sniffed::Other(None),
        Err(_) => return Sniffed::Other(Some(Undecrypted::Silent)),
    }
    let deadline = Instant::now() + HEAD_WAIT;
    if peeker.buf.first() == Some(&RECORD_TYPE_HANDSHAKE) {
        return Sniffed::Tls(deadline);
    }
    let method = async {
        while !looks_like_http(&peeker.buf) {
            let more = peeker.buf.len() + 1;
            if !may_become_http(&peeker.buf) {
                return Sniffed::Other(Some(Undecrypted::Foreign));
            }
            if peeker.fill(more).await.is_err() {
                return Sniffed::Other(None);
            }
        }
        Sniffed::Http
    };
    timeout_at(deadline, method)
        .await
        .unwrap_or(Sniffed::Other(Some(Undecrypted::Silent)))
}

async fn read_hello(
    peeker: &mut Peeker,
    served: &[&str],
    deadline: Instant,
) -> Result<ClientHello<'static>, Undecrypted> {
    match timeout_at(deadline, peek_client_hello(peeker, served)).await {
        Ok(Ok(hello)) => Ok(hello),
        Ok(Err(HelloError::NotClientHello | HelloError::Io(_))) => Err(Undecrypted::Malformed),
        Err(_) => Err(Undecrypted::Silent),
    }
}

fn declined(peeker: Peeker, why: Option<Undecrypted>) -> Offer {
    let (stream, head) = peeker.into_parts();
    Offer::Declined { stream, head, why }
}

#[async_trait]
impl ConnInterceptor for MitmEngine {
    async fn offer(&self, flow: &InterceptFlow, stream: BoxStream, head: Vec<u8>) -> Offer {
        let core = &self.core;
        let (matched, why) = match core.covers(flow) {
            Ok(matched) => (matched, None),
            Err(why) => (false, Some(why)),
        };
        if !matched && !core.reads_server_name(flow) {
            let head = head.into();
            return Offer::Declined { stream, head, why };
        }
        let mut peeker = Peeker::new(stream, head);
        if flow.port == HTTPS_PORT && is_silent(&mut peeker, matched).await {
            let (stream, _) = peeker.into_parts();
            return Offer::Silent { stream };
        }
        if !matched {
            return match core.asks_for_listed(flow, &peeker) {
                Some(deadline) => self.offer_tls(flow, peeker, deadline).await,
                None => declined(peeker, None),
            };
        }
        match sniff(&mut peeker).await {
            Sniffed::Tls(deadline) => return self.offer_tls(flow, peeker, deadline).await,
            Sniffed::Other(why) => {
                let why = why.and_then(|why| core.tell_listed(flow, why));
                return declined(peeker, why);
            }
            Sniffed::Http => {}
        }
        let slot = match core.enter_session(&host_of(flow)) {
            Ok(slot) => slot,
            Err(why) => return declined(peeker, Some(why)),
        };
        let session = Session::new(core.clone(), Scheme::Http, host_of(flow), flow.clone());
        let io = peeker.into_replay();
        Offer::Serve(Box::pin(async move {
            let _slot = slot;
            session.serve(io, false).await;
        }))
    }

    fn server_spoke_first(&self, flow: &InterceptFlow) -> Option<Undecrypted> {
        let core = &self.core;
        let why = core.tell(Undecrypted::ServerFirst, &host_of(flow), None);
        core.lists(flow).then_some(why)
    }

    fn drop_quic(&self, flow: &InterceptFlow) -> bool {
        self.core.drop_quic(flow)
    }

    fn reads_quic_name(&self, flow: &InterceptFlow) -> bool {
        self.core.reads_quic_name(flow)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncWriteExt;

    use super::*;

    #[test]
    fn http_methods_are_told_by_their_first_bytes() {
        assert!(looks_like_http(b"GET / HTTP/1.1"));
        assert!(looks_like_http(b"OPTIONS *"));
        assert!(!looks_like_http(b"SSH-2.0-OpenSSH_9.9\r\n"));
        assert!(!looks_like_http(b"GE"));
    }

    fn peeker() -> (tokio::io::DuplexStream, Peeker) {
        let (far, near) = tokio::io::duplex(1 << 16);
        (far, Peeker::new(Box::new(near), Vec::new()))
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_first_byte_and_a_slow_hello_are_still_read() {
        let wire = crate::engine_tests::hello("slow.example.test", &["http/1.1"]);
        let (mut far, mut peeker) = peeker();
        let writer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(4900)).await;
            far.write_all(wire.get(..1).unwrap()).await.unwrap();
            tokio::time::sleep(Duration::from_secs(9)).await;
            far.write_all(wire.get(1..).unwrap()).await.unwrap();
            far
        });
        let Sniffed::Tls(deadline) = sniff(&mut peeker).await else {
            panic!("the first byte was not read");
        };
        let hello = read_hello(&mut peeker, &[ALPN_HTTP1], deadline).await;
        assert_eq!(hello.unwrap().server_name, "slow.example.test");
        drop(writer.await.unwrap());
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_client_is_given_up_on_after_five_seconds() {
        let (_far, mut peeker) = peeker();
        let started = Instant::now();
        assert!(matches!(sniff(&mut peeker).await, Sniffed::Other(_)));
        assert_eq!(started.elapsed(), Duration::from_secs(5));
    }

    #[tokio::test(start_paused = true)]
    async fn bytes_no_request_starts_with_are_relayed_at_once() {
        for wire in [&b"\x00\x01"[..], b"GEX"] {
            let (mut far, mut peeker) = peeker();
            far.write_all(wire).await.unwrap();
            let started = Instant::now();
            assert!(matches!(sniff(&mut peeker).await, Sniffed::Other(_)));
            assert_eq!(started.elapsed(), Duration::ZERO, "{wire:?}");
        }
        let (mut far, mut peeker) = peeker();
        far.write_all(b"GET").await.unwrap();
        let started = Instant::now();
        assert!(matches!(sniff(&mut peeker).await, Sniffed::Other(_)));
        assert_eq!(
            started.elapsed(),
            Duration::from_secs(10),
            "a method still arriving"
        );
    }

    #[test]
    fn the_quic_cache_stays_bounded() {
        let mut cache = QuicCache::default();
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        assert_eq!(cache.get(&(ip, 443)), None);
        cache.set((ip, 443), true);
        assert_eq!(cache.get(&(ip, 443)), Some(true));
        for port in 0..(QUIC_CACHE_SIZE as u16 + 10) {
            cache.set((ip, port), false);
        }
        assert!(cache.drops.len() <= QUIC_CACHE_SIZE);
    }
}
