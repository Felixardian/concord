//! The node's own sockets, and what it learns with them of the network it is on.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use concord_common::Tasks;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::{Instant, timeout};
use ts_keys::NodePublicKey;
use ts_packet::PacketMut;

use super::netcheck::{self, Input, Netcheck, Output, Start};
use super::portmap::{Mapper, Wanted};
use super::socket::{Broken, Socket, Sockets};
use super::{relay, stun};
use crate::types::{EndpointKind, Env, LocalEndpoint, Mappers, RegionId, RelayMap, Transport};

/// After no socket could be opened, or the last ones broke at once.
const BIND_RETRY: Duration = Duration::from_secs(5);
const ECHO_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a mapped address is still told to peers after it was last seen
/// (`endpointTrackerLifetime`).
const MAPPED_LIFETIME: Duration = Duration::from_secs(5 * 60 + 10);
/// Of one address, the latest (`endpointTrackerMaxPerAddr`).
const MAPPED_PORTS: usize = 6;
/// Magicsock's `endpointsFreshEnoughDuration`.
const FRESH: Duration = Duration::from_secs(27);
/// What finished work reports; its task waits for room.
const RESULTS: usize = 1;

enum Done {
    Bound {
        round: u64,
        v4: io::Result<UdpSocket>,
        v6: io::Result<UdpSocket>,
    },
    Resolved(String, Vec<IpAddr>),
    Timed(RegionId, Option<(Duration, bool)>),
    Echoed(NodePublicKey, SocketAddr, Duration),
}

pub(super) enum Event {
    Echoed(NodePublicKey, SocketAddr, Duration),
    Checked(Checked),
    Mappers(Mappers),
}

/// What a finished check says, besides the endpoints.
pub(super) struct Checked {
    pub(super) udp: bool,
    pub(super) v6: bool,
    pub(super) mapping_varies: Option<bool>,
    pub(super) mappers: Mappers,
    /// By region and whether over IPv6.
    pub(super) latency: BTreeMap<(RegionId, bool), Duration>,
    pub(super) recent: BTreeMap<RegionId, Duration>,
    pub(super) nearest: Option<RegionId>,
    pub(super) endpoints: Vec<LocalEndpoint>,
}

enum State {
    Closed,
    /// The control server lets the node use relays alone.
    Barred,
    Binding,
    Bound(Instant),
    Failed(Instant),
}

pub(super) struct Direct {
    env: Arc<dyn Env>,
    tasks: Tasks,
    state: State,
    /// Of the binding under way or done last; an earlier one's sockets are not used.
    round: u64,
    /// Those of the last sockets, asked for again.
    ports: (u16, u16),
    sockets: Sockets,
    netcheck: Netcheck,
    /// While the node has a use for its sockets.
    mapper: Option<Mapper>,
    transport: Transport,
    port_mapped: Option<SocketAddr>,
    map: Arc<RelayMap>,
    next_check: Option<Instant>,
    last_check: Option<Instant>,
    full: bool,
    mapped: Vec<(SocketAddr, Instant)>,
    report: mpsc::Sender<Done>,
    done: mpsc::Receiver<Done>,
    /// What the check under way asked for; replaced with it, so nothing late gets into the next.
    measure: mpsc::Sender<Done>,
    measured: mpsc::Receiver<Done>,
    datagrams: Vec<(SocketAddr, PacketMut)>,
    events: Vec<Event>,
}

async fn bind(env: &dyn Env, v6: bool, port: u16) -> io::Result<UdpSocket> {
    if port != 0
        && let Ok(socket) = env.bind_udp(v6, port).await
    {
        return Ok(socket);
    }
    env.bind_udp(v6, 0).await
}

async fn changed(mapper: Option<&mut Mapper>) {
    match mapper {
        Some(mapper) => mapper.changed().await,
        None => std::future::pending().await,
    }
}

impl Direct {
    pub(super) fn new(env: Arc<dyn Env>, tasks: Tasks) -> Self {
        let (report, done) = mpsc::channel(RESULTS);
        let (measure, measured) = mpsc::channel(RESULTS);
        Self {
            env,
            tasks,
            state: State::Closed,
            round: 0,
            ports: (0, 0),
            sockets: Sockets::default(),
            netcheck: Netcheck::default(),
            mapper: None,
            transport: Transport::Any,
            port_mapped: None,
            map: Arc::default(),
            next_check: None,
            last_check: None,
            full: true,
            mapped: Vec::new(),
            report,
            done,
            measure,
            measured,
            datagrams: Vec::new(),
            events: Vec::new(),
        }
    }

    /// Whether `transport` replaced the sockets, and with them every direct path.
    pub(super) fn install(
        &mut self,
        map: Option<&Arc<RelayMap>>,
        transport: Transport,
        now: Instant,
    ) -> bool {
        let relay_only = |transport| transport == Transport::RelayOnly;
        let limited = relay_only(self.transport) != relay_only(transport);
        self.transport = transport;
        let Some(map) = map else {
            self.state = State::Closed;
            self.sockets = Sockets::default();
            self.netcheck = Netcheck::default();
            self.mapper = None;
            self.port_mapped = None;
            (self.measure, self.measured) = mpsc::channel(RESULTS);
            self.next_check = None;
            self.mapped.clear();
            return false;
        };
        let changed = self.map.regions != map.regions;
        self.map = map.clone();
        match self.state {
            State::Closed => self.bind(now),
            _ if limited => self.bind(now),
            State::Bound(_) | State::Barred if changed => {
                self.full = true;
                self.check(now);
            }
            _ => {}
        }
        limited
    }

    /// New sockets on the ports of the old ones, which may be bound to a network that is gone.
    pub(super) fn rebind(&mut self, now: Instant) {
        if !matches!(self.state, State::Closed) {
            self.bind(now);
        }
    }

    fn bind(&mut self, now: Instant) {
        let port = |socket: &Option<Socket>, last| socket.as_ref().map_or(last, Socket::port);
        self.ports = (
            port(&self.sockets.v4, self.ports.0),
            port(&self.sockets.v6, self.ports.1),
        );
        self.sockets = Sockets::default();
        self.full = true;
        if self.transport == Transport::RelayOnly {
            self.state = State::Barred;
            self.netcheck.abandon();
            (self.measure, self.measured) = mpsc::channel(RESULTS);
            self.mapped.clear();
            self.datagrams.clear();
            self.check(now);
            return;
        }
        self.state = State::Binding;
        self.next_check = None;
        self.round += 1;
        let (env, ports, round) = (self.env.clone(), self.ports, self.round);
        self.work(self.report.clone(), async move {
            let (v4, v6) = tokio::join!(bind(&*env, false, ports.0), bind(&*env, true, ports.1));
            Done::Bound { round, v4, v6 }
        });
    }

    /// Until nobody is left to be told.
    fn work(&self, to: mpsc::Sender<Done>, work: impl Future<Output = Done> + Send + 'static) {
        self.tasks.spawn(async move {
            tokio::select! {
                () = to.closed() => {}
                done = work => {
                    let _ = to.send(done).await;
                }
            }
        });
    }

    /// Asks again where the world sees this node; one more check follows one under way.
    pub(super) fn check(&mut self, now: Instant) {
        if matches!(self.state, State::Closed | State::Binding) {
            return;
        }
        self.next_check = None;
        let wanted = Wanted {
            port: self.sockets.v4.as_ref().map(Socket::port),
            transport: self.transport,
        };
        self.mapper
            .get_or_insert_with(|| Mapper::start(self.env.clone(), &self.tasks))
            .check(wanted);
        if self.map.regions.is_empty() {
            self.finish(netcheck::Report::default(), now);
            return;
        }
        let start = Start {
            map: self.map.clone(),
            v4: self.sockets.v4.is_some(),
            v6: self.sockets.v6.is_some(),
            full: std::mem::take(&mut self.full),
        };
        self.step(Input::Start(start), now);
    }

    /// Whether the endpoints last told are recent enough for a peer to call.
    pub(super) fn is_fresh(&self, now: Instant) -> bool {
        self.last_check
            .is_some_and(|at| now.saturating_duration_since(at) < FRESH)
    }

    pub(super) fn heard_relay(&mut self, region: RegionId, now: Instant) {
        self.step(Input::Heard(region), now);
    }

    /// `idle` is since the host last sent a packet or got one.
    pub(super) fn plan_next(&mut self, idle: Duration, has_peers: bool, now: Instant) {
        self.next_check = netcheck::next_run_in(idle, has_peers).map(|wait| now + wait);
    }

    fn step(&mut self, input: Input<'_>, now: Instant) {
        let mut out = Vec::new();
        self.netcheck.on(input, now, &mut out);
        for output in out {
            match output {
                Output::Resolve(host) => {
                    let env = self.env.clone();
                    self.work(self.measure.clone(), async move {
                        let found = env.lookup(&host).await;
                        Done::Resolved(host, found.unwrap_or_default())
                    });
                }
                Output::Send(tx, to) => {
                    let request = PacketMut::from(stun::binding_request(tx));
                    if let (_, Err(err)) = self.sockets.send(to, vec![request]) {
                        tracing::trace!("[Tailscale] STUN request: {err}");
                    }
                }
                Output::Https(id) => {
                    let Some(region) = self.map.regions.get(&id).cloned() else {
                        continue;
                    };
                    let env = self.env.clone();
                    self.work(self.measure.clone(), async move {
                        let took = relay::measure(&*env, &region).await;
                        Done::Timed(id, took.ok())
                    });
                }
                Output::Done(report) => {
                    (self.measure, self.measured) = mpsc::channel(RESULTS);
                    self.finish(report, now);
                }
            }
        }
    }

    fn finish(&mut self, report: netcheck::Report, now: Instant) {
        self.last_check = Some(now);
        let until = now + MAPPED_LIFETIME;
        self.mapped.retain(|(_, until)| *until > now);
        let seen: Vec<SocketAddr> = report
            .global_v4
            .iter()
            .chain(&report.global_v6)
            .copied()
            .collect();
        self.mapped.retain(|(addr, _)| !seen.contains(addr));
        let mapped = seen.into_iter().map(|addr| (addr, until));
        self.mapped.splice(0..0, mapped);
        let mut ports: HashMap<IpAddr, usize> = HashMap::new();
        self.mapped.retain(|(addr, _)| {
            let count = ports.entry(addr.ip()).or_default();
            *count += 1;
            *count <= MAPPED_PORTS
        });

        let port_map = self.mapper.as_ref().map(Mapper::state).unwrap_or_default();
        let is_open = self.sockets.v4.is_some();
        let port_mapped = port_map.mapped.filter(|(_, until)| is_open && *until > now);
        self.port_mapped = port_mapped.map(|(addr, _)| addr);
        let mut endpoints: Vec<LocalEndpoint> = Vec::new();
        endpoints.extend(self.port_mapped.map(|addr| LocalEndpoint {
            addr,
            kind: EndpointKind::PortMapped,
        }));
        for (addr, _) in &self.mapped {
            if self.port_mapped != Some(*addr) {
                endpoints.push(LocalEndpoint {
                    addr: *addr,
                    kind: EndpointKind::Stun,
                });
            }
        }
        for local in self.sockets.local_endpoints() {
            if endpoints.iter().all(|known| known.addr != local.addr) {
                endpoints.push(local);
            }
        }
        let family = |latency: BTreeMap<RegionId, Duration>, v6: bool| {
            latency.into_iter().map(move |(id, took)| ((id, v6), took))
        };
        self.events.push(Event::Checked(Checked {
            udp: report.udp,
            v6: report.v6,
            mapping_varies: report.mapping_varies,
            mappers: port_map.mappers,
            latency: family(report.v4_latency, false)
                .chain(family(report.v6_latency, true))
                .collect(),
            recent: report.recent,
            nearest: report.preferred,
            endpoints,
        }));
    }

    /// What peers are told of the router changes with a check alone.
    fn port_map_changed(&mut self, now: Instant) {
        let Some(state) = self.mapper.as_ref().map(Mapper::state) else {
            return;
        };
        self.events.push(Event::Mappers(state.mappers));
        if state.mapped.map(|(addr, _)| addr) != self.port_mapped {
            self.check(now);
        }
    }

    /// As [`Sockets::send`].
    pub(super) fn send(
        &mut self,
        to: SocketAddr,
        packets: Vec<PacketMut>,
    ) -> (usize, io::Result<()>) {
        self.sockets.send(to, packets)
    }

    pub(super) fn is_full(&self) -> bool {
        self.sockets.is_full()
    }

    pub(super) fn echo(&self, node: NodePublicKey, to: SocketAddr) {
        let (env, report) = (self.env.clone(), self.report.clone());
        self.tasks.spawn(async move {
            if let Ok(Ok(took)) = timeout(ECHO_TIMEOUT, env.ping(to.ip())).await {
                let _ = report.send(Done::Echoed(node, to, took)).await;
            }
        });
    }

    /// Returns when there is something to look at in [`Self::take`], or to send again. Cancel-safe.
    pub(super) async fn ready(&mut self) {
        if !self.events.is_empty() || !self.datagrams.is_empty() {
            return;
        }
        let done = tokio::select! {
            Some(done) = self.done.recv() => Ok(done),
            Some(done) = self.measured.recv() => Ok(done),
            () = changed(self.mapper.as_mut()) => return self.port_map_changed(Instant::now()),
            driven = self.sockets.drive(&mut self.datagrams) => match driven {
                Ok(()) => return,
                Err(broken) => Err(broken),
            },
        };
        let now = Instant::now();
        match done {
            Ok(done) => self.done(done, now),
            Err(Broken { v6, err }) => {
                tracing::debug!(v6, "[Tailscale] UDP socket: {err}");
                match self.state {
                    State::Bound(at) if now < at + BIND_RETRY => {
                        self.sockets = Sockets::default();
                        self.state = State::Failed(now + BIND_RETRY);
                    }
                    _ => self.bind(now),
                }
            }
        }
    }

    pub(super) fn take(
        &mut self,
        packets: &mut Vec<(SocketAddr, PacketMut)>,
        events: &mut Vec<Event>,
        now: Instant,
    ) {
        for (from, packet) in std::mem::take(&mut self.datagrams) {
            if stun::is_stun(packet.as_ref()) {
                if let Some((tx, mapped)) = stun::parse_response(packet.as_ref()) {
                    self.step(Input::Stun(tx, mapped), now);
                }
            } else {
                packets.push((
                    SocketAddr::new(from.ip().to_canonical(), from.port()),
                    packet,
                ));
            }
        }
        events.append(&mut self.events);
    }

    fn done(&mut self, done: Done, now: Instant) {
        match done {
            Done::Bound { round, v4, v6 } => {
                if round != self.round || !matches!(self.state, State::Binding) {
                    return;
                }
                if let (Err(v4), Err(v6)) = (&v4, &v6) {
                    tracing::debug!("[Tailscale] no UDP socket: {v4}; {v6}");
                    self.state = State::Failed(now + BIND_RETRY);
                    // Peers still reach this node by a relay, which it has to choose.
                    if !self.is_fresh(now) {
                        self.check(now);
                    }
                    return;
                }
                self.sockets = Sockets {
                    v4: v4.ok().map(Socket::new),
                    v6: v6.ok().map(Socket::new),
                };
                self.state = State::Bound(now);
                self.check(now);
            }
            Done::Resolved(host, addrs) => self.step(Input::Resolved(&host, &addrs), now),
            Done::Timed(id, took) => self.step(Input::Https(id, took), now),
            Done::Echoed(node, to, took) => self.events.push(Event::Echoed(node, to, took)),
        }
    }

    pub(super) fn deadline(&self) -> Option<Instant> {
        let retry = match self.state {
            State::Failed(at) => Some(at),
            _ => None,
        };
        [self.netcheck.deadline(), self.next_check, retry]
            .into_iter()
            .flatten()
            .min()
    }

    pub(super) fn tick(&mut self, now: Instant) {
        if matches!(self.state, State::Failed(at) if at <= now) {
            self.bind(now);
        }
        if self.next_check.is_some_and(|at| at <= now) {
            self.check(now);
        }
        if self.netcheck.deadline().is_some_and(|at| at <= now) {
            self.step(Input::Tick, now);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use futures_util::FutureExt as _;
    use tokio::sync::watch;
    use tokio_util::sync::CancellationToken;
    use tokio_util::task::TaskTracker;

    use super::super::portmap;
    use super::*;
    use crate::testing::TestEnv;
    use crate::types::{Region, RelayNode};

    /// The endpoints of the next check that ends.
    async fn endpoints(direct: &mut Direct) -> Vec<LocalEndpoint> {
        loop {
            let ready = timeout(Duration::from_secs(30), direct.ready()).await;
            ready.expect("a check that ends");
            let (mut packets, mut events) = (Vec::new(), Vec::new());
            direct.take(&mut packets, &mut events, Instant::now());
            for event in events {
                if let Event::Checked(checked) = event {
                    return checked.endpoints;
                }
            }
        }
    }

    #[tokio::test]
    async fn the_routers_mapping_is_the_first_endpoint_while_it_lasts() {
        let tasks = Tasks::current(TaskTracker::new(), CancellationToken::new());
        let mut direct = Direct::new(Arc::new(TestEnv::new()), tasks);
        let addr = "203.0.113.9:5000".parse().unwrap();
        let until = |secs| Some((addr, Instant::now() + Duration::from_secs(secs)));
        let mappers = Mappers::default();
        let mapped = until(3600);
        let (router, state) = watch::channel(portmap::State { mappers, mapped });
        let (wanted, asked) = watch::channel(Wanted::default());
        direct.mapper = Some(Mapper { wanted, state });
        direct.install(
            Some(&Arc::default()),
            Transport::WithoutUpnp,
            Instant::now(),
        );
        let expected = LocalEndpoint {
            addr,
            kind: EndpointKind::PortMapped,
        };
        assert_eq!(endpoints(&mut direct).await.first(), Some(&expected));
        let port = direct.sockets.v4.as_ref().map(Socket::port);
        assert_eq!(
            *asked.borrow(),
            Wanted {
                port,
                transport: Transport::WithoutUpnp
            }
        );

        // A new address is told at once, and so is the loss of one.
        let mapped = None;
        router.send_replace(portmap::State { mappers, mapped });
        assert!(!endpoints(&mut direct).await.contains(&expected));
        let mapped = until(3600);
        router.send_replace(portmap::State { mappers, mapped });
        assert_eq!(endpoints(&mut direct).await.first(), Some(&expected));

        let mapped = until(0);
        router.send_replace(portmap::State { mappers, mapped });
        direct.check(Instant::now());
        assert!(!endpoints(&mut direct).await.contains(&expected));
    }

    #[tokio::test]
    async fn a_node_kept_to_the_relays_sends_and_receives_nothing_itself() {
        let tasks = Tasks::current(TaskTracker::new(), CancellationToken::new());
        let env = Arc::new(TestEnv::new());
        let server = env.bind_udp(false, 0).await.unwrap();
        let to = server.local_addr().unwrap();
        let node = RelayNode {
            name: "1a".into(),
            host: "localhost".into(),
            cert_name: String::new(),
            v4: Some(Ipv4Addr::LOCALHOST),
            v6: Some(Ipv6Addr::UNSPECIFIED),
            stun_port: Some(to.port()),
            stun_only: false,
            port: 1,
        };
        let region = Region {
            code: String::new(),
            no_measure_no_home: false,
            score: 1.0,
            nodes: vec![node],
        };
        let mut map = RelayMap::default();
        map.regions.insert(1, region);
        let map = Arc::new(map);
        let mut direct = Direct::new(env, tasks);
        let mut buf = [0; 1500];
        let mut quiet = async |direct: &mut Direct| {
            assert_eq!(endpoints(direct).await, []);
            assert!(direct.sockets.v4.is_none() && direct.sockets.v6.is_none());
            assert!(direct.send(to, vec![PacketMut::from(&[1])]).1.is_err());
            let heard = server.try_recv_from(&mut buf);
            assert_eq!(heard.unwrap_err().kind(), io::ErrorKind::WouldBlock);
        };

        direct.install(Some(&map), Transport::RelayOnly, Instant::now());
        quiet(&mut direct).await;
        direct.rebind(Instant::now());
        quiet(&mut direct).await;

        assert!(direct.install(Some(&map), Transport::Any, Instant::now()));
        let probed = async {
            let mut buf = [0; 1500];
            loop {
                tokio::select! {
                    probe = server.recv_from(&mut buf) => return probe.unwrap(),
                    () = direct.ready() => direct.events.clear(),
                }
            }
        };
        timeout(Duration::from_secs(30), probed)
            .await
            .expect("a STUN probe");
        assert!(direct.install(Some(&map), Transport::RelayOnly, Instant::now()));
        while server.try_recv_from(&mut [0; 1500]).is_ok() {}
        quiet(&mut direct).await;
        direct.rebind(Instant::now());
        quiet(&mut direct).await;
    }

    #[tokio::test(start_paused = true)]
    async fn nothing_a_check_asked_for_is_taken_once_it_is_over() {
        let tasks = Tasks::current(TaskTracker::new(), CancellationToken::new());
        let mut direct = Direct::new(Arc::new(TestEnv::new()), tasks);
        let region = Region {
            code: String::new(),
            no_measure_no_home: false,
            score: 1.0,
            nodes: Vec::new(),
        };
        let mut map = RelayMap::default();
        map.regions.insert(1, region);
        let mut now = Instant::now();
        direct.install(Some(&Arc::new(map)), Transport::Any, now);
        while direct.last_check.is_none() {
            let asked = direct.measure.clone();
            now = direct.deadline().unwrap_or(now + Duration::from_secs(1));
            direct.ready().now_or_never();
            direct.tick(now);
            assert_eq!(asked.is_closed(), direct.last_check.is_some());
            tokio::task::yield_now().await;
        }
    }
}
