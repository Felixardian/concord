//! A mapping of the node's UDP port on the home router, over NAT-PMP, PCP or UPnP, as Go's
//! `net/portmapper` makes, renews and withdraws it.

mod pxp;
mod upnp;

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use concord_common::Tasks;
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::time::{Instant, timeout, timeout_at};

use self::pxp::{Nonce, Reply};
use self::upnp::{Gateway, Offer, Service};
use crate::types::{Env, Mappers, Transport};

/// The router is one hop away, or not there.
const ANSWER_TIMEOUT: Duration = Duration::from_millis(250);
/// How long a protocol that answered is taken to be there still.
const TRUSTED_FOR: Duration = Duration::from_secs(10 * 60);
const MAP_TIMEOUT: Duration = Duration::from_secs(5);
const WITHDRAW_TIMEOUT: Duration = Duration::from_secs(5);
/// Seconds, the RFCs' recommendation.
const LIFETIME: u32 = 7200;
const MAX_OFFERS: usize = 11;
const MAX_PACKET_BYTES: usize = 1500;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Wanted {
    /// The node's own, `None` where none is to be mapped.
    pub(super) port: Option<u16>,
    pub(super) transport: Transport,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct State {
    pub(super) mappers: Mappers,
    /// The external address, and until when the router keeps it.
    pub(super) mapped: Option<(SocketAddr, Instant)>,
}

/// Withdraws the mapping when dropped, in a task the node's stop waits for.
pub(super) struct Mapper {
    pub(super) wanted: watch::Sender<Wanted>,
    pub(super) state: watch::Receiver<State>,
}

impl Mapper {
    pub(super) fn start(env: Arc<dyn Env>, tasks: &Tasks) -> Self {
        let client = Client::new(env);
        let (wanted, asked) = watch::channel(Wanted::default());
        let state = client.told.subscribe();
        tasks.spawn_to_end(client.run(asked));
        Self { wanted, state }
    }

    /// Looks at the network again, and makes or renews the mapping if it is time.
    pub(super) fn check(&self, wanted: Wanted) {
        self.wanted.send_replace(wanted);
    }

    pub(super) fn state(&self) -> State {
        *self.state.borrow()
    }

    /// Cancel-safe.
    pub(super) async fn changed(&mut self) {
        if self.state.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// Another of these, and a mapping is of no more use.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Network {
    gateway: Ipv4Addr,
    own: Ipv4Addr,
    port: u16,
}

impl Network {
    fn router(self) -> SocketAddr {
        SocketAddr::new(self.gateway.into(), pxp::PORT)
    }
}

struct Mapping {
    network: Network,
    external: SocketAddr,
    renew_at: Instant,
    good_until: Instant,
    how: How,
}

enum How {
    Pmp {
        epoch: u32,
    },
    Pcp {
        epoch: u32,
        nonce: Nonce,
    },
    Upnp {
        services: Vec<Service>,
        used: Service,
    },
}

impl Mapping {
    fn new(network: Network, external: SocketAddr, lifetime: u32, how: How) -> Self {
        let (now, lifetime) = (Instant::now(), Duration::from_secs(lifetime.into()));
        Self {
            network,
            external,
            renew_at: now + lifetime / 2,
            good_until: now + lifetime,
            how,
        }
    }
}

struct Client {
    env: Arc<dyn Env>,
    told: watch::Sender<State>,
    network: Option<Network>,
    /// The external address by NAT-PMP. This and the next two are with the time of the answer.
    pmp: Option<(Ipv4Addr, Instant)>,
    pcp: Option<Instant>,
    upnp: Option<Instant>,
    offers: Vec<Offer>,
    mapping: Option<Mapping>,
}

fn is_trusted(answered: Option<Instant>) -> bool {
    answered.is_some_and(|at| at.elapsed() < TRUSTED_FOR)
}

impl Client {
    fn new(env: Arc<dyn Env>) -> Self {
        Self {
            env,
            told: watch::Sender::default(),
            network: None,
            pmp: None,
            pcp: None,
            upnp: None,
            offers: Vec::new(),
            mapping: None,
        }
    }

    async fn run(mut self, mut asked: watch::Receiver<Wanted>) {
        let mut owner = asked.clone();
        let relay_only = |last: &Wanted| last.transport == Transport::RelayOnly;
        while asked.changed().await.is_ok() {
            let wanted = *asked.borrow_and_update();
            let Some(network) = self.settle(wanted).await else {
                continue;
            };
            tokio::select! {
                biased;
                () = async { drop(owner.wait_for(relay_only).await) } => {}
                () = self.renew(network, wanted.transport == Transport::Any) => {}
            }
        }
        self.withdraw().await;
    }

    /// Not to be cut short: a router may keep for ever what is not withdrawn. That is also why a
    /// node kept to the relays holds on to its mapping, as Go's does.
    async fn settle(&mut self, wanted: Wanted) -> Option<Network> {
        if wanted.transport == Transport::RelayOnly {
            self.show(State::default());
            return None;
        }
        let network = wanted.port.and_then(|port| {
            let (gateway, own) = self.env.gateway()?;
            Some(Network { gateway, own, port })
        });
        if network != self.network {
            self.withdraw().await;
            self.forget();
            self.network = network;
        }
        if network.is_none() {
            self.tell(Mappers::default());
        }
        network
    }

    async fn renew(&mut self, network: Network, with_upnp: bool) {
        let mappers = match self.probe(network, with_upnp).await {
            Ok(mappers) => mappers,
            Err(err) => {
                tracing::debug!("[Tailscale] looking for port mapping: {err}");
                self.tell(Mappers::default());
                return;
            }
        };
        self.tell(mappers);
        let held = self.mapping.as_ref();
        if held.is_some_and(|held| Instant::now() < held.renew_at) {
            return;
        }
        let made = timeout(MAP_TIMEOUT, self.map(network, with_upnp)).await;
        match made.unwrap_or_else(|elapsed| Err(elapsed.into())) {
            Ok(Some(mapping)) => {
                self.mapping = Some(mapping);
                self.tell(mappers);
            }
            Ok(None) => {}
            Err(err) => tracing::debug!("[Tailscale] mapping a port: {err}"),
        }
    }

    fn tell(&self, mappers: Mappers) {
        let mapped = self.mapping.as_ref();
        let mapped = mapped.map(|mapping| (mapping.external, mapping.good_until));
        self.show(State { mappers, mapped });
    }

    fn show(&self, next: State) {
        self.told.send_if_modified(|last| {
            let changed = *last != next;
            *last = next;
            changed
        });
    }

    fn forget(&mut self) {
        (self.pmp, self.pcp, self.upnp) = (None, None, None);
        self.offers.clear();
    }

    async fn withdraw(&mut self) {
        let Some(mapping) = self.mapping.take() else {
            return;
        };
        let withdrawn = timeout(WITHDRAW_TIMEOUT, self.release(&mapping)).await;
        if let Err(err) = withdrawn.unwrap_or_else(|elapsed| Err(elapsed.into())) {
            tracing::debug!("[Tailscale] withdrawing the port mapping: {err}");
        }
    }

    async fn release(&self, mapping: &Mapping) -> io::Result<()> {
        let network = mapping.network;
        let request = match &mapping.how {
            How::Pmp { .. } => pxp::pmp_map(network.port, mapping.external.port(), 0),
            How::Pcp { nonce, .. } => {
                let any = match mapping.external {
                    SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
                    SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
                };
                pxp::pcp_map(network.own, network.port, any, 0, nonce)
            }
            How::Upnp { used, .. } => {
                let gateway = self.gateway(network);
                return gateway.withdraw(used, mapping.external.port()).await;
            }
        };
        let socket = self.env.bind_udp(false, 0).await?;
        socket.send_to(&request, network.router()).await?;
        Ok(())
    }

    fn gateway(&self, network: Network) -> Gateway<'_> {
        Gateway {
            env: &*self.env,
            address: network.gateway,
        }
    }

    /// Asks for what has not answered of late, and says which protocols are there.
    async fn probe(&mut self, network: Network, with_upnp: bool) -> io::Result<Mappers> {
        let trusted = |client: &Self| Mappers {
            pmp: is_trusted(client.pmp.map(|(_, at)| at)),
            pcp: is_trusted(client.pcp),
            upnp: is_trusted(client.upnp),
        };
        let known = trusted(self);
        let mut requests: Vec<(Vec<u8>, SocketAddr)> = Vec::new();
        if !known.pmp {
            requests.push((pxp::ASK_ADDRESS.into(), network.router()));
        }
        if !known.pcp {
            requests.push((pxp::pcp_announce(network.own), network.router()));
        }
        if !known.upnp && with_upnp {
            let group = SocketAddr::from((upnp::DISCOVERY_GROUP, upnp::DISCOVERY_PORT));
            let [all, gateways] = upnp::SEARCHES.map(Vec::from);
            // A firewall that saw the first lets the router's answer to the others in.
            requests.push((all.clone(), (network.gateway, upnp::DISCOVERY_PORT).into()));
            requests.push((all, group));
            requests.push((gateways, group));
        }
        if requests.is_empty() {
            return Ok(known);
        }
        let socket = self.env.bind_udp(false, 0).await?;
        for (request, to) in requests {
            if let Err(err) = socket.send_to(&request, to).await {
                tracing::trace!("[Tailscale] looking for port mapping at {to}: {err}");
            }
        }
        let mut offers = Vec::new();
        let until = Instant::now() + ANSWER_TIMEOUT;
        while let Some((packet, from)) = receive(&socket, until).await {
            if from == network.router() {
                self.answered(pxp::parse(&packet));
            } else if offers.len() < MAX_OFFERS {
                offers.extend(Offer::parse(&packet));
            }
        }
        if !offers.is_empty() {
            Offer::sort(&mut offers);
            self.offers = offers;
            self.upnp = Some(Instant::now());
        }
        Ok(trusted(self))
    }

    fn answered(&mut self, reply: Option<Reply>) {
        let now = Instant::now();
        // A router that started again since has lost its mappings.
        let restarted = |held: u32, epoch: u32| epoch != 0 && epoch < held;
        let how = self.mapping.as_ref().map(|mapping| &mapping.how);
        match reply {
            Some(Reply::PmpAddress {
                code: 0,
                epoch,
                address,
            }) => {
                if matches!(how, Some(How::Pmp { epoch: held }) if restarted(*held, epoch)) {
                    self.mapping = None;
                }
                self.pmp = (!address.is_unspecified()).then_some((address, now));
            }
            Some(Reply::PcpAnnounced { code, epoch }) => {
                if matches!(how, Some(How::Pcp { epoch: held, .. }) if restarted(*held, epoch)) {
                    self.mapping = None;
                }
                self.pcp = (code == 0).then_some(now);
            }
            _ => {}
        }
    }

    /// By UPnP only where neither of the others answers. `None`: there is nobody to ask.
    async fn map(&self, network: Network, with_upnp: bool) -> io::Result<Option<Mapping>> {
        let last = self.mapping.as_ref();
        let wanted = last.map_or(0, |last| last.external.port());
        let pmp = self.pmp.filter(|(_, at)| is_trusted(Some(*at)));
        let mapped = if let Some((address, _)) = pmp {
            self.map_by_pmp(network, address, wanted).await?
        } else if is_trusted(self.pcp) {
            self.map_by_pcp(network, wanted).await?
        } else {
            None
        };
        if mapped.is_some() || !with_upnp {
            return Ok(mapped);
        }
        self.map_by_upnp(network, wanted).await
    }

    async fn map_by_pmp(
        &self,
        network: Network,
        address: Ipv4Addr,
        wanted: u16,
    ) -> io::Result<Option<Mapping>> {
        let request = pxp::pmp_map(network.port, wanted, LIFETIME);
        let answer = self.ask(network, &request, |reply| match reply {
            Reply::PmpMapped {
                code,
                epoch,
                port,
                lifetime,
            } if code != 0 || port != 0 => Some((code, epoch, port, lifetime)),
            _ => None,
        });
        let Some((code, epoch, port, lifetime)) = answer.await? else {
            return Ok(None);
        };
        if code != 0 {
            return Err(refused("NAT-PMP", code));
        }
        let external = SocketAddr::new(address.into(), port);
        let how = How::Pmp { epoch };
        Ok(Some(Mapping::new(network, external, lifetime, how)))
    }

    async fn map_by_pcp(&self, network: Network, wanted: u16) -> io::Result<Option<Mapping>> {
        let own: Nonce = match self.mapping.as_ref().map(|last| &last.how) {
            Some(How::Pcp { nonce, .. }) => *nonce,
            _ => rand::random(),
        };
        let any = SocketAddr::from((Ipv4Addr::UNSPECIFIED, wanted));
        let request = pxp::pcp_map(network.own, network.port, any, LIFETIME, &own);
        let answer = self.ask(network, &request, |reply| match reply {
            Reply::PcpMapped {
                code,
                epoch,
                lifetime,
                nonce,
                external,
            } if nonce == own => Some((code, epoch, lifetime, external)),
            _ => None,
        });
        let Some((code, epoch, lifetime, external)) = answer.await? else {
            return Ok(None);
        };
        if code != 0 || external.port() == 0 || external.ip().is_unspecified() {
            return Err(refused("PCP", code.into()));
        }
        let how = How::Pcp { epoch, nonce: own };
        Ok(Some(Mapping::new(network, external, lifetime, how)))
    }

    /// `None` when no answer that `read` takes comes in time.
    async fn ask<T>(
        &self,
        network: Network,
        request: &[u8],
        read: impl Fn(Reply) -> Option<T>,
    ) -> io::Result<Option<T>> {
        let socket = self.env.bind_udp(false, 0).await?;
        socket.send_to(request, network.router()).await?;
        let until = Instant::now() + ANSWER_TIMEOUT;
        while let Some((packet, from)) = receive(&socket, until).await {
            if from == network.router()
                && let Some(answer) = pxp::parse(&packet).and_then(&read)
            {
                return Ok(Some(answer));
            }
        }
        Ok(None)
    }

    /// The device that holds the last mapping is asked first, so as to renew that one.
    async fn map_by_upnp(&self, network: Network, wanted: u16) -> io::Result<Option<Mapping>> {
        let gateway = self.gateway(network);
        let own = SocketAddr::new(network.own.into(), network.port);
        let last = self.mapping.as_ref().and_then(|last| match &last.how {
            How::Upnp { services, .. } => Some(services.clone()),
            _ => None,
        });
        let devices = last.map(Ok).into_iter().chain(self.offers.iter().map(Err));
        for device in devices {
            let made = async {
                let services = match device {
                    Ok(services) => services,
                    Err(offer) => gateway.services(offer).await?,
                };
                let mapped = gateway.map(&services, own, wanted, LIFETIME).await;
                mapped.map(|(external, used)| (external, How::Upnp { services, used }))
            };
            match made.await {
                // A lasting mapping is looked after like the others.
                Ok((external, how)) => {
                    return Ok(Some(Mapping::new(network, external, LIFETIME, how)));
                }
                Err(err) => tracing::debug!("[Tailscale] mapping a port by UPnP: {err}"),
            }
        }
        Ok(None)
    }
}

/// `None` at `until`, or from a socket that broke.
async fn receive(socket: &UdpSocket, until: Instant) -> Option<(Vec<u8>, SocketAddr)> {
    let mut packet = vec![0; MAX_PACKET_BYTES];
    loop {
        match timeout_at(until, socket.recv_from(&mut packet))
            .await
            .ok()?
        {
            Ok((len, from)) => {
                packet.truncate(len);
                return Some((packet, from));
            }
            Err(err) if concord_platform::is_lost_datagram(&err) => {}
            Err(_) => return None,
        }
    }
}

fn refused(protocol: &str, code: u16) -> io::Error {
    io::Error::other(format!("the router refused by {protocol} with code {code}"))
}

#[cfg(test)]
mod tests;
