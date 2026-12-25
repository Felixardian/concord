use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use arc_swap::ArcSwap;
use concord_common::{DialCx, DialEnv, PacketSession, SockOpts, Tasks};
use gotatun::device::{Device, DeviceBuilder, Peer};
use gotatun::x25519::{PublicKey, StaticSecret};
use tokio::sync::Mutex;
use tokio::time::{Instant, sleep};
use tokio_util::sync::CancellationToken;

use super::amnezia::Amnezia;
use super::config::{PeerConfig, WgConfig};
use super::transport::{Breaker, Carrier, Reserved, WireFactory};
use crate::node::{Egress, resolve_server};
use crate::stack::net::{StackTunnel, TunnelNet};
use crate::stack::{Stack, StackConfig, StackDriver, StackRecv, StackSend};

const IDLE_TICK: Duration = Duration::from_secs(90);

type WgDevice = Device<(WireFactory, StackSend, StackRecv)>;

pub(super) struct Tunnel {
    net: TunnelNet,
    device: Option<WgDevice>,
    driver: StackDriver,
    tasks: Tasks,
    dropped: CancellationToken,
    reserved: Arc<Reserved>,
    amnezia: Option<Arc<Amnezia>>,
    broken: Arc<Breaker>,
    endpoints: Mutex<Endpoints>,
    epoch: AtomicU64,
    reach: Reach,
}

/// Where the carrier a tunnel was built on can send, for as long as the tunnel lasts.
enum Reach {
    /// A session, which takes the endpoints that are carried.
    Session,
    /// The device's sockets, one for each address family an endpoint had.
    Sockets { v4: bool, v6: bool },
}

impl Reach {
    fn of(carrier: &Carrier, endpoints: &[SocketAddr]) -> Reach {
        match carrier {
            Carrier::Session(_) => Reach::Session,
            Carrier::Sockets(_) => Reach::Sockets {
                v4: endpoints.iter().any(SocketAddr::is_ipv4),
                v6: endpoints.iter().any(SocketAddr::is_ipv6),
            },
        }
    }

    fn takes(&self, endpoint: SocketAddr, carried: bool) -> bool {
        match *self {
            Reach::Session => carried,
            Reach::Sockets { v4, v6 } => {
                !carried
                    && match endpoint {
                        SocketAddr::V4(_) => v4,
                        SocketAddr::V6(_) => v6,
                    }
            }
        }
    }
}

struct Endpoints {
    resolved: Vec<SocketAddr>,
    checked: Instant,
}

/// Stops gotatun before the stack channels close; dropping the device closes both halves and ends
/// the driver without gotatun observing EOF.
impl Drop for Tunnel {
    fn drop(&mut self) {
        self.dropped.cancel();
        if let Some(device) = self.device.take() {
            self.tasks.spawn_to_end(device.stop());
        }
    }
}

fn bind_families(
    env: &DialEnv,
    egress: &Egress,
    endpoints: &[SocketAddr],
) -> io::Result<Vec<Arc<tokio::net::UdpSocket>>> {
    let opts = SockOpts {
        tunnel_udp_buffers: true,
        ..egress.sock_opts(env)
    };
    let mut sockets = Vec::new();
    for want_v4 in [true, false] {
        if let Some(endpoint) = endpoints.iter().find(|e| e.is_ipv4() == want_v4) {
            sockets.push(Arc::new(env.sockets.bind_udp(endpoint.ip(), &opts)?));
        }
    }
    Ok(sockets)
}

fn peer_of(config: &PeerConfig, endpoint: SocketAddr, keepalive: Option<u16>) -> Peer {
    let mut peer = Peer::new(PublicKey::from(config.public_key))
        .with_endpoint(endpoint)
        .with_allowed_ips(config.allowed_ips.iter().copied());
    peer.preshared_key = config.preshared_key;
    peer.keepalive = keepalive;
    peer
}

fn reserved_map(config: &WgConfig, resolved: &[SocketAddr]) -> HashMap<SocketAddr, [u8; 3]> {
    config
        .peers
        .iter()
        .zip(resolved)
        .filter(|(peer, _)| peer.reserved != [0; 3])
        .map(|(peer, endpoint)| (*endpoint, peer.reserved))
        .collect()
}

impl StackTunnel for Tunnel {
    fn net(&self) -> &TunnelNet {
        &self.net
    }

    fn usable(&self) -> bool {
        !self.broken.tripped() && !self.driver.is_finished()
    }
}

impl Tunnel {
    /// The one session that carries every peer, or none when the device's sockets do. A
    /// tunnel has one carrier, so peers that need different ones cannot share it: with a
    /// `dialer-proxy` all go through it, and without one either every endpoint is the joined
    /// network's or none is.
    async fn session(
        cx: &DialCx<'_>,
        egress: &Egress,
        endpoints: &[SocketAddr],
    ) -> io::Result<Option<Arc<dyn PacketSession>>> {
        let Some(first) = endpoints.first() else {
            return Ok(None);
        };
        let carried = |endpoint: &SocketAddr| egress.is_carried(cx, *endpoint);
        if endpoints
            .iter()
            .any(|other| carried(other) != carried(first))
        {
            return Err(io::Error::other(
                "wireguard peers inside and outside the joined network cannot share a tunnel",
            ));
        }
        egress.carrier(cx, *first).await
    }

    pub(super) async fn build(
        cx: &DialCx<'_>,
        egress: &Egress,
        config: &WgConfig,
        tasks: &Tasks,
    ) -> io::Result<Arc<Tunnel>> {
        let mut resolved = Vec::with_capacity(config.peers.len());
        for peer in &config.peers {
            resolved.push(resolve_server(cx, &peer.address(), egress.version()).await?);
        }
        let carrier = match Self::session(cx, egress, &resolved).await? {
            Some(session) => Carrier::Session(session),
            None => Carrier::Sockets(bind_families(cx.env, egress, &resolved)?),
        };
        let reach = Reach::of(&carrier, &resolved);
        let reserved = Arc::new(ArcSwap::from_pointee(reserved_map(config, &resolved)));
        let amnezia = config.amnezia.as_ref().map(|settings| {
            let own = PublicKey::from(&StaticSecret::from(config.private_key));
            let publics: Vec<[u8; 32]> = config.peers.iter().map(|peer| peer.public_key).collect();
            let amnezia = Arc::new(Amnezia::new(settings.clone(), own.as_bytes(), &publics));
            for (index, endpoint) in resolved.iter().enumerate() {
                amnezia.add_endpoint(index, *endpoint);
            }
            amnezia
        });
        let stack = Stack::start_within(
            &StackConfig {
                addrs: config.addrs.iter().map(|net| net.ip()).collect(),
                mtu: config.mtu,
                gso: false,
            },
            config.tcp_buffers,
            tasks,
        );
        let broken = Arc::new(Breaker::new(stack.driver.clone()));
        let factory = WireFactory::new(
            carrier,
            reserved.clone(),
            amnezia.clone(),
            broken.clone(),
            config.mtu,
        );
        let peers = config
            .peers
            .iter()
            .zip(&resolved)
            .map(|(peer, endpoint)| peer_of(peer, *endpoint, config.keepalive));
        let device = DeviceBuilder::new()
            .with_udp(factory)
            .with_ip_pair(stack.send, stack.recv)
            .with_private_key(StaticSecret::from(config.private_key))
            .with_peers(peers)
            .build()
            .await
            .map_err(|err| io::Error::other(format!("wireguard device: {err}")))?;
        let tunnel = Arc::new(Tunnel {
            net: TunnelNet::new(
                stack.stack,
                &config.remote_dns,
                egress.version(),
                config.congestion,
            ),
            device: Some(device),
            driver: stack.driver,
            tasks: tasks.clone(),
            dropped: tasks.child_token(),
            reserved,
            amnezia,
            broken,
            endpoints: Mutex::new(Endpoints {
                resolved,
                checked: Instant::now(),
            }),
            epoch: AtomicU64::new(0),
            reach,
        });
        Ok(tunnel)
    }

    #[cfg(test)]
    pub(super) fn abort_driver(&self) {
        self.driver.stop();
    }

    pub(super) fn touch(&self) -> u64 {
        self.epoch.fetch_add(1, Ordering::Relaxed) + 1
    }

    pub(super) async fn refresh_endpoints(
        &self,
        cx: &DialCx<'_>,
        egress: &Egress,
        config: &WgConfig,
    ) {
        let Some(interval) = config.refresh else {
            return;
        };
        let Some(device) = &self.device else { return };
        // Held to the end, as mihomo does: flows that come meanwhile use the addresses there are.
        let Ok(mut endpoints) = self.endpoints.try_lock() else {
            return;
        };
        if endpoints.checked.elapsed() < interval {
            return;
        }
        let mut done = true;
        for (index, peer) in config.peers.iter().enumerate() {
            let Ok(fresh) = resolve_server(cx, &peer.address(), egress.version()).await else {
                tracing::warn!("wireguard could not refresh the address of {}", peer.server);
                done = false;
                continue;
            };
            if !self.reach.takes(fresh, egress.is_carried(cx, fresh)) {
                tracing::warn!(
                    "wireguard keeps the address of {}: the tunnel was not built on what reaches {fresh}",
                    peer.server
                );
                continue;
            }
            if endpoints.resolved.get(index) == Some(&fresh) {
                continue;
            }
            let key = PublicKey::from(peer.public_key);
            if peer.reserved != [0; 3] {
                let mut map = (**self.reserved.load()).clone();
                map.insert(fresh, peer.reserved);
                self.reserved.store(Arc::new(map));
            }
            if let Some(amnezia) = &self.amnezia {
                amnezia.add_endpoint(index, fresh);
            }
            let moved = device
                .write(async |device| {
                    device
                        .modify_peer(&key, |peer| peer.set_endpoint(Some(fresh)))
                        .await
                })
                .await;
            if !matches!(moved, Ok(true)) {
                tracing::warn!(
                    "wireguard could not move {} to {fresh}: {moved:?}",
                    peer.server
                );
                done = false;
                continue;
            }
            if let Some(known) = endpoints.resolved.get_mut(index) {
                *known = fresh;
            }
        }
        if done {
            endpoints.checked = Instant::now();
        }
    }
}

/// Tears the tunnel down after it has carried no flow for two ticks, so an idle node costs nothing.
pub(super) fn watch_idle<F>(tunnel: &Arc<Tunnel>, retire: F)
where
    F: Fn(&Arc<Tunnel>) + Send + 'static,
{
    let weak: Weak<Tunnel> = Arc::downgrade(tunnel);
    let dropped = tunnel.dropped.clone();
    let watch = async move {
        let mut seen = 0;
        let mut quiet = false;
        loop {
            sleep(IDLE_TICK).await;
            let Some(tunnel) = weak.upgrade() else { return };
            let epoch = tunnel.epoch.load(Ordering::Relaxed);
            if !tunnel.usable() {
                retire(&tunnel);
                return;
            }
            let idle = tunnel.net.stack.active() == 0 && epoch == seen;
            if idle && quiet {
                retire(&tunnel);
                return;
            }
            quiet = idle;
            seen = epoch;
        }
    };
    tunnel.tasks.spawn(async move {
        let _ = dropped.run_until_cancelled_owned(watch).await;
    });
}

#[cfg(test)]
mod tests {
    use concord_common::Initiator;
    use concord_common::sync::lock;
    use concord_config::proxy::CommonOpts;

    use super::*;
    use crate::testing::{Nodes, joined_env};

    #[tokio::test]
    async fn peers_share_one_carrier_or_the_tunnel_is_refused() {
        let nodes = Arc::new(Nodes::default());
        let env = joined_env(nodes.clone());
        let cx = DialCx::new(&env, Initiator::Other, None);
        let egress = Egress::new("wg", &CommonOpts::default());
        let addr = |text: &str| -> SocketAddr { text.parse().unwrap() };
        let (inside, also_inside) = (addr("100.64.0.2:51820"), addr("100.64.0.3:51820"));
        let outside = addr("192.0.2.1:51820");

        let plain = Tunnel::session(&cx, &egress, &[outside, outside]).await;
        assert!(plain.is_ok_and(|session| session.is_none()));
        for mixed in [[outside, inside], [inside, outside]] {
            let Err(err) = Tunnel::session(&cx, &egress, &mixed).await else {
                panic!("peers that need different carriers shared a tunnel");
            };
            assert!(err.to_string().contains("cannot share a tunnel"), "{err}");
        }
        assert!(lock(&nodes.dialed).is_empty());

        assert!(
            Tunnel::session(&cx, &egress, &[inside, also_inside])
                .await
                .is_err()
        );
        assert_eq!(*lock(&nodes.dialed), ["TAILSCALE udp 100.64.0.2:51820"]);
    }
}
