//! One run of a node: an easytier-core instance in TUN mode with Concord's user-space stack as
//! its device. All of it goes at once when the run is revoked; connections that outlive it find
//! it closed.

use std::net::Ipv4Addr;
use std::panic::AssertUnwindSafe;
use std::sync::{Arc, Mutex, RwLock, Weak};

use anyhow::Error;
use async_trait::async_trait;
use concord_common::Tasks;
use concord_common::sync::{lock, read, write};
use easytier_core::config::toml::{ConfigLoader as _, TomlConfig};
use easytier_core::connectivity::composite::ConnectorHostAdapter;
use easytier_core::gateway::dhcp::{DhcpAddresses, DhcpApplyOutcome, DhcpHost};
use easytier_core::host::packet::{HostPacket, HostPacketReceiver};
use easytier_core::instance::{
    CoreHostAdapters, CoreInstance, CorePacketPlane, InstanceRuntimeHost, PacketEgressHost,
};
use easytier_core::process_runtime::CoreProcessRuntime;
use futures_util::FutureExt as _;
use gotatun::packet::PacketBufPool;
use gotatun::tun::{IpRecv, IpSend};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::host::{Environment, Host};
use super::lifecycle::Spec;
use super::overlay::OverlayNode;
use super::underlay::Reach;
use crate::stack::{Stack, StackConfig, StackDriver, StackRecv, StackSend};

type Instance = CoreInstance<ConnectorHostAdapter<Host, Environment>>;

struct Live {
    address: watch::Sender<Option<Ipv4Addr>>,
    driver: StackDriver,
    instance: Option<Arc<Instance>>,
}

pub(super) struct Generation {
    /// These end with `over`, not when the outbound stops: the instance needs them to stop itself.
    tasks: Tasks,
    over: CancellationToken,
    reach: Arc<Reach>,
    pub(super) stack: Arc<Stack>,
    live: RwLock<Option<Live>>,
}

impl Generation {
    /// A run, and what brings its instance up: the instance's id, or why there is none.
    pub(super) fn start(
        reach: Arc<Reach>,
        spec: &Spec,
    ) -> (
        Arc<Generation>,
        impl Future<Output = Result<Uuid, Arc<str>>> + Send + use<>,
    ) {
        let wired = Stack::start_within(
            &StackConfig {
                addrs: spec.ipv4.into_iter().map(Into::into).collect(),
                mtu: spec.mtu,
                gso: false,
            },
            spec.buffers,
            &spec.tasks,
        );
        let over = CancellationToken::new();
        let node = Arc::new(Generation {
            tasks: spec.tasks.with_stop(over.clone()),
            over,
            reach,
            stack: wired.stack,
            live: RwLock::new(Some(Live {
                address: watch::Sender::new(spec.ipv4),
                driver: wired.driver,
                instance: None,
            })),
        });
        let owner = Arc::downgrade(&node);
        let (toml, id) = (spec.toml.clone(), spec.load_id());
        let up = outcome(async move {
            let instance = build(owner, wired.send, wired.recv, &toml, id)?;
            instance.start().await?;
            Ok(instance.instance_id())
        });
        (node, up)
    }

    pub(super) async fn ended(&self) -> Arc<str> {
        let ended = outcome(async {
            if let Some(instance) = self.instance() {
                instance.wait().await;
            }
            Ok(())
        });
        match ended.await {
            Ok(()) => Arc::from("the node stopped"),
            Err(why) => why,
        }
    }

    /// Closed when the run is revoked, and absent once it has been.
    pub(super) fn address(&self) -> Option<watch::Receiver<Option<Ipv4Addr>>> {
        read(&self.live)
            .as_ref()
            .map(|live| live.address.subscribe())
    }

    fn set_address(&self, address: Option<Ipv4Addr>) {
        if let Some(live) = read(&self.live).as_ref() {
            self.stack.set_v4(address);
            live.address.send_replace(address);
        }
    }

    pub(super) fn instance(&self) -> Option<Arc<Instance>> {
        read(&self.live).as_ref()?.instance.clone()
    }

    /// This node, then every node it has a route to.
    pub(super) async fn peers(&self) -> Vec<OverlayNode> {
        let Some(instance) = self.instance() else {
            return Vec::new();
        };
        let own = instance.node_snapshot().await;
        let routes = instance.route_snapshots().await;
        let own = OverlayNode {
            hostname: own.hostname,
            ipv4: own.ipv4_addr.map(|inet| inet.address()),
        };
        let others = routes.into_iter().map(|route| OverlayNode {
            hostname: route.hostname,
            ipv4: route
                .ipv4_addr
                .and_then(|inet| inet.address)
                .map(|addr| Ipv4Addr::from(addr.addr)),
        });
        std::iter::once(own).chain(others).collect()
    }

    pub(super) fn is_live(&self) -> bool {
        read(&self.live).is_some()
    }

    /// Stops the instance while its sockets still work: it withdraws its routes from its peers,
    /// waits for their word, and ends its tasks. False if it could not.
    pub(super) async fn stop(&self) -> bool {
        let Some(instance) = self.instance() else {
            return true;
        };
        let stopped = self
            .tasks
            .spawn_to_end_join(async move { instance.stop().await });
        stopped.await.is_ok()
    }

    /// Closes everything this run holds, at once.
    pub(super) fn revoke(&self) {
        let Some(live) = write(&self.live).take() else {
            return;
        };
        self.over.cancel();
        live.driver.stop();
    }
}

fn build(
    owner: Weak<Generation>,
    send: StackSend,
    recv: StackRecv,
    toml: &str,
    id: Option<Uuid>,
) -> anyhow::Result<Arc<Instance>> {
    let closed = || Error::msg("the node was closed");
    // A parse error quotes the line it stopped at, which can be the network secret.
    let config = TomlConfig::new_from_str(toml)
        .map_err(|_| Error::msg("the EasyTier configuration was not accepted"))?;
    if let Some(id) = id {
        config.set_id(id);
    }
    let node = owner.upgrade().ok_or_else(closed)?;
    let host = Arc::new(Host {
        reach: node.reach.clone(),
        over: node.over.clone(),
        tasks: node.tasks.clone(),
    });
    let environment = Arc::new(Environment);
    let mut adapters = CoreHostAdapters::new_with_packet_egress(
        Arc::new(ConnectorHostAdapter::new(host.clone(), environment)),
        host,
        Arc::new(ToStack {
            owner: owner.clone(),
            send,
        }),
        CoreProcessRuntime::new(),
    );
    // A user-space TCP stack serves the subnet proxy and exit node, as in mihomo's build.
    adapters.config.set_smoltcp_stack(true);
    adapters.instance_runtime = Arc::new(FromStack {
        owner,
        recv: Mutex::new(Some(recv)),
    });
    let instance = Instance::from_toml(config, adapters)?;
    let mut live = write(&node.live);
    live.as_mut().ok_or_else(closed)?.instance = Some(instance.clone());
    Ok(instance)
}

pub(super) async fn outcome<T>(
    work: impl Future<Output = anyhow::Result<T>>,
) -> Result<T, Arc<str>> {
    match AssertUnwindSafe(work).catch_unwind().await {
        Ok(done) => done.map_err(|err| Arc::from(format!("{err:#}"))),
        Err(_) => Err(Arc::from("the EasyTier instance panicked")),
    }
}

struct ToStack {
    owner: Weak<Generation>,
    send: StackSend,
}

#[async_trait]
impl PacketEgressHost for ToStack {
    async fn start(&self, receiver: HostPacketReceiver) -> anyhow::Result<()> {
        if let Some(owner) = self.owner.upgrade() {
            owner.tasks.spawn(into_stack(receiver, self.send.clone()));
        }
        Ok(())
    }

    async fn stop(&self) {}
}

async fn into_stack(mut receiver: HostPacketReceiver, mut send: StackSend) {
    let pool: PacketBufPool = PacketBufPool::new(0);
    while let Some(packet) = receiver.recv().await {
        let payload = packet.payload();
        let mut buf = pool.get();
        buf.buf_mut().resize(payload.len(), 0);
        buf.copy_from_slice(payload);
        let Ok(ip) = buf.try_into_ip() else { continue };
        if send.send(ip).await.is_err() {
            return;
        }
    }
}

struct FromStack {
    owner: Weak<Generation>,
    recv: Mutex<Option<StackRecv>>,
}

#[async_trait]
impl InstanceRuntimeHost for FromStack {
    async fn prepare(
        &self,
        plane: Arc<CorePacketPlane>,
    ) -> anyhow::Result<Option<Arc<dyn DhcpHost>>> {
        let recv = lock(&self.recv).take();
        if let (Some(owner), Some(recv)) = (self.owner.upgrade(), recv) {
            let name = owner.reach.name().clone();
            owner.tasks.spawn(from_stack(recv, plane, name));
        }
        Ok(Some(Arc::new(Dhcp(self.owner.clone()))))
    }

    async fn shutdown(&self) {}
}

async fn from_stack(mut recv: StackRecv, plane: Arc<CorePacketPlane>, name: Arc<str>) {
    let mut pool = PacketBufPool::new(0);
    while let Ok(packets) = recv.recv(&mut pool).await {
        for packet in packets {
            let packet = packet.into_bytes();
            let packet = HostPacket::copy_from_payload(&packet);
            if let Err(err) = plane.send_ip_packet(packet).await {
                tracing::debug!("[EasyTier]({name}) packet not routed: {err}");
            }
        }
    }
}

struct Dhcp(Weak<Generation>);

#[async_trait]
impl DhcpHost for Dhcp {
    fn take_interface_closed(&self) -> bool {
        false
    }

    async fn apply_dhcp(&self, next: DhcpAddresses) -> DhcpApplyOutcome {
        if let Some(owner) = self.0.upgrade() {
            owner.set_address(next.ipv4.map(|inet| inet.address()));
        }
        DhcpApplyOutcome::applied(next)
    }
}
