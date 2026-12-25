mod amnezia;
mod config;
mod transport;
mod tunnel;

#[cfg(test)]
mod tests;

use std::io;
use std::sync::Arc;

use async_trait::async_trait;
use concord_common::session_slot::SessionSlot;
use concord_common::{
    Address, BoxStream, DialCx, Outbound, OutboundInfo, PacketSession, Tasks, UdpIp,
};
use concord_config::proxy::{ProxyDef, WireGuardOpts};

use self::config::WgConfig;
use self::tunnel::{Tunnel, watch_idle};
use crate::ctx::{BuildCtx, BuildError};
use crate::node::{Egress, info};
use crate::stack::net::{self, StackTunnel as _};

pub(crate) struct Shared {
    info: OutboundInfo,
    egress: Egress,
    config: WgConfig,
    slot: SessionSlot<Tunnel>,
    tasks: Tasks,
}

struct WireGuard {
    shared: Arc<Shared>,
}

impl Shared {
    #[cfg(test)]
    fn current(&self) -> Option<Arc<Tunnel>> {
        self.slot.get(Tunnel::usable)
    }

    fn retire(&self, tunnel: &Arc<Tunnel>) {
        self.slot.forget(tunnel);
    }

    async fn tunnel(self: &Arc<Self>, cx: &DialCx<'_>) -> io::Result<Arc<Tunnel>> {
        if cx.barred().is_some() {
            return Tunnel::build(cx, &self.egress, &self.config, &self.tasks).await;
        }
        if let Some(tunnel) = self.slot.get(Tunnel::usable) {
            tunnel.touch();
            tunnel
                .refresh_endpoints(cx, &self.egress, &self.config)
                .await;
            return Ok(tunnel);
        }
        let mut built = false;
        let tunnel = self
            .slot
            .offer(
                cx,
                Tunnel::usable,
                async |cx| {
                    built = true;
                    Tunnel::build(cx, &self.egress, &self.config, &self.tasks).await
                },
                |_| {},
            )
            .await?;
        if !built {
            tunnel.touch();
            return Ok(tunnel);
        }
        let owner = Arc::downgrade(self);
        watch_idle(&tunnel, move |tunnel| {
            if let Some(owner) = owner.upgrade() {
                owner.retire(tunnel);
            }
        });
        Ok(tunnel)
    }
}

#[async_trait]
impl Outbound for WireGuard {
    fn info(&self) -> &OutboundInfo {
        &self.shared.info
    }

    fn underlay(&self) -> concord_common::Underlay<'_> {
        self.shared.egress.underlay()
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        net::connect(self.shared.tunnel(cx).await?, cx, dst).await
    }

    async fn associate(
        &self,
        cx: &DialCx<'_>,
        hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        net::associate(self.shared.tunnel(cx).await?, cx, hint).await
    }

    async fn resolve_udp(&self, cx: &DialCx<'_>, host: &str) -> Option<io::Result<UdpIp>> {
        let servers = &self.shared.config.remote_dns;
        net::resolve_udp(servers, self.shared.tunnel(cx), cx, host).await
    }

    fn reset_sessions(&self) {
        self.shared.slot.reset();
    }
}

pub(crate) fn build(
    def: &ProxyDef,
    opts: &WireGuardOpts,
    ctx: &BuildCtx,
) -> Result<Arc<dyn Outbound>, BuildError> {
    Ok(Arc::new(construct(def, opts, ctx)?))
}

fn construct(
    def: &ProxyDef,
    opts: &WireGuardOpts,
    ctx: &BuildCtx,
) -> Result<WireGuard, BuildError> {
    let config = config::parse(opts, ctx.tcp_buffers)?;
    let first = config
        .peers
        .first()
        .ok_or_else(|| BuildError::invalid("wireguard: server or peers must be set"))?;
    let egress = Egress::new(&def.name, &def.common);
    let info = info(
        egress.name().clone(),
        def.kind.outbound_kind(),
        &first.server,
        first.port,
        def.common.udp,
    );
    Ok(WireGuard {
        shared: Arc::new(Shared {
            info,
            egress,
            config,
            slot: SessionSlot::default(),
            tasks: ctx.tasks.clone(),
        }),
    })
}
