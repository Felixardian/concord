//! `protocol: connect-ip`: RFC 9484 as sing-box's client speaks it (`transport/masque/client.go`).

mod dial;
mod request;
mod tunnel;

use std::io;
use std::sync::Arc;

use async_trait::async_trait;
use concord_common::dial::{POOL_DIALS, refuse_loop};
use concord_common::resets::Resets;
use concord_common::session_slot::SessionSlot;
use concord_common::{
    Address, BoxStream, DialCx, IdleConnections, Outbound, OutboundInfo, PacketSession, UdpIp,
};
use concord_config::proxy::{ConnectIpOpts, ProxyDef};

use self::dial::Dialer;
use self::tunnel::{Inside, Tunnel};
use super::udp_disabled;
use crate::connect_ip::DEFAULT_MTU;
use crate::ctx::{BuildCtx, BuildError};
use crate::node::{Egress, info};
use crate::stack::net::{self, StackTunnel as _};
use crate::stack::options;
use crate::stack::remote_dns::dns_servers;

struct ConnectIp {
    info: OutboundInfo,
    egress: Egress,
    dialer: Arc<Dialer>,
    inside: Inside,
    tunnel: SessionSlot<Tunnel>,
    resets: Arc<Resets>,
}

impl ConnectIp {
    async fn tunnel(&self, cx: &DialCx<'_>) -> io::Result<Arc<Tunnel>> {
        refuse_loop(&POOL_DIALS, self.egress.name())?;
        let start = async |cx: &DialCx<'_>| {
            Tunnel::start(&self.inside, &self.dialer, &self.egress, &self.resets, cx)
        };
        let tunnel = self.tunnel.offer(cx, Tunnel::usable, start, drop).await?;
        tunnel.ready(cx.remaining()).await?;
        Ok(tunnel)
    }
}

#[async_trait]
impl Outbound for ConnectIp {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    fn underlay(&self) -> concord_common::Underlay<'_> {
        self.egress.underlay()
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        net::connect(self.tunnel(cx).await?, cx, dst).await
    }

    async fn associate(
        &self,
        cx: &DialCx<'_>,
        hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        if !self.info.udp {
            return Err(udp_disabled());
        }
        net::associate(self.tunnel(cx).await?, cx, hint).await
    }

    async fn resolve_udp(&self, cx: &DialCx<'_>, host: &str) -> Option<io::Result<UdpIp>> {
        let servers = &self.inside.dns;
        if !self.info.udp && !servers.is_empty() {
            return Some(Err(udp_disabled()));
        }
        net::resolve_udp(servers, self.tunnel(cx), cx, host).await
    }

    /// The tunnel stays, and with it the connections inside when the server assigns the same
    /// addresses again.
    fn reset_sessions(&self) {
        self.dialer.forget();
        self.resets.bump();
    }

    fn idle(&self) -> Option<&dyn IdleConnections> {
        Some(&self.tunnel)
    }
}

pub(crate) fn build(
    def: &ProxyDef,
    opts: &ConnectIpOpts,
    ctx: &BuildCtx,
) -> Result<Arc<dyn Outbound>, BuildError> {
    let egress = Egress::new(&def.name, &def.common);
    let mtu = options::mtu(opts.mtu, DEFAULT_MTU);
    Ok(Arc::new(ConnectIp {
        info: info(
            egress.name().clone(),
            def.kind.outbound_kind(),
            &opts.server,
            opts.port,
            def.common.udp,
        ),
        dialer: Arc::new(Dialer::new(def, opts, egress.clone(), mtu, ctx)?),
        inside: Inside {
            mtu,
            congestion: options::congestion(&opts.ip_stack_congestion_controller)?,
            dns: dns_servers(opts.remote_dns_resolve, &opts.dns)?,
            buffers: ctx.tcp_buffers,
            tasks: ctx.tasks.clone(),
        },
        egress,
        tunnel: SessionSlot::default(),
        resets: Arc::default(),
    }))
}

#[cfg(test)]
mod tests;
