mod body;
mod capsule;
mod config;
mod datagram;
mod h2;
mod h3;
mod l4;
mod tls;
mod tunnel;

use std::io;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use concord_common::session_slot::SessionSlot;
use concord_common::{Address, BoxStream, DialCx, Outbound, OutboundInfo, PacketSession, UdpIp};
use concord_config::proxy::{MasqueOpts, ProxyDef};

use self::config::Config;
use self::tunnel::Tunnel;
use crate::ctx::{BuildCtx, BuildError};
use crate::node::{Egress, info};
use crate::stack::net::{self, StackTunnel as _};
use crate::stack::remote_dns::RemoteDns;
use crate::util::bounded;

struct Shared {
    info: OutboundInfo,
    egress: Egress,
    config: Config,
    ip: SessionSlot<Tunnel>,
    l4: SessionSlot<h3::Client>,
    l4_dns: RemoteDns,
}

struct Masque {
    shared: Arc<Shared>,
}

impl Shared {
    fn timeout(&self, cx: &DialCx<'_>) -> Option<Duration> {
        match (cx.remaining(), self.config.timeout) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    async fn tunnel(&self, cx: &DialCx<'_>) -> io::Result<Arc<Tunnel>> {
        let limit = self.timeout(cx);
        self.ip
            .offer(
                cx,
                Tunnel::usable,
                async |cx| bounded(limit, Tunnel::connect(&self.config, cx)).await,
                |tunnel| tunnel.close(),
            )
            .await
    }

    async fn l4(&self, cx: &DialCx<'_>) -> io::Result<Arc<h3::Client>> {
        let limit = self.timeout(cx);
        self.l4
            .offer(
                cx,
                h3::Client::usable,
                async |cx| bounded(limit, h3::Client::connect(&self.config, cx)).await,
                |_| {},
            )
            .await
    }
}

fn udp_disabled() -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, "MASQUE UDP is disabled")
}

#[async_trait]
impl Outbound for Masque {
    fn info(&self) -> &OutboundInfo {
        &self.shared.info
    }

    fn underlay(&self) -> concord_common::Underlay<'_> {
        self.shared.egress.underlay()
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        let shared = &self.shared;
        if shared.config.network == "h3-l4proxy" {
            shared.l4_connect(cx, dst).await
        } else {
            net::connect(shared.tunnel(cx).await?, cx, dst).await
        }
    }

    async fn associate(
        &self,
        cx: &DialCx<'_>,
        hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        if !self.shared.info.udp {
            return Err(udp_disabled());
        }
        net::associate(self.shared.tunnel(cx).await?, cx, hint).await
    }

    async fn resolve_udp(&self, cx: &DialCx<'_>, host: &str) -> Option<io::Result<UdpIp>> {
        let shared = &self.shared;
        let servers = &shared.config.dns;
        if !shared.info.udp && !servers.is_empty() {
            return Some(Err(udp_disabled()));
        }
        net::resolve_udp(servers, shared.tunnel(cx), cx, host).await
    }

    fn reset_sessions(&self) {
        if let Some(tunnel) = self.shared.ip.reset() {
            tunnel.close();
        }
        if let Some(client) = self.shared.l4.reset() {
            client
                .quic
                .conn
                .close(quinn::VarInt::from_u32(0), b"network changed");
        }
    }
}

pub(crate) fn build(
    def: &ProxyDef,
    opts: &MasqueOpts,
    ctx: &BuildCtx,
) -> Result<Arc<dyn Outbound>, BuildError> {
    let egress = Egress::new(&def.name, &def.common);
    let config = Config::new(opts, egress.clone(), ctx)?;
    let udp = def.common.udp && opts.network != "h3-l4proxy";
    Ok(Arc::new(Masque {
        shared: Arc::new(Shared {
            info: info(
                egress.name().clone(),
                def.kind.outbound_kind(),
                &opts.server,
                opts.port,
                udp,
            ),
            l4_dns: RemoteDns::new(config.dns.clone(), true),
            egress,
            config,
            ip: SessionSlot::default(),
            l4: SessionSlot::default(),
        }),
    }))
}

#[cfg(test)]
mod tests;
