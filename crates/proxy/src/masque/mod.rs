mod body;
mod config;
mod h2;
mod h3;
mod l4;
mod standard;
mod tls;
mod tunnel;

use std::io;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use concord_common::session_slot::SessionSlot;
use concord_common::{
    Address, BoxStream, DialCx, IdleConnections, Outbound, OutboundInfo, PacketSession, UdpIp,
};
use concord_config::proxy::{MasqueNetwork, MasqueOpts, ProxyDef};

use self::config::Config;
use self::tunnel::Tunnel;
use crate::connect_ip::{capsule, datagram};
use crate::ctx::{BuildCtx, BuildError};
use crate::node::Egress;
use crate::stack::net::{self, StackTunnel as _};
use crate::stack::remote_dns::RemoteDns;
use crate::util::bounded;

pub(crate) use self::standard::build as build_connect_ip;

struct Masque {
    info: OutboundInfo,
    egress: Egress,
    config: Config,
    ip: SessionSlot<Tunnel>,
    l4: SessionSlot<h3::Client>,
    l4_dns: RemoteDns,
}

impl Masque {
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
        &self.info
    }

    fn underlay(&self) -> concord_common::Underlay<'_> {
        self.egress.underlay()
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        if self.config.network == MasqueNetwork::H3L4Proxy {
            self.l4_connect(cx, dst).await
        } else {
            net::connect(self.tunnel(cx).await?, cx, dst).await
        }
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
        let servers = &self.config.dns;
        if !self.info.udp && !servers.is_empty() {
            return Some(Err(udp_disabled()));
        }
        net::resolve_udp(servers, self.tunnel(cx), cx, host).await
    }

    fn reset_sessions(&self) {
        if let Some(tunnel) = self.ip.reset() {
            tunnel.close();
        }
        if let Some(client) = self.l4.reset() {
            client
                .quic
                .conn
                .close(quinn::VarInt::from_u32(0), b"network changed");
        }
    }

    fn idle(&self) -> Option<&dyn IdleConnections> {
        if self.config.network == MasqueNetwork::H3L4Proxy {
            Some(&self.l4)
        } else {
            Some(&self.ip)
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
    let udp = def.common.udp && opts.network != MasqueNetwork::H3L4Proxy;
    Ok(Arc::new(Masque {
        info: egress.info(def.kind.outbound_kind(), &opts.server, opts.port, udp),
        l4_dns: RemoteDns::new(config.dns.clone(), true),
        egress,
        config,
        ip: SessionSlot::default(),
        l4: SessionSlot::default(),
    }))
}

#[cfg(test)]
mod tests;
