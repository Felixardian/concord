#[cfg(test)]
mod tests;
mod wire;

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use concord_common::{Address, BoxStream, DialCx, Outbound, OutboundInfo, PacketSession};
use concord_config::proxy::{GostRelayOpts, ProxyDef, Transport};
use concord_transport::{Layer, TransportStack};
use tokio::io::AsyncWriteExt;

use crate::ctx::{BuildCtx, BuildError};
use crate::dgram::StreamSession;
use crate::link::{Flavor, LinkSpec, build_link, simple_link};
use crate::node::Link;

struct GostRelay {
    info: OutboundInfo,
    link: Link,
    forward: bool,
    username: String,
    password: String,
}

impl GostRelay {
    async fn open(&self, cx: &DialCx<'_>, target: &Address, udp: bool) -> io::Result<BoxStream> {
        let mut stream = self.link.open(cx).await?;
        let target = (!self.forward).then_some(target);
        let request = wire::request(target, udp, &self.username, &self.password)?;
        stream.write_all(&request).await?;
        stream.flush().await?;
        Ok(wire::response_first(stream))
    }
}

#[async_trait]
impl Outbound for GostRelay {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    fn underlay(&self) -> concord_common::Underlay<'_> {
        self.link.egress.underlay()
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        self.open(cx, dst, false).await
    }

    async fn associate(
        &self,
        cx: &DialCx<'_>,
        hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        let remote = match hint {
            Address::Socket(_) => hint.clone(),
            Address::Domain(host, port) => {
                let version = self.link.egress.version();
                let ips = cx.env.resolver.lookup(host, version, cx.initiator).await?;
                let ip = ips
                    .first(version)
                    .ok_or_else(|| concord_common::CoreError::IpNotFound(host.to_string()))?;
                Address::Socket(SocketAddr::new(ip, *port))
            }
        };
        let stream = self.open(cx, &remote, true).await?;
        Ok(Arc::new(StreamSession::new(
            stream,
            wire::Frames(remote.clone()),
            wire::Frames(remote.clone()),
            remote,
            self.link.tasks(),
        )))
    }

    fn multi_destination_udp(&self) -> bool {
        false
    }
}

pub(crate) fn build(
    def: &ProxyDef,
    opts: &GostRelayOpts,
    ctx: &BuildCtx,
) -> Result<Arc<dyn Outbound>, BuildError> {
    if opts.username.len() > 255 || opts.password.len() > 255 {
        return Err(BuildError::unavailable(
            "gost relay username or password too long",
        ));
    }
    let mut link = match &opts.ws {
        Some(ws) => {
            let spec = LinkSpec {
                def,
                server: &opts.server,
                port: opts.port,
                tls: &opts.tls,
                transport: &Transport::Ws(ws.clone()),
                flavor: Flavor::Vmess,
            };
            build_link(spec, ctx)?
        }
        None => simple_link(def, &opts.server, opts.port, &opts.tls, ctx)?,
    };
    if opts.mux {
        let layers = link.stack.layers().iter().cloned();
        let layers = layers.chain([Layer::Smux]).collect();
        link.stack = TransportStack::new(layers, ctx.tasks.clone());
    }
    Ok(Arc::new(GostRelay {
        info: link.egress.info(
            def.kind.outbound_kind(),
            &opts.server,
            opts.port,
            def.common.udp,
        ),
        link,
        forward: opts.forward,
        username: opts.username.clone(),
        password: opts.password.clone(),
    }))
}
