use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;

use concord_common::error::context;
use concord_common::{
    Address, BoxStream, CoreError, DialCx, HostResolver, Initiator, IpVersion, LookupIps,
    PacketSession, UdpIp,
};
use concord_net::dial_found;

use super::remote_dns::{DnsServer, RemoteDns};
use super::{Congestion, IpStream, SessionTunnel, Stack, StackSession};

/// The network a node's tunnel leads to: the stack its connections run on and who resolves the
/// names in it.
pub(crate) struct TunnelNet {
    pub(crate) stack: Arc<Stack>,
    dns: Option<RemoteDns>,
    version: IpVersion,
    congestion: Congestion,
}

pub(crate) trait StackTunnel: Send + Sync + 'static {
    fn net(&self) -> &TunnelNet;

    fn usable(&self) -> bool;
}

impl TunnelNet {
    /// Names are asked of `servers` through the tunnel, or of the host's resolver when there
    /// are none.
    pub(crate) fn new(
        stack: Arc<Stack>,
        servers: &[DnsServer],
        version: IpVersion,
        congestion: Congestion,
    ) -> Self {
        let dns = (!servers.is_empty()).then(|| RemoteDns::new(servers.to_vec(), stack.has_ipv6()));
        TunnelNet {
            stack,
            dns,
            version,
            congestion,
        }
    }

    async fn lookup(
        &self,
        resolver: &dyn HostResolver,
        host: &str,
        initiator: Initiator,
    ) -> io::Result<LookupIps> {
        match &self.dns {
            Some(dns) => {
                let connect = |server| self.stack.connect(server, self.congestion, None);
                dns.lookup(Some(&self.stack), host, connect).await
            }
            None => resolver.lookup(host, self.version, initiator).await,
        }
    }

    async fn resolve(
        &self,
        resolver: &dyn HostResolver,
        host: &str,
        initiator: Initiator,
    ) -> io::Result<IpAddr> {
        self.lookup(resolver, host, initiator)
            .await?
            .first(self.version)
            .ok_or_else(|| CoreError::IpNotFound(host.to_string()).into())
    }
}

pub(crate) async fn connect<T: StackTunnel>(
    tunnel: Arc<T>,
    cx: &DialCx<'_>,
    dst: &Address,
) -> io::Result<BoxStream> {
    let net = tunnel.net();
    let open = |target| net.stack.connect(target, net.congestion, cx.remaining());
    let conn = match dst {
        Address::Socket(addr) => open(*addr).await?,
        Address::Domain(host, _) => {
            let found = net.lookup(&*cx.env.resolver, host, cx.initiator).await?;
            dial_found(cx, found, dst, net.version, open).await?
        }
    };
    Ok(Box::new(IpStream::new(conn, tunnel)))
}

pub(crate) async fn associate<T: StackTunnel>(
    tunnel: Arc<T>,
    cx: &DialCx<'_>,
    hint: &Address,
) -> io::Result<Arc<dyn PacketSession>> {
    let session = StackSession::new(
        tunnel.net().stack.bind_udp()?,
        Udp {
            tunnel,
            resolver: cx.env.session_resolver().clone(),
            initiator: cx.initiator,
        },
    );
    if let Address::Domain(host, _) = hint {
        session.seed(host).await?;
    }
    Ok(Arc::new(session))
}

/// `Outbound::resolve_udp` for a node that asks `servers` through its tunnel: not its to answer
/// when there are none.
pub(crate) async fn resolve_udp<T: StackTunnel>(
    servers: &[DnsServer],
    tunnel: impl Future<Output = io::Result<Arc<T>>>,
    cx: &DialCx<'_>,
    host: &str,
) -> Option<io::Result<UdpIp>> {
    if servers.is_empty() {
        return None;
    }
    let resolved = async {
        let tunnel = tunnel.await?;
        let net = tunnel.net();
        net.resolve(&*cx.env.resolver, host, cx.initiator).await
    };
    let resolved = resolved.await.map(Into::into);
    Some(resolved.map_err(|err| context(err, "can't resolve ip")))
}

struct Udp<T> {
    tunnel: Arc<T>,
    resolver: Arc<dyn HostResolver>,
    initiator: Initiator,
}

impl<T: StackTunnel> SessionTunnel for Udp<T> {
    fn resolve(&self, host: String) -> impl Future<Output = io::Result<IpAddr>> + Send + 'static {
        let (tunnel, resolver) = (self.tunnel.clone(), self.resolver.clone());
        let initiator = self.initiator;
        async move { tunnel.net().resolve(&*resolver, &host, initiator).await }
    }

    fn usable(&self) -> bool {
        self.tunnel.usable()
    }
}
