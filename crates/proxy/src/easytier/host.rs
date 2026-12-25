//! What easytier-core asks of its host. The mapping of purposes and the facts left empty follow
//! mihomo's host (`component/easytier/platform.go`).

use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use anyhow::Error;
use async_trait::async_trait;
use concord_common::dial::{DnsHop, THROUGH};
use concord_common::{Initiator, IpVersion, Tasks};
use easytier_core::connectivity::composite::{ConnectorEnvironment, ConnectorRuntime};
use easytier_core::connectivity::transport::ConnectedByteStream;
use easytier_core::host::dns::{DnsQuery, DnsRecordResolver, DnsResolver, DnsSrvRecord};
use easytier_core::socket::tcp::{
    TcpConnectOptions, TcpListenOptions, TcpListenPurpose, TcpSocketPurpose,
    VirtualTcpListenerFactory, VirtualTcpSocketFactory,
};
use easytier_core::socket::udp::{PreferredIpv6Source, UdpBindOptions, VirtualUdpSocketFactory};
use easytier_core::socket::{IpVersion as Family, SocketContext};
use easytier_proto::peer_rpc::GetIpListResponse;
use hickory_proto::op::Message;
use hickory_proto::rr::{RData, RecordType};
use tokio_util::sync::CancellationToken;
use url::Url;

use super::sockets::{Listener, Tcp, Udp, hold};
use super::underlay::Reach;
use crate::stack::dns;

pub(super) struct Host {
    pub(super) reach: Arc<Reach>,
    pub(super) over: CancellationToken,
    pub(super) tasks: Tasks,
}

fn any_of(context: &SocketContext, only_v6: bool) -> SocketAddr {
    super::unspecified(only_v6 || context.ip_version == Family::V6)
}

impl Host {
    fn bound<T>(&self, asked: SocketAddr, bound: io::Result<T>) -> anyhow::Result<Arc<T>> {
        bound.map(Arc::new).map_err(|err| {
            tracing::warn!(
                "[EasyTier]({}) can't bind {asked}: {err}",
                self.reach.name()
            );
            err.into()
        })
    }
}

#[async_trait]
impl VirtualTcpSocketFactory for Host {
    type Socket = Tcp;

    async fn connect_tcp(&self, options: TcpConnectOptions) -> anyhow::Result<Tcp> {
        if options.purpose == TcpSocketPurpose::FakeTcp {
            return Err(Error::msg("FakeTCP is not supported"));
        }
        let peer = options.remote_addr;
        let dialed = Tcp::connect(&self.reach, &self.over, peer).await;
        dialed.map_err(|err| {
            tracing::debug!("[EasyTier]({}) connect {peer}: {err}", self.reach.name());
            err.into()
        })
    }
}

#[async_trait]
impl VirtualTcpListenerFactory for Host {
    type Listener = Listener;

    async fn bind_tcp(&self, options: TcpListenOptions) -> anyhow::Result<Arc<Listener>> {
        let external = matches!(
            options.purpose,
            TcpListenPurpose::DirectConnect | TcpListenPurpose::ManualConnect
        );
        if external && self.reach.via() {
            let why = "listeners are unavailable through a dialer-proxy";
            tracing::warn!("[EasyTier]({}) {why}", self.reach.name());
            return Err(Error::msg(why));
        }
        let bind = &options.bind;
        let shared = bind.reuse_port || bind.reuse_addr == Some(true);
        let asked = bind
            .local_addr
            .unwrap_or_else(|| any_of(&bind.context, bind.only_v6));
        let listener = self.reach.listen(asked, shared).map(|socket| Listener {
            socket,
            over: self.over.clone(),
        });
        self.bound(asked, listener)
    }
}

#[async_trait]
impl VirtualUdpSocketFactory for Host {
    type Socket = Udp;

    async fn bind_udp(&self, options: UdpBindOptions) -> anyhow::Result<Arc<Udp>> {
        let asked = options
            .local_addr
            .unwrap_or_else(|| any_of(&options.context, options.only_v6));
        let socket = Udp::bind(self.reach.clone(), self.over.clone(), &self.tasks, asked);
        self.bound(asked, socket)
    }
}

#[async_trait]
impl ConnectorRuntime for Host {
    async fn connect_byte_stream(&self, url: &Url) -> anyhow::Result<ConnectedByteStream<Tcp>> {
        let why = format!("{} peers are not supported", url.scheme());
        Err(Error::msg(why))
    }

    async fn local_addr_for_remote(
        &self,
        remote_addr: SocketAddr,
        _context: SocketContext,
    ) -> anyhow::Result<SocketAddr> {
        Ok(self.reach.local_addr_for(remote_addr)?)
    }

    async fn collect_ip_addrs(&self, _context: &SocketContext) -> GetIpListResponse {
        GetIpListResponse::default()
    }

    async fn preferred_ipv6_source(
        &self,
        _ip: Ipv6Addr,
        _context: SocketContext,
    ) -> Option<PreferredIpv6Source> {
        None
    }
}

impl Host {
    /// A lookup made for this node, which a resolver that dials through the node must refuse.
    async fn looked_up<T>(&self, op: impl Future<Output = io::Result<T>>) -> anyhow::Result<T> {
        let path: Arc<[DnsHop]> = Arc::from([DnsHop::Outbound(self.reach.name().clone())]);
        Ok(hold(&self.over, THROUGH.scope(path, op)).await?)
    }

    async fn txt(&self, name: &str) -> io::Result<String> {
        let Some(server) = self.reach.resolver().dns_server() else {
            return Err(io::Error::other("no DNS server answers TXT queries"));
        };
        let (_, query) = dns::query(name, RecordType::TXT)?;
        let Some(reply) = server.answer(&query).await else {
            return Err(io::Error::other(format!("no answer for {name}")));
        };
        let reply = Message::from_vec(&reply).map_err(io::Error::other)?;
        let text = reply.answers.iter().find_map(|record| match &record.data {
            RData::TXT(txt) => Some(txt.txt_data.concat()),
            _ => None,
        });
        let text = text.ok_or_else(|| io::Error::other(format!("no TXT record for {name}")))?;
        Ok(String::from_utf8_lossy(&text).into_owned())
    }
}

#[async_trait]
impl DnsResolver for Host {
    async fn resolve(&self, query: DnsQuery) -> anyhow::Result<Vec<IpAddr>> {
        if let Ok(ip) = query.host.parse::<IpAddr>() {
            return Ok(vec![ip.to_canonical()]);
        }
        let version = match query.context.ip_version {
            Family::V4 => IpVersion::Ipv4,
            Family::V6 => IpVersion::Ipv6,
            Family::Both => IpVersion::Dual,
        };
        let resolver = self.reach.resolver();
        let found = self
            .looked_up(resolver.lookup(&query.host, version, Initiator::Proxy))
            .await?;
        Ok(match version {
            IpVersion::Ipv4 => found.v4,
            IpVersion::Ipv6 => found.v6,
            _ => found.v4.into_iter().chain(found.v6).collect(),
        })
    }
}

#[async_trait]
impl DnsRecordResolver for Host {
    async fn resolve_txt(&self, query: DnsQuery) -> anyhow::Result<String> {
        self.looked_up(self.txt(&query.host)).await
    }

    /// Only endpoint discovery asks, which this build leaves out.
    async fn resolve_srv(&self, _query: DnsQuery) -> anyhow::Result<Vec<DnsSrvRecord>> {
        Err(Error::msg("SRV lookups are not supported"))
    }
}

pub(super) struct Environment;

impl ConnectorEnvironment for Environment {
    fn socket_context(&self) -> SocketContext {
        SocketContext::default()
    }

    fn mapped_listeners(&self) -> Vec<Url> {
        Vec::new()
    }

    fn is_local_ip(&self, _ip: &IpAddr) -> bool {
        false
    }
}
