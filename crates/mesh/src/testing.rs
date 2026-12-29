use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use async_trait::async_trait;
use concord_common::{
    Address, BoxStream, DialCx, DialEnv, EventSink, HostResolver, IpVersion, LookupIps, NodeDialer,
    PacketSession, SockOpts, SocketFactory,
};
use concord_tailscale::{BackendState, Digest, DigestDns, DigestPeer, DigestRecord, IdentityEpoch};
use serde_json::Value;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::net::{TcpStream, UdpSocket};

use crate::tailnet::{Sink, Wanted};
use crate::tunnel::Bridge;

#[cfg(test)]
mod unit;
#[cfg(test)]
pub(crate) use unit::*;

/// What a node reports, in the notation of the tests: the fields of [`Digest`], with `self` for
/// the device's own, and only those that matter.
pub(crate) fn digest(json: &str) -> Arc<Digest> {
    let value: Value = serde_json::from_str(json).unwrap();
    let dns = &value["dns"];
    let state = match value["state"].as_str() {
        Some("Running") => BackendState::Running,
        Some("NeedsLogin") => BackendState::NeedsLogin,
        Some("NeedsApproval") => BackendState::NeedsApproval,
        Some("Starting") | None => BackendState::Starting,
        Some(other) => panic!("no such state: {other}"),
    };
    Arc::new(Digest {
        state,
        tailnet: text(&value["tailnet"]),
        own: value.get("self").map(peer),
        peers: list(&value["peers"], peer),
        exit_node: text(&value["exit_node"]),
        exit_wanted: value["exit_wanted"] == true,
        dns: DigestDns {
            search: list(&dns["search"], text),
            local: list(&dns["local"], text),
            forward: list(&dns["forward"], text),
            extra: list(&dns["extra"], |record| DigestRecord {
                name: text(&record["name"]),
                kind: text(&record["type"]),
                value: text(&record["value"]),
            }),
        },
    })
}

fn text(value: &Value) -> String {
    value.as_str().unwrap_or_default().into()
}

fn list<T>(value: &Value, item: impl Fn(&Value) -> T) -> Vec<T> {
    value.as_array().into_iter().flatten().map(item).collect()
}

fn peer(value: &Value) -> DigestPeer {
    let addrs = |value: &Value| list(value, |addr| text(addr).parse().unwrap());
    let time = |value: &Value| OffsetDateTime::parse(value.as_str()?, &Rfc3339).ok();
    DigestPeer {
        id: text(&value["id"]),
        name: text(&value["name"]),
        dns_name: text(&value["dns_name"]),
        addrs: addrs(&value["addrs"]),
        os: text(&value["os"]),
        online: value["online"] == true,
        exit_option: value["exit_option"] == true,
        last_seen: time(&value["last_seen"]),
        key_expiry: time(&value["key_expiry"]),
        hosted_addrs: addrs(&value["hosted_addrs"]),
        routes: list(&value["routes"], text),
    }
}

impl Bridge {
    pub(crate) fn runs_on(&self, addrs: &[&str]) {
        self.complaint(None);
        self.wanted(Wanted::Run {
            addrs: addrs.iter().map(|addr| addr.parse().unwrap()).collect(),
            epoch: IdentityEpoch::default(),
        });
    }

    /// The node reports the [`digest`] `json` stands for.
    pub(crate) fn shows(&self, json: &str) {
        self.digest(digest(json));
    }
}

struct NoSockets;

#[async_trait]
impl SocketFactory for NoSockets {
    async fn connect_tcp(&self, _target: SocketAddr, _opts: &SockOpts) -> io::Result<TcpStream> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    fn bind_udp(&self, _peer: IpAddr, _opts: &SockOpts) -> io::Result<UdpSocket> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
}

struct NoResolver;

#[async_trait]
impl HostResolver for NoResolver {
    async fn lookup(
        &self,
        _host: &str,
        _version: IpVersion,
        _initiator: concord_common::Initiator,
    ) -> io::Result<LookupIps> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
}

struct NoNodes;

#[async_trait]
impl NodeDialer for NoNodes {
    async fn dial_via(
        &self,
        _name: &str,
        _cx: &DialCx<'_>,
        _dst: &Address,
    ) -> io::Result<BoxStream> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    async fn associate_via(
        &self,
        _name: &str,
        _cx: &DialCx<'_>,
        _hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
}

struct QuietEvents;

impl EventSink for QuietEvents {
    fn enabled(&self) -> bool {
        false
    }

    fn publish(&self, _event: concord_common::CoreEvent) {}
}

pub(crate) fn test_env() -> DialEnv {
    DialEnv {
        sockets: Arc::new(NoSockets),
        resolver: Arc::new(NoResolver),
        nodes: Arc::new(NoNodes),
        events: Arc::new(QuietEvents),
        sock_opts: SockOpts::default(),
        tcp_concurrent: false,
        ipv6: true,
        mesh: None,
    }
}
