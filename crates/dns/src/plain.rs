use std::io;
use std::sync::Arc;

use async_trait::async_trait;
use concord_common::Address;
use concord_common::addr::join_host_port;
use hickory_proto::op::Message;

use crate::client::{
    Client, by_deadline, decode, encode, exchange_framed, is_answer_to, with_random_id,
};
use crate::dialer::{Connector, Cx, Opened, UdpLink};
use crate::engine::Resolver;
use crate::enhance::Origin;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Transport {
    Udp,
    Tcp,
}

/// `udp://` and `tcp://`: one socket per exchange, and a truncated UDP answer
/// is asked again over TCP.
pub(crate) struct PlainClient {
    transport: Transport,
    server: Address,
    connector: Arc<Connector>,
}

impl PlainClient {
    pub(crate) fn new(transport: Transport, server: Address, connector: Arc<Connector>) -> Self {
        PlainClient {
            transport,
            server,
            connector,
        }
    }

    async fn over_udp(&self, req: &Message, cx: Cx) -> io::Result<Message> {
        match by_deadline(cx, self.connector.udp(&self.server, cx)).await? {
            Opened::Link(link) => by_deadline(cx, exchange_datagram(&link, req)).await,
            Opened::Local(resolver) => ask_locally(&resolver, req, cx).await,
        }
    }

    async fn over_tcp(&self, req: &Message, cx: Cx) -> io::Result<Message> {
        match by_deadline(cx, self.connector.plain_tcp(&self.server, cx)).await? {
            Opened::Link(mut stream) => by_deadline(cx, exchange_framed(&mut stream, req)).await,
            Opened::Local(resolver) => ask_locally(&resolver, req, cx).await,
        }
    }
}

/// Sets no timer: one due with the upstreams' own could drop them before they act on theirs.
async fn ask_locally(resolver: &Resolver, req: &Message, cx: Cx) -> io::Result<Message> {
    Box::pin(resolver.serve(req, Origin::Upstream(cx))).await
}

pub(crate) async fn exchange_datagram(link: &UdpLink, req: &Message) -> io::Result<Message> {
    link.send(&encode(req)?).await?;
    let mut buf = Vec::new();
    loop {
        link.recv(&mut buf).await?;
        if let Ok(resp) = decode(&buf)
            && resp.metadata.id == req.metadata.id
            && is_answer_to(req, &resp)
        {
            return Ok(resp);
        }
    }
}

#[async_trait]
impl Client for PlainClient {
    async fn exchange(&self, req: &Message, cx: Cx) -> io::Result<Message> {
        let original = req.metadata.id;
        let req = with_random_id(req);
        let whole = match self.transport {
            Transport::Udp => {
                Some(self.over_udp(&req, cx).await?).filter(|resp| !resp.metadata.truncation)
            }
            Transport::Tcp => None,
        };
        let mut resp = match whole {
            Some(resp) => resp,
            None => self.over_tcp(&req, cx).await?,
        };
        resp.metadata.id = original;
        Ok(resp)
    }

    fn address(&self) -> String {
        let scheme = match self.transport {
            Transport::Udp => "udp",
            Transport::Tcp => "tcp",
        };
        let host = match &self.server {
            Address::Socket(addr) => addr.ip().to_string(),
            Address::Domain(host, _) => host.to_string(),
        };
        format!("{scheme}://{}", join_host_port(&host, self.server.port()))
    }
}
