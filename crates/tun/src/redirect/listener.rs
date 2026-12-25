use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use concord_common::addr::unmap;
use concord_common::{FlowKey, Network, Tasks};
use socket2::{Domain, Protocol, Socket, TcpKeepalive, Type};
use tokio::net::{TcpListener, TcpStream};

use crate::dns;
use crate::stack::{DnsConfig, FlowSink};

const KEEP_ALIVE_IDLE: Duration = Duration::from_secs(10 * 60);
const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(15);
const KEEP_ALIVE_PROBES: u32 = 9;

/// Both families on one port: the redirect rule of an `inet` table carries a single port.
pub(crate) fn bind() -> io::Result<TcpListener> {
    concord_platform::bind_wildcard(0, |addr| {
        let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
        if addr.is_ipv6() {
            socket.set_only_v6(false)?;
        }
        socket.bind(&addr.into())?;
        // Linux hands a listener's keep-alive on to every connection it accepts.
        let keepalive = TcpKeepalive::new()
            .with_time(KEEP_ALIVE_IDLE)
            .with_interval(KEEP_ALIVE_INTERVAL)
            .with_retries(KEEP_ALIVE_PROBES);
        socket.set_tcp_keepalive(&keepalive)?;
        socket.listen(concord_platform::LISTEN_BACKLOG)?;
        socket.set_nonblocking(true)?;
        TcpListener::from_std(socket.into())
    })
}

pub(crate) struct Handoff {
    pub sink: Arc<dyn FlowSink>,
    pub dns: Option<Arc<DnsConfig>>,
    pub tasks: Tasks,
}

impl Handoff {
    fn take(&self, stream: TcpStream, peer: SocketAddr) {
        let Some(flow) = flow_of(&stream, peer) else {
            return;
        };
        if let Some(dns) = &self.dns
            && dns.matcher.matches(flow.dst)
        {
            let handler = Arc::clone(&dns.handler);
            drop(self.tasks.spawn(dns::serve_tcp(stream, handler)));
            return;
        }
        let _ = stream.set_nodelay(true);
        self.sink.redirected(flow, Box::new(stream));
    }
}

fn flow_of(stream: &TcpStream, peer: SocketAddr) -> Option<FlowKey> {
    let local = stream.local_addr().ok()?;
    let original = concord_platform::original_dst(stream).ok()?;
    let plain = |addr: SocketAddr| SocketAddr::new(unmap(addr.ip()), addr.port());
    let dst = plain(original);
    // A connection made to the listener itself would be dialled back into it.
    if dst == plain(local) {
        return None;
    }
    Some(FlowKey {
        network: Network::Tcp,
        src: plain(peer),
        dst,
    })
}

pub(crate) async fn serve(listener: &TcpListener, handoff: &Handoff) -> Infallible {
    concord_platform::accept_loop(
        "auto-redirect",
        || listener.accept(),
        |(stream, peer)| handoff.take(stream, peer),
    )
    .await
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::disallowed_methods,
    reason = "test setup and assertions, and a loopback client"
)]
mod tests {
    use std::net::Ipv4Addr;

    use socket2::SockRef;

    use super::*;

    #[tokio::test]
    async fn a_connection_whose_client_vanished_is_probed_after_ten_minutes() {
        let listener = bind().unwrap();
        let address = (Ipv4Addr::LOCALHOST, listener.local_addr().unwrap().port());
        let (client, accepted) = tokio::join!(TcpStream::connect(address), listener.accept());
        let _client = client.unwrap();
        let (accepted, _) = accepted.unwrap();
        let socket = SockRef::from(&accepted);
        assert!(socket.keepalive().unwrap());
        assert_eq!(
            (
                socket.tcp_keepalive_time().unwrap(),
                socket.tcp_keepalive_interval().unwrap(),
                socket.tcp_keepalive_retries().unwrap(),
            ),
            (Duration::from_secs(600), Duration::from_secs(15), 9)
        );
    }
}
