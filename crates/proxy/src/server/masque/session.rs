use std::io;
use std::net::IpAddr;
use std::sync::Arc;

use concord_common::InboundKind;
use concord_common::serve::HANDSHAKE_TIMEOUT;
use concord_transport::connect::Tunnel;
use gotatun::packet::Packet;
use tokio::sync::mpsc;
use tokio::time::timeout;

use super::port::{Client, Leaving};
use super::{Admitted, Lease, Tunnels};
use crate::connect_ip::address::{Assigned, Control};
use crate::connect_ip::capsule::decrement_hop;
use crate::connect_ip::icmp::{self, Head, Reason};
use crate::connect_ip::link::{Datagrams, Dialect, Inbox, LinkSend, link};
use crate::server::connect::Session;

impl Session<Tunnels> {
    pub(super) fn open(&self, admitted: Admitted, tunnel: Tunnel) {
        let Admitted {
            user,
            routes,
            lease,
        } = admitted;
        let (src, name) = (self.peer.src, self.cx.name.clone());
        let shared = |(conn, stream)| Datagrams::shared(conn, stream, &self.shared);
        let Ok(datagrams) = tunnel.datagrams.map(shared).transpose() else {
            return;
        };
        tracing::info!(
            "listener {name}: tunnel from {src} user {:?} has {:?}",
            user.as_deref().unwrap_or_default(),
            lease.addresses
        );
        let inbound = self.cx.inbound(InboundKind::Masque, self.peer.local, user);
        let (client, leaving) = Client::new(inbound, routes.clone());
        for &addr in &lease.addresses {
            self.server.clients.insert(addr, client.clone());
        }
        let (answers, asked) = mpsc::channel(1);
        let inbox = Arrivals {
            arriving: self.server.stack(&self.cx),
            lease,
            client,
            answers,
        };
        let (mut send, recv) = link(tunnel.stream, datagrams, Dialect::Standard);
        self.cx.tasks.spawn(async move {
            let opening = [
                Control::Assign(inbox.assigned(&[])),
                Control::Routes(routes),
            ];
            let ended = tokio::select! {
                ended = recv.run(&inbox) => ended,
                Err(ended) = deliver(&mut send, opening, asked, leaving, &inbox) => ended,
            };
            tracing::debug!("listener {name}: tunnel from {src} ended: {ended}");
            drop(inbox);
            let _ = timeout(HANDSHAKE_TIMEOUT, send.close()).await;
        });
    }
}

/// Writes what goes to the client, until that fails.
async fn deliver(
    send: &mut LinkSend,
    opening: [Control; 2],
    mut asked: mpsc::Receiver<Control>,
    mut leaving: Leaving,
    inbox: &Arrivals,
) -> io::Result<()> {
    for control in &opening {
        send.control(control).await?;
    }
    let own = inbox.lease.server.clients.own();
    let mut batch = Vec::new();
    loop {
        tokio::select! {
            Some(control) = asked.recv() => send.control(&control).await?,
            () = leaving.recv(&mut batch) => {
                for packet in batch.drain(..) {
                    if let Some(error) = send.packet(packet, own).await? {
                        inbox.return_to_sender(error);
                    }
                }
                send.flush().await?;
            }
        }
    }
}

struct Arrivals {
    lease: Lease,
    client: Arc<Client>,
    arriving: mpsc::Sender<Packet>,
    answers: mpsc::Sender<Control>,
}

enum Way {
    Stack,
    Client(Arc<Client>),
    Nowhere,
    Refused(Reason),
}

impl Arrivals {
    fn way(&self, head: &Head, protocol: u8) -> Way {
        let server = &self.lease.server;
        if !self.lease.addresses.contains(&head.src) {
            return Way::Refused(Reason::SourcePolicy);
        }
        if stays_on_link(head.dst) {
            return Way::Nowhere;
        }
        if !self.client.reaches(head.dst, protocol) {
            return Way::Refused(Reason::NoRoute);
        }
        match server.clients.get(head.dst) {
            Some(client) if client.accepts(head.src, protocol) => Way::Client(client),
            Some(_) => Way::Refused(Reason::NoRoute),
            None if server.clients.is_server(head.dst) => Way::Stack,
            None if server.pools.iter().any(|pool| pool.contains(head.dst)) => {
                Way::Refused(Reason::AddressUnreachable)
            }
            None => Way::Stack,
        }
    }

    /// The ICMP error for a packet too long for this client goes to who sent that packet.
    fn return_to_sender(&self, error: Packet) {
        let Some(head) = icmp::head(&error) else {
            return;
        };
        match self.lease.server.clients.get(head.dst) {
            Some(client) => client.send(&error),
            None => {
                let _ = self.arriving.try_send(error);
            }
        }
    }

    /// The addresses of this client, each as the answer to the first request of its version.
    fn assigned(&self, asked: &[Assigned]) -> Vec<Assigned> {
        let mut left = self.lease.addresses.clone();
        let mut answers = Vec::with_capacity(asked.len() + left.len());
        for request in asked {
            let v4 = request.prefix.is_ipv4();
            let found = left.iter().position(|addr| addr.is_ipv4() == v4);
            answers.push(match found.map(|at| left.remove(at)) {
                Some(addr) => Assigned {
                    id: request.id,
                    prefix: addr.into(),
                },
                None => Assigned::unspecified(request.id, v4),
            });
        }
        let unasked = |addr: IpAddr| Assigned {
            id: 0,
            prefix: addr.into(),
        };
        answers.extend(left.into_iter().map(unasked));
        answers
    }
}

impl Inbox for Arrivals {
    async fn packet(&self, mut packet: Packet) -> io::Result<()> {
        let Some(head) = icmp::head(&packet) else {
            return Ok(());
        };
        let Some(protocol) = head.protocol else {
            return Ok(());
        };
        let reason = match self.way(&head, protocol) {
            Way::Nowhere => return Ok(()),
            Way::Stack => {
                let sent = self.arriving.send(packet).await;
                return sent.map_err(|_| io::Error::other("the IP stack has ended"));
            }
            Way::Client(client) => {
                if decrement_hop(&mut packet) {
                    client.send(&packet);
                    return Ok(());
                }
                Reason::HopLimit
            }
            Way::Refused(reason) => reason,
        };
        if let Some(error) = icmp::error(&packet, reason, self.lease.server.clients.own()) {
            self.client.send(&error);
        }
        Ok(())
    }

    /// Routes a client advertises are not taken up: no traffic goes to networks behind one.
    async fn control(&self, control: Control) -> io::Result<()> {
        let Control::Request(asked) = control else {
            return Ok(());
        };
        let answer = Control::Assign(self.assigned(&asked));
        let sent = self.answers.send(answer).await;
        sent.map_err(|_| io::ErrorKind::BrokenPipe.into())
    }
}

/// Link-local unicast and the multicast scopes that no router passes on.
fn stays_on_link(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(addr) => addr.is_link_local() || matches!(addr.octets(), [224, 0, 0, _]),
        IpAddr::V6(addr) => {
            addr.is_unicast_link_local() || matches!(addr.segments()[0] & 0xff0f, 0xff01 | 0xff02)
        }
    }
}
