use std::io;
use std::sync::Arc;

use concord_common::{BoxStream, DialCx, Tasks};
use concord_config::proxy::MasqueNetwork;
use gotatun::packet::Packet;
use tokio_util::sync::{CancellationToken, ReusableBoxFuture};

use super::body::{Body, Sent};
use super::config::Config;
use super::h3::Client;
use super::{capsule, datagram};
use crate::connect_ip::address::{Control, everywhere, ranges};
#[cfg(test)]
pub(super) use crate::connect_ip::link::ip_packet;
use crate::connect_ip::link::{Datagrams, Dialect, Inbox, LinkRecv, LinkSend, link};
use crate::stack::net::{StackTunnel, TunnelNet};
use crate::stack::{Stack, StackConfig, StackDriver, StackRecv, StackSend};

#[cfg(test)]
#[path = "tests/send_h3.rs"]
mod send_h3;
#[cfg(test)]
pub(super) use self::send_h3::send_h3;

pub(super) struct Tunnel {
    net: TunnelNet,
    stop: CancellationToken,
    _driver: StackDriver,
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

impl StackTunnel for Tunnel {
    fn net(&self) -> &TunnelNet {
        &self.net
    }

    fn usable(&self) -> bool {
        !self.stop.is_cancelled()
    }
}

impl Tunnel {
    pub(super) fn close(&self) {
        self.stop.cancel();
    }

    pub(super) async fn connect(config: &Config, cx: &DialCx<'_>) -> io::Result<Arc<Self>> {
        let capsules = config.network == MasqueNetwork::H2;
        let (stream, datagrams): (BoxStream, _) = if capsules {
            (super::h2::connect(config, cx).await?, None)
        } else {
            let client = Client::connect(config, cx).await?;
            let stream = client.request(config, None).await?;
            let id = stream.id().into_inner();
            let datagrams = Datagrams::new(client.quic.conn.clone(), id)?;
            let mut body = Body::new(stream, client);
            let (kind, routes) = Control::Routes(ranges(&everywhere(), 0)).encode()?;
            capsule::send(&mut body, kind, &routes).await?;
            (Box::new(body), Some(datagrams))
        };
        let mtu = config.mtu;
        let tasks = &config.link.tasks;
        let wired = Stack::start_framed(
            &StackConfig {
                addrs: config.addrs.clone(),
                mtu,
            },
            datagram::HEADER_MAX,
            config.tcp_buffers,
            tasks,
        );
        let (send, recv) = link(stream, datagrams, Dialect::Cloudflare { mtu });
        let stop = tasks.child_token();
        let operation = Operation::Send {
            outgoing: wired.recv,
            incoming: wired.send.clone(),
            link: send,
            capsules,
        };
        spawn_io(operation, &stop, tasks);
        let operation = Operation::Recv {
            incoming: ToStack(wired.send),
            link: recv,
        };
        spawn_io(operation, &stop, tasks);
        Ok(Arc::new(Self {
            net: TunnelNet::new(
                wired.stack,
                &config.dns,
                config.link.egress.version(),
                config.congestion,
            ),
            stop,
            _driver: wired.driver,
        }))
    }
}

enum Operation {
    Send {
        outgoing: StackRecv,
        incoming: StackSend,
        link: LinkSend,
        capsules: bool,
    },
    Recv {
        incoming: ToStack,
        link: LinkRecv,
    },
}

// A single concrete future shares Tokio's task machinery across MASQUE background work.
enum Task {
    Io {
        operation: Operation,
        stop: CancellationToken,
    },
    Finish {
        sending: ReusableBoxFuture<'static, Sent>,
        client: Arc<Client>,
    },
}

async fn drive(task: Task) {
    match task {
        Task::Io { operation, stop } => match operation {
            Operation::Send {
                outgoing,
                incoming,
                mut link,
                capsules: false,
            } => {
                tokio::select! {
                    () = stop.cancelled() => {}
                    _ = send::<false>(outgoing, &incoming, &mut link) => { stop.cancel(); }
                }
            }
            Operation::Send {
                outgoing,
                incoming,
                mut link,
                capsules: true,
            } => {
                tokio::select! {
                    () = stop.cancelled() => {}
                    _ = send::<true>(outgoing, &incoming, &mut link) => { stop.cancel(); }
                }
            }
            Operation::Recv { incoming, link } => {
                tokio::select! {
                    () = stop.cancelled() => {}
                    _ = link.run(&incoming) => { stop.cancel(); }
                }
            }
        },
        Task::Finish { sending, client } => {
            let (mut stream, result) = sending.await;
            if result.is_ok() {
                let _ = stream.finish().await;
            }
            drop(client);
        }
    }
}

fn spawn_io(operation: Operation, stop: &CancellationToken, tasks: &Tasks) {
    tasks.spawn(drive(Task::Io {
        operation,
        stop: stop.clone(),
    }));
}

pub(super) fn finish_write(sending: ReusableBoxFuture<'static, Sent>, client: Arc<Client>) {
    let tasks = client.tasks.clone();
    tasks.spawn(drive(Task::Finish { sending, client }));
}

async fn send<const CAPSULES: bool>(
    mut outgoing: StackRecv,
    incoming: &StackSend,
    link: &mut LinkSend,
) -> io::Result<()> {
    let mut packets = Vec::with_capacity(1);
    loop {
        outgoing.recv_many(&mut packets, 1).await?;
        for mut packet in packets.drain(..) {
            if !forwardable(&mut packet) {
                continue;
            }
            if let Some(too_big) = link.packet(packet, &[]).await? {
                incoming.offer(too_big);
            }
        }
        if CAPSULES && outgoing.is_empty() {
            link.flush().await?;
        }
    }
}

fn forwardable(packet: &mut Packet) -> bool {
    packet
        .get_mut(datagram::HEADER_MAX..)
        .is_some_and(capsule::decrement_hop)
}

struct ToStack(StackSend);

impl Inbox for ToStack {
    async fn packet(&self, packet: Packet) -> io::Result<()> {
        match packet.try_into_ip() {
            Ok(packet) => self.0.push(packet.into_bytes()).await,
            Err(_) => Ok(()),
        }
    }

    async fn control(&self, _: Control) -> io::Result<()> {
        Ok(())
    }
}
