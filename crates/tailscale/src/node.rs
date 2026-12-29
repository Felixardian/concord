//! Starts the node's tasks and stops them in order: packets first, then the state on disk and a
//! logout, and the control connection last.

use std::io;
use std::net::IpAddr;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use concord_common::{BoxStream, Tasks};
use tokio::sync::{mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;

use crate::control::{self, Control};
use crate::data::{self, Data, Inbound, Outbound};
use crate::dns::resolve;
use crate::peerapi::{PeerApi, Visitor, is_filtered};
use crate::types::{
    ControlCommand, Env, Install, Installed, LocalReport, Netmap, NodeConfig, NodeError, NodeView,
    Peer, PingReply, Reply, Traffic, WireCommand,
};

/// How long a stopping node goes on telling the control server so. The state it is writing is
/// waited for past this: nothing can recall that write.
const LEAVE_TIMEOUT: Duration = Duration::from_secs(8);
const COMMANDS: usize = 1;

/// A running node. Dropping it asks for the stop and waits for nothing; the tracker of the tasks
/// it was started on empties once everything has ended.
pub struct Node {
    control: mpsc::Sender<ControlCommand>,
    data: mpsc::Sender<WireCommand>,
    view: watch::Receiver<NodeView>,
    link: watch::Sender<u64>,
    install: watch::Receiver<Install>,
    env: Arc<dyn Env>,
    peer_api: Arc<PeerApi>,
    tasks: Tasks,
    outbound: Outbound,
    inbound: Option<Inbound>,
    ended: Option<oneshot::Receiver<NodeError>>,
    stop: CancellationToken,
}

impl Node {
    pub fn start(
        config: NodeConfig,
        env: Arc<dyn Env>,
        tasks: &Tasks,
        stop: CancellationToken,
    ) -> Node {
        let config = Arc::new(config);
        let (control_tx, control_rx) = mpsc::channel(COMMANDS);
        let (data_tx, data_rx) = mpsc::channel(COMMANDS);
        let (view_tx, view) = watch::channel(NodeView::default());
        let (link, link_rx) = watch::channel(0);
        let (install_tx, install_rx) = watch::channel(Install::default());
        let (installed_tx, installed_rx) = watch::channel(Installed::default());
        let (report_tx, report_rx) = watch::channel(LocalReport::default());
        let (polling_tx, polling) = watch::channel(false);
        let (ended_tx, ended) = oneshot::channel();
        let (outbound, inbound, queues) = data::queues();
        let control = Control {
            config,
            env: env.clone(),
            commands: control_rx,
            view: view_tx,
            install: install_tx,
            installed: installed_rx,
            report: report_rx,
            link: link_rx.clone(),
            polling: polling_tx,
            tasks: tasks.clone(),
        };
        let data = Data {
            env: env.clone(),
            commands: data_rx,
            install: install_rx.clone(),
            installed: installed_tx,
            report: report_tx,
            link: link_rx,
            polling,
            queues,
        };
        tasks.spawn_to_end(oversee(
            control,
            data,
            tasks.clone(),
            stop.clone(),
            ended_tx,
        ));
        Node {
            control: control_tx,
            data: data_tx,
            view,
            link,
            install: install_rx,
            env,
            peer_api: Arc::new(PeerApi::new()),
            tasks: tasks.clone(),
            outbound,
            inbound: Some(inbound),
            ended: Some(ended),
            stop,
        }
    }

    pub fn view(&self) -> watch::Receiver<NodeView> {
        self.view.clone()
    }

    pub fn outbound(&self) -> &Outbound {
        &self.outbound
    }

    pub fn take_inbound(&mut self) -> Option<Inbound> {
        self.inbound.take()
    }

    /// Resolves, once, with why a node nobody stopped has ended. A sender gone without a reason
    /// is a stop, or a task that panicked.
    pub fn take_ended(&mut self) -> Option<oneshot::Receiver<NodeError>> {
        self.ended.take()
    }

    pub fn link_changed(&self) {
        self.link
            .send_modify(|changes| *changes = changes.wrapping_add(1));
    }

    pub fn login(&self) -> impl Future<Output = Result<(), NodeError>> + Send + use<> {
        ask(self.control.clone(), ControlCommand::Login)
    }

    pub fn logout(&self) -> impl Future<Output = Result<(), NodeError>> + Send + use<> {
        ask(self.control.clone(), ControlCommand::Logout)
    }

    pub fn ping(
        &self,
        to: IpAddr,
    ) -> impl Future<Output = Result<PingReply, NodeError>> + Send + use<> {
        ask(self.data.clone(), move |reply| WireCommand::Ping {
            to,
            reply,
        })
    }

    pub fn query_dns(
        &self,
        query: Vec<u8>,
    ) -> impl Future<Output = io::Result<Vec<u8>>> + Send + use<> {
        let (env, map) = (self.env.clone(), self.install.borrow().map.clone());
        let stop = self.stop.clone();
        async move {
            let map = map.ok_or(io::ErrorKind::NotConnected)?;
            let in_tailnet = |ip| reaches(&map, ip);
            let resolving = resolve(&map.dns, &*env, &query, &in_tailnet);
            let reply = stop.run_until_cancelled(resolving).await;
            reply
                .ok_or(io::ErrorKind::NotConnected)?
                .map_err(io::Error::other)
        }
    }

    /// Serves `PeerAPI` to the peer at `remote` until either end closes or the node stops.
    /// `false`: no peer has that address, and the connection is dropped.
    pub fn serve_peerapi(&self, conn: BoxStream, remote: IpAddr) -> bool {
        let Some(map) = self.install.borrow().map.clone() else {
            return false;
        };
        let holds = |peer: &Peer| peer.addrs.iter().any(|net| net.contains(remote));
        let Some(peer) = map.peers.iter().find(|peer| holds(peer)).cloned() else {
            return false;
        };
        let (env, api, stop) = (self.env.clone(), self.peer_api.clone(), self.stop.clone());
        let install = self.install.clone();
        self.tasks.spawn(async move {
            let current = || install.borrow().map.clone();
            let own = map.own.addrs.iter().map(|&addr| match addr {
                IpAddr::V4(_) => peer.masquerade_v4.map_or(addr, IpAddr::V4),
                IpAddr::V6(_) => peer.masquerade_v6.map_or(addr, IpAddr::V6),
            });
            let visitor = Visitor {
                own: own.collect(),
                owner: peer.owner,
                withheld: &|name| current().is_none_or(|map| is_filtered(&map.withheld, name)),
                in_tailnet: &|ip| current().is_some_and(|map| reaches(&map, ip)),
            };
            let served = stop.run_until_cancelled(api.serve(conn, &visitor, &*env));
            if let Some(Err(err)) = served.await {
                tracing::debug!("[Tailscale] a peer's PeerAPI connection failed: {err}");
            }
        });
        true
    }

    pub fn traffic(&self) -> impl Future<Output = Result<Vec<Traffic>, NodeError>> + Send + use<> {
        ask(self.data.clone(), WireCommand::Traffic)
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

fn reaches(map: &Netmap, ip: IpAddr) -> bool {
    let mut nets = map
        .peers
        .iter()
        .flat_map(|peer| peer.addrs.iter().chain(&peer.routes));
    map.own.addrs.contains(&ip) || nets.any(|net| net.contains(ip))
}

async fn ask<C, T>(
    to: mpsc::Sender<C>,
    command: impl FnOnce(Reply<T>) -> C,
) -> Result<T, NodeError> {
    let gone = || NodeError::Retry(io::ErrorKind::BrokenPipe.into());
    let (reply, answer) = oneshot::channel();
    to.send(command(reply)).await.map_err(|_| gone())?;
    answer.await.map_err(|_| gone())?
}

/// Owns both halves until they are gone. The control half runs inside it: a task of its own on
/// `tasks` would be dropped where it stands by the very stop it has to answer.
async fn oversee(
    control: Control,
    data: Data,
    tasks: Tasks,
    stop: CancellationToken,
    ended: oneshot::Sender<NodeError>,
) {
    let packets = CancellationToken::new();
    let connected = CancellationToken::new();
    let leave = CancellationToken::new();
    let _packets_guard = packets.clone().drop_guard();
    let _connected_guard = connected.clone().drop_guard();
    let (data_tasks, data_tracker) = tasks.child_scope(packets.clone());
    let mut carrying = data_tasks.spawn_returning(data::run(data, data_tasks.clone()));
    let mut controlling = pin!(control::run(control, connected.clone(), leave.clone()));

    let mut left = false;
    let failed = tokio::select! {
        () = stop.cancelled() => None,
        res = &mut controlling => {
            left = true;
            res.err()
        }
        res = &mut carrying => match res {
            Ok(None) => None,
            Ok(Some(Err(err))) => Some(err),
            Ok(Some(Ok(()))) | Err(_) => {
                Some(NodeError::Fatal("the node's packet task ended".into()))
            }
        },
    };
    if let Some(err) = failed {
        let _ = ended.send(err);
    }

    packets.cancel();
    data_tracker.close();
    leave.cancel();
    if !left
        && tokio::time::timeout(LEAVE_TIMEOUT, &mut controlling)
            .await
            .is_err()
    {
        tracing::debug!("[Tailscale] gave up telling the control server of the stop");
        connected.cancel();
        let _ = controlling.await;
    }
    connected.cancel();
    data_tracker.wait().await;
}
