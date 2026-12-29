//! The node as the rest of the mesh drives it: typed requests, the receive side of a stack, and
//! what the node shows turned into what a slot takes.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::pin;
use std::sync::Arc;

use concord_common::mesh::{MeshLogin, MeshPath, MeshPing, PEERAPI_PORT};
use concord_common::{BoxStream, Tasks};
use concord_proxy::stack::{DirectRx, Stack};
use concord_tailscale::{
    Digest, Env, IdentityEpoch, Inbound, LoginPhase, Node, NodeConfig, NodeError, NodeView,
    PingPath, Started, Traffic,
};
use tokio::sync::{Notify, oneshot, watch};
use tokio_util::sync::CancellationToken;

/// The stack the mesh is to have.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) enum Wanted {
    #[default]
    Idle,
    NeedsLogin(MeshLogin),
    /// A stack of another epoch replaces one on the same addresses.
    Run {
        addrs: Vec<IpAddr>,
        epoch: IdentityEpoch,
    },
}

impl Wanted {
    fn of(view: &NodeView) -> Self {
        let login = match &view.login {
            LoginPhase::Idle if view.addrs.is_empty() => return Self::Idle,
            LoginPhase::Idle => {
                return Self::Run {
                    addrs: view.addrs.clone(),
                    epoch: view.epoch,
                };
            }
            LoginPhase::Fetching => MeshLogin::Fetching,
            LoginPhase::Ready(url) => MeshLogin::Ready(url.clone()),
            LoginPhase::Failed(why) => MeshLogin::Failed(why.clone()),
        };
        Self::NeedsLogin(login)
    }
}

/// Where a node's news goes. Each call is made for a change only, from one task.
pub(crate) trait Sink: Send + Sync + 'static {
    fn digest(&self, digest: Arc<Digest>);
    fn complaint(&self, complaint: Option<String>);
    fn wanted(&self, wanted: Wanted);
    /// A node nobody stopped has ended. Called once at most, and last.
    fn ended(&self, reason: String);
}

/// A running node. No method waits, and the futures returned hold nothing of it, so a caller
/// makes one under its own lock and awaits it outside.
pub(crate) struct TailnetNode {
    node: Node,
    /// The identity of the stack that opens the receive side next.
    stack_epoch: watch::Sender<IdentityEpoch>,
}

impl TailnetNode {
    /// `sink` is told what the node shows until it stops.
    pub(crate) fn start(
        name: Arc<str>,
        config: NodeConfig,
        env: Arc<dyn Env>,
        tasks: &Tasks,
        stop: &CancellationToken,
        sink: Arc<dyn Sink>,
    ) -> (Self, Box<dyn DirectRx>) {
        let stop = stop.child_token();
        let Started {
            node,
            inbound,
            ended,
        } = Node::start(config, env, tasks, stop.clone());
        tasks.spawn(follow(name, node.view(), ended, stop, sink));
        let stack_epoch = watch::Sender::new(IdentityEpoch::default());
        let rx = NodeRx {
            inbound,
            epoch: stack_epoch.subscribe(),
        };
        let node = Self { node, stack_epoch };
        (node, Box::new(rx))
    }

    /// Names the identity of the stack about to be wired, before it takes the receive side.
    pub(crate) fn attach_for(&self, epoch: IdentityEpoch) {
        self.stack_epoch.send_replace(epoch);
    }

    /// Under the identity of the stack that is wired: none is before the last one has ended.
    pub(crate) fn send_gso<'p>(
        &self,
        packets: impl IntoIterator<Item = (&'p [u8], u16)>,
    ) -> Option<usize> {
        let epoch = *self.stack_epoch.borrow();
        self.node.outbound().send(epoch, packets)
    }

    /// Ends once the node takes packets again.
    pub(crate) fn room(&self) -> impl Future<Output = ()> + Send + use<> {
        let queue = self.node.outbound().clone();
        async move { queue.writable().await }
    }

    pub(crate) fn query_dns(
        &self,
        query: &[u8],
    ) -> impl Future<Output = io::Result<Vec<u8>>> + Send + use<> {
        self.node.query_dns(query.to_vec())
    }

    pub(crate) fn serve_peerapi(&self, conn: BoxStream, remote: SocketAddr) {
        self.node.serve_peerapi(conn, remote.ip());
    }

    pub(crate) fn login(&self) -> impl Future<Output = io::Result<()>> + Send + use<> {
        let asked = self.node.login();
        async move { asked.await.map_err(io_error) }
    }

    pub(crate) fn logout(&self) -> impl Future<Output = io::Result<()>> + Send + use<> {
        let asked = self.node.logout();
        async move { asked.await.map_err(io_error) }
    }

    pub(crate) fn ping(
        &self,
        to: IpAddr,
    ) -> impl Future<Output = io::Result<MeshPing>> + Send + use<> {
        let asked = self.node.ping(to);
        async move {
            let reply = asked.await.map_err(io_error)?;
            let path = match reply.path {
                PingPath::Direct(addr) => MeshPath::Direct(addr.to_string()),
                PingPath::Relay(region) => MeshPath::Relay(region),
            };
            Ok(MeshPing {
                latency: reply.latency,
                path,
            })
        }
    }

    pub(crate) fn traffic(&self) -> impl Future<Output = io::Result<Vec<Traffic>>> + Send + use<> {
        let asked = self.node.traffic();
        async move {
            let mut counts = asked.await.map_err(io_error)?;
            counts.sort_by(|a, b| a.id.cmp(&b.id));
            Ok(counts)
        }
    }

    pub(crate) fn link_changed(&self) {
        self.node.link_changed();
    }
}

/// Hands `take` the connections peers open to the node's `PeerAPI` on `stack`, until the stack
/// stops.
pub(crate) fn listen_peerapi(
    stack: &Stack,
    tasks: &Tasks,
    take: impl Fn(BoxStream, SocketAddr) + Send + 'static,
) {
    let mut peers = stack.listen_tcp(PEERAPI_PORT);
    tasks.spawn(async move {
        while let Some(peer) = peers.recv().await {
            let remote = peer.peer_addr();
            take(Box::new(peer), remote);
        }
    });
}

fn io_error(err: NodeError) -> io::Error {
    match err {
        NodeError::Retry(err) => err,
        NodeError::NeedsLogin(why) => io::Error::new(io::ErrorKind::PermissionDenied, why),
        NodeError::Fatal(why) => io::Error::other(why),
    }
}

struct NodeRx {
    inbound: Inbound,
    epoch: watch::Receiver<IdentityEpoch>,
}

impl DirectRx for NodeRx {
    /// A stack of an identity that is over opens nothing and is replaced by the view's news.
    fn open(&mut self) {
        let epoch = *self.epoch.borrow();
        if !self.inbound.open(epoch) {
            tracing::debug!("[Tailscale] a stack opened after its identity was over");
        }
    }

    fn close(&mut self) {
        self.inbound.close();
    }

    fn drain_batches(&mut self, visit: &mut dyn FnMut(&[&[u8]])) {
        self.inbound.drain(visit);
    }

    fn wake(&self) -> Arc<Notify> {
        self.inbound.wake()
    }

    fn prepare_park(&mut self) -> bool {
        self.inbound.prepare_park()
    }
}

/// What the sink was last told.
#[derive(Default)]
struct Shown {
    digest: Arc<Digest>,
    complaint: Option<String>,
    wanted: Wanted,
}

impl Shown {
    /// The digest goes first, so a stack comes up with its names and routes already claimed.
    fn tell(&mut self, name: &str, view: &NodeView, sink: &dyn Sink) {
        if view.digest != self.digest {
            if view.digest.state != self.digest.state {
                tracing::info!("[Tailscale]({name}) state: {:?}", view.digest.state);
            }
            self.digest = view.digest.clone();
            sink.digest(view.digest.clone());
        }
        if view.complaint != self.complaint {
            if let Some(why) = &view.complaint {
                tracing::warn!("[Tailscale]({name}) {why}");
            }
            self.complaint.clone_from(&view.complaint);
            sink.complaint(view.complaint.clone());
        }
        let wanted = Wanted::of(view);
        if wanted != self.wanted {
            match &wanted {
                Wanted::NeedsLogin(MeshLogin::Ready(_)) => {
                    tracing::warn!("[Tailscale]({name}) needs a login; its status has the link");
                }
                Wanted::NeedsLogin(MeshLogin::Failed(why)) => {
                    tracing::warn!("[Tailscale]({name}) login failed: {why}");
                }
                _ => {}
            }
            self.wanted = wanted.clone();
            sink.wanted(wanted);
        }
    }
}

async fn follow(
    name: Arc<str>,
    mut view: watch::Receiver<NodeView>,
    ended: oneshot::Receiver<NodeError>,
    stop: CancellationToken,
    sink: Arc<dyn Sink>,
) {
    let mut shown = Shown::default();
    let mut ended = pin!(ended);
    let why = loop {
        tokio::select! {
            biased;
            () = stop.cancelled() => return,
            why = &mut ended => break why,
            Ok(()) = view.changed() => {
                let next = view.borrow_and_update().clone();
                shown.tell(&name, &next, &*sink);
            }
        }
    };
    if stop.is_cancelled() {
        return;
    }
    // Without a reason and without a stop, a task of the node panicked.
    let why = why.map_or_else(
        |_| "tailscale node ended unexpectedly".to_string(),
        |err| err.to_string(),
    );
    tracing::warn!("[Tailscale]({name}) stopped: {why}");
    sink.ended(why);
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::time::Duration;

    use concord_common::SockOpts;
    use concord_common::sync::lock;
    use concord_platform::HomeDir;
    use concord_tailscale::{BackendState, Secret};
    use concord_tls::TrustStore;

    use super::*;
    use crate::slot::GenerationEnv;
    use crate::tailnet::NodeEnv;
    use crate::testing::{Tracked, test_env, test_host};

    /// A node that reaches nothing and keeps nothing on disk.
    fn cut_off_node(tasks: &Tasks, stop: &CancellationToken) -> (TailnetNode, Box<dyn DirectRx>) {
        let env = NodeEnv::new(
            None,
            GenerationEnv::new(test_env(), SockOpts::default()),
            TrustStore::new(&[], Vec::new()),
            test_host().sockets,
        );
        let config = NodeConfig {
            hostname: "test".into(),
            auth_key: Secret::default(),
            control_url: "http://127.0.0.1:9".into(),
            home: Arc::new(HomeDir::new(std::env::temp_dir())),
            state_dir: std::env::temp_dir().join("concord-mesh-unused"),
            ephemeral: true,
            accept_routes: false,
            exit_node: String::new(),
            exit_node_allow_lan_access: false,
        };
        let sink = Arc::new(Told::default());
        TailnetNode::start("ts".into(), config, Arc::new(env), tasks, stop, sink)
    }

    #[tokio::test]
    async fn the_receive_side_opens_the_queues_for_the_stack_that_takes_it() {
        let tracked = Tracked::new();
        let (node, mut rx) = cut_off_node(&tracked.tasks, &tracked.token);
        let epoch = IdentityEpoch::default();
        let packet = [0u8; 20];
        let send = |node: &TailnetNode| node.send_gso([(&packet[..], 0)]);
        assert_eq!(send(&node), Some(0));

        node.attach_for(epoch);
        rx.open();
        assert_eq!(send(&node), Some(1));
        assert!(!rx.prepare_park());
        let mut seen = 0;
        rx.drain_batches(&mut |batch| seen += batch.len());
        assert_eq!(seen, 0);
        assert!(Arc::ptr_eq(&rx.wake(), &rx.wake()));
        rx.close();

        tracked.token.cancel();
        tracked.tracker.close();
        tokio::time::timeout(Duration::from_secs(10), tracked.tracker.wait())
            .await
            .unwrap();
    }

    #[derive(Default)]
    struct Told(Mutex<Vec<String>>, Mutex<Vec<Wanted>>);

    impl Sink for Told {
        fn digest(&self, digest: Arc<Digest>) {
            lock(&self.0).push(format!("digest {:?}", digest.state));
        }

        fn complaint(&self, complaint: Option<String>) {
            lock(&self.0).push(format!("complaint {complaint:?}"));
        }

        fn wanted(&self, wanted: Wanted) {
            lock(&self.0).push("wanted".into());
            lock(&self.1).push(wanted);
        }

        fn ended(&self, reason: String) {
            lock(&self.0).push(format!("ended {reason}"));
        }
    }

    #[test]
    fn a_view_tells_only_what_changed_the_digest_first() {
        let told = Told::default();
        let mut shown = Shown::default();
        shown.tell("ts", &NodeView::default(), &told);
        assert!(lock(&told.0).is_empty());

        let running = NodeView {
            digest: Arc::new(Digest {
                state: BackendState::Running,
                ..Digest::default()
            }),
            addrs: vec![[100, 64, 0, 2].into()],
            complaint: Some("slow".into()),
            ..NodeView::default()
        };
        shown.tell("ts", &running, &told);
        shown.tell("ts", &running, &told);
        assert_eq!(
            *lock(&told.0),
            ["digest Running", "complaint Some(\"slow\")", "wanted"]
        );

        let expired = NodeView {
            login: LoginPhase::Ready("https://login.test/a".into()),
            addrs: Vec::new(),
            ..running.clone()
        };
        shown.tell("ts", &expired, &told);
        let logged_out = NodeView {
            login: LoginPhase::Idle,
            ..expired
        };
        shown.tell("ts", &logged_out, &told);
        assert_eq!(
            *lock(&told.1),
            [
                Wanted::Run {
                    addrs: running.addrs.clone(),
                    epoch: IdentityEpoch::default(),
                },
                Wanted::NeedsLogin(MeshLogin::Ready("https://login.test/a".into())),
                Wanted::Idle,
            ]
        );
    }

    #[tokio::test]
    async fn an_ended_node_is_reported_once_and_a_stopped_one_not_at_all() {
        for (stopped, expected) in [(false, vec!["ended no key".to_string()]), (true, vec![])] {
            let told = Arc::new(Told::default());
            let (_view, watching) = watch::channel(NodeView::default());
            let (end, ended) = oneshot::channel();
            let stop = CancellationToken::new();
            if stopped {
                stop.cancel();
            }
            assert!(end.send(NodeError::Fatal("no key".into())).is_ok());
            follow("ts".into(), watching, ended, stop, told.clone()).await;
            assert_eq!(*lock(&told.0), expected);
        }
    }
}
