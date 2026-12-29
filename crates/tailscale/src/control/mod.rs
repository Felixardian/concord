//! The control server's client. One task owns the login, the keys, the state on disk and the
//! network map; the others read what it publishes.

mod connect;
mod feed;
mod keys;
mod map;
mod netmap;
mod pings;
mod providers;
mod records;
mod register;
mod rules;
mod sign_in;
mod tailnet_lock;

use std::sync::Arc;
use std::time::Duration;

use concord_common::Tasks;
use concord_common::mesh::MeshLogin;
use time::OffsetDateTime;
use tokio::sync::{mpsc, watch};
use tokio::time::{Instant, sleep_until, timeout};
use tokio_util::sync::CancellationToken;
use ts_keys::MachineKeyPair;

use self::connect::{ControlUrl, Session};
use self::feed::{Backoff, Fed, Feed};
use self::map::Tailnet;
use self::netmap::LastExit;
use self::pings::Pings;
use self::sign_in::Joined;
use self::tailnet_lock::TailnetLock;
use crate::digest::Digest;
use crate::dns::Connections;
use crate::state::{Change, Profile, Store};
use crate::types::{
    BackendState, ControlCommand, Env, IdentityEpoch, Install, Installed, LocalReport, Netmap,
    NodeConfig, NodeError, NodeId, NodeView, Secret,
};

/// How long a stopping ephemeral node tries to take itself off the tailnet, as Go does.
const GOODBYE_TIMEOUT: Duration = Duration::from_secs(5);
/// Of one request the user waits for.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

pub(crate) struct Control {
    pub(crate) config: Arc<NodeConfig>,
    pub(crate) env: Arc<dyn Env>,
    pub(crate) commands: mpsc::Receiver<ControlCommand>,
    pub(crate) view: watch::Sender<NodeView>,
    pub(crate) install: watch::Sender<Install>,
    pub(crate) installed: watch::Receiver<Installed>,
    pub(crate) report: watch::Receiver<LocalReport>,
    pub(crate) link: watch::Receiver<u64>,
    /// Whether the server would hear of a new home relay.
    pub(crate) polling: watch::Sender<bool>,
    pub(crate) doh: Arc<Connections>,
    /// For blocking work on the state files, which outlives every token.
    pub(crate) tasks: Tasks,
}

/// Returns once `leave` is cancelled, a write under way has finished and an ephemeral node has
/// logged out; `connected` cuts the network part of that short.
pub(crate) async fn run(
    control: Control,
    connected: CancellationToken,
    leave: CancellationToken,
) -> Result<(), NodeError> {
    let (connections, open_connections) = control.tasks.child_scope(connected.clone());
    let (mut actor, mut commands) = Actor::new(control, connections);
    let result = tokio::select! {
        biased;
        () = leave.cancelled() => Ok(None),
        res = actor.read_state() => res.map(Some),
    };
    let result = match result {
        Ok(Some(mut open)) => {
            let result = tokio::select! {
                biased;
                () = leave.cancelled() => Ok(()),
                res = actor.steps(&mut open, &mut commands) => res,
            };
            if result.is_ok() && open.reach.config.ephemeral {
                tokio::select! {
                    () = connected.cancelled() => {}
                    _ = timeout(GOODBYE_TIMEOUT, open.goodbye()) => {}
                }
            }
            result
        }
        Ok(None) => Ok(()),
        Err(err) => Err(err),
    };
    connected.cancel();
    open_connections.close();
    open_connections.wait().await;
    result
}

/// What it takes to reach the control server; a login and a poll each hold their own.
#[derive(Clone)]
struct Reach {
    config: Arc<NodeConfig>,
    env: Arc<dyn Env>,
    server: ControlUrl,
    machine: MachineKeyPair,
    connections: Tasks,
    report: watch::Receiver<LocalReport>,
    link: watch::Receiver<u64>,
    /// Empty without Tailnet Lock.
    lock_head: watch::Receiver<String>,
    polling: watch::Sender<bool>,
    /// For blocking work on the state files.
    tasks: Tasks,
}

impl Reach {
    async fn open(&self) -> Result<Session, NodeError> {
        // Large enough unboxed to exhaust a worker's stack in a debug build.
        let opening = Session::open(&*self.env, &self.server, &self.machine, &self.connections);
        Box::pin(opening).await
    }

    async fn log_out(&self, profile: &Profile) -> Result<(), NodeError> {
        let Some(key) = &profile.node_key else {
            return Ok(());
        };
        let lock_key = profile.lock_key.as_ref().and_then(keys::lock_key);
        let lock_public = lock_key.as_ref().map(keys::lock_public);
        let session = self.open().await?;
        let host = feed::hostinfo(self);
        register::logout(&session, key, lock_public.as_deref(), &host).await
    }
}

enum Step {
    SignIn {
        /// The user wants a link, and not another try of the auth key.
        asked: bool,
        /// The key on file is of no more use.
        fresh: bool,
    },
    Follow(Box<Joined>),
}

struct Actor {
    config: Arc<NodeConfig>,
    env: Arc<dyn Env>,
    view: watch::Sender<NodeView>,
    install: watch::Sender<Install>,
    installed: watch::Receiver<Installed>,
    report: watch::Receiver<LocalReport>,
    link: watch::Receiver<u64>,
    polling: watch::Sender<bool>,
    doh: Arc<Connections>,
    tasks: Tasks,
    connections: Tasks,
    epoch: IdentityEpoch,
    /// The node and user the epoch stands for.
    identity: Option<(String, i64)>,
    exit: Option<NodeId>,
    lock: TailnetLock,
    lock_head: watch::Sender<String>,
    /// Logins in a row the server took and then sent no map for, and what the next one waits.
    unheard: Backoff,
    /// As in `Built`.
    unmeasured: bool,
    rejoin_after: Duration,
}

/// What is there once the state on disk has been read.
struct Open {
    store: Store,
    reach: Reach,
    auth_key: Secret,
}

fn from_environment(set: &Secret, names: &[&str]) -> Secret {
    if !set.is_empty() {
        return set.clone();
    }
    names
        .iter()
        .find_map(|name| std::env::var(name).ok().filter(|value| !value.is_empty()))
        .map(Secret::new)
        .unwrap_or_default()
}

fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

impl Actor {
    fn new(control: Control, connections: Tasks) -> (Self, mpsc::Receiver<ControlCommand>) {
        let actor = Self {
            config: control.config,
            env: control.env,
            view: control.view,
            install: control.install,
            installed: control.installed,
            report: control.report,
            link: control.link,
            polling: control.polling,
            doh: control.doh,
            tasks: control.tasks,
            connections,
            epoch: IdentityEpoch::default(),
            identity: None,
            exit: None,
            lock: TailnetLock::default(),
            lock_head: watch::Sender::default(),
            unheard: Backoff::default(),
            unmeasured: false,
            rejoin_after: Duration::ZERO,
        };
        (actor, control.commands)
    }

    async fn read_state(&mut self) -> Result<Open, NodeError> {
        // The names Go's tsnet falls back to; what the profile says wins.
        let auth_key = from_environment(&self.config.auth_key, &["TS_AUTHKEY", "TS_AUTH_KEY"]);
        let url = from_environment(
            &Secret::new(self.config.control_url.clone()),
            &["TS_CONTROL_URL"],
        );
        let server = ControlUrl::parse(url.expose())?;
        let mut store = Store::open(self.config.clone(), &self.tasks).await?;
        let machine = match store.machine_key() {
            Some(machine) => machine,
            None => {
                let machine = MachineKeyPair::random();
                let change = Change::MachineKey(machine.clone());
                self.save(&mut store, change).await?;
                machine
            }
        };
        let reach = Reach {
            config: self.config.clone(),
            env: self.env.clone(),
            server,
            machine,
            connections: self.connections.clone(),
            report: self.report.clone(),
            link: self.link.clone(),
            lock_head: self.lock_head.subscribe(),
            polling: self.polling.clone(),
            tasks: self.tasks.clone(),
        };
        Ok(Open {
            store,
            reach,
            auth_key,
        })
    }

    async fn save(&self, store: &mut Store, change: Change) -> Result<(), NodeError> {
        if let Some(warning) = store.commit(change, &self.tasks).await? {
            tracing::warn!("[Tailscale] {warning}");
            self.view.send_modify(|view| view.complaint = Some(warning));
        }
        Ok(())
    }

    async fn steps(
        &mut self,
        open: &mut Open,
        commands: &mut mpsc::Receiver<ControlCommand>,
    ) -> Result<(), NodeError> {
        let mut step = Step::SignIn {
            asked: false,
            fresh: false,
        };
        loop {
            step = match step {
                Step::SignIn { asked, fresh } => self.sign_in(open, commands, asked, fresh).await?,
                Step::Follow(joined) => self.follow(open, commands, *joined).await?,
            };
        }
    }

    /// Follows the network map until this login ends.
    async fn follow(
        &mut self,
        open: &mut Open,
        commands: &mut mpsc::Receiver<ControlCommand>,
        mut joined: Joined,
    ) -> Result<Step, NodeError> {
        let mut backoff = Backoff::default();
        let mut session = joined.session.take();
        let mut first = true;
        let mut heard = false;
        // While the server is away the last map stays, and so do the expiries in it.
        let mut tailnet = Tailnet::default();
        let mut due: Option<Instant> = None;
        let mut report = self.report.clone();
        'poll: loop {
            let (fed, mut feed) = mpsc::channel(1);
            let mut polling = std::pin::pin!(
                Feed {
                    reach: open.reach.clone(),
                    key: joined.key.clone(),
                    session: session.take(),
                    wait: if first {
                        Duration::ZERO
                    } else {
                        backoff.next()
                    },
                    pings: Pings::default(),
                    out: fed,
                }
                .run()
            );
            first = false;
            let mut whole = false;
            loop {
                tokio::select! {
                    command = commands.recv() => match command {
                        Some(ControlCommand::Login(reply)) => {
                            let _ = reply.send(Err(NodeError::NeedsLogin(
                                "tailscale node does not need a login".into(),
                            )));
                        }
                        Some(ControlCommand::Logout(reply)) => {
                            let done = self.log_out(open).await;
                            let gone = done.is_ok()
                                || open.store.current().is_none_or(|profile| profile.logged_out);
                            let _ = reply.send(done);
                            if gone {
                                return Ok(Step::SignIn { asked: false, fresh: true });
                            }
                        }
                        None => return std::future::pending().await,
                    },
                    err = &mut polling => return Err(err),
                    event = feed.recv() => match event {
                        Some(Fed::Reconnected) => whole = false,
                        Some(Fed::Removed) => {
                            if !heard {
                                self.rejoin_after = self.unheard.next();
                            }
                            return Ok(Step::SignIn { asked: false, fresh: true });
                        }
                        Some(Fed::Map(response)) => {
                            let applied = if whole {
                                tailnet.apply(*response, now())
                            } else {
                                let mut next = Tailnet::default();
                                let applied = next.apply(*response, now());
                                if applied.is_ok() {
                                    tailnet = next;
                                }
                                applied
                            };
                            match applied {
                                Ok(false) if whole => continue,
                                Ok(_) => {}
                                Err(err) => {
                                    tracing::warn!("[Tailscale] unusable network map: {err}");
                                    continue 'poll;
                                }
                            }
                            whole = true;
                            heard = true;
                            backoff.reset();
                            self.unheard.reset();
                            match self.take_map(open, &mut joined, &tailnet).await? {
                                Next::At(at) => due = at,
                                Next::SignIn => {
                                    return Ok(Step::SignIn { asked: false, fresh: true });
                                }
                            }
                        }
                        None => return std::future::pending().await,
                    },
                    () = async {
                        tokio::select! {
                            () = until(due) => {}
                            Ok(_) = report.wait_for(LocalReport::has_nearest), if self.unmeasured => {}
                        }
                    } => {
                        match self.take_map(open, &mut joined, &tailnet).await? {
                            Next::At(at) => due = at,
                            Next::SignIn => {
                                return Ok(Step::SignIn { asked: false, fresh: true });
                            }
                        }
                    }
                }
            }
        }
    }

    async fn take_map(
        &mut self,
        open: &mut Open,
        joined: &mut Joined,
        tailnet: &Tailnet,
    ) -> Result<Next, NodeError> {
        self.unmeasured = false;
        if netmap::own_expired(tailnet, now()) {
            return Ok(Next::SignIn);
        }
        if let Some(late) = self.adopt(open, joined, tailnet).await? {
            return Ok(Next::At(Some(late)));
        }
        if !tailnet.own.machine_authorized {
            let digest = netmap::digest(tailnet, None, BackendState::NeedsApproval);
            self.publish(None, digest, MeshLogin::Idle, None).await;
            return Ok(Next::At(None));
        }
        let verdict = match open.store.current() {
            Some(profile) => {
                self.lock.load(&open.reach, &profile).await?;
                let verdict = self.lock.judge(&open.reach, &profile, tailnet).await?;
                let head = self.lock.head();
                self.lock_head.send_if_modified(|last| {
                    let changed = *last != head;
                    *last = head;
                    changed
                });
                verdict
            }
            None => return Ok(Next::SignIn),
        };
        // The keys that expired during the waits above have expired in this map.
        let (now, clock) = (now(), Instant::now());
        if netmap::own_expired(tailnet, now) {
            return Ok(Next::SignIn);
        }
        let report = self.report.borrow().clone();
        let exit = LastExit {
            node: self.exit,
            report: &report,
        };
        let built = netmap::build(
            tailnet,
            &self.config,
            &joined.key,
            &verdict.refused,
            &exit,
            now,
        );
        self.exit = built.map.exit;
        self.unmeasured = built.unmeasured;
        let digest = netmap::digest(tailnet, Some(&built), BackendState::Running);
        let due = built.due.map(|at| {
            let left = Duration::try_from(at - now - tailnet.clock_ahead).unwrap_or_default();
            clock + left
        });
        let complaints: Vec<String> = verdict
            .complaint
            .into_iter()
            .chain(built.complaint)
            .collect();
        let complaint = (!complaints.is_empty()).then(|| complaints.join("; "));
        self.publish(Some(built.map), digest, MeshLogin::Idle, complaint)
            .await;
        Ok(Next::At(due))
    }

    /// Checks that the map is of the node that logged in, and records a login it completes.
    /// A login that could not be saved is not used; it is tried again at the time returned.
    async fn adopt(
        &mut self,
        open: &mut Open,
        joined: &mut Joined,
        tailnet: &Tailnet,
    ) -> Result<Option<Instant>, NodeError> {
        let own = &tailnet.own;
        let profile = open.store.current();
        if !joined.fresh
            && let Some(profile) = &profile
            && !profile.node_id.is_empty()
            && profile.node_id != own.stable_id
        {
            return Err(NodeError::Fatal(format!(
                "the control server took this device's login for node {}, not {}; log out and in again",
                own.stable_id, profile.node_id
            )));
        }
        if !joined.saved {
            let profile = joined.profile(open, tailnet);
            let known = profile.is_known();
            let change = Change::LoggedIn {
                profile: Box::new(profile),
                network: netmap::network_profile(tailnet),
                retire: joined.by_link.then(|| keys::hash(&open.auth_key)).flatten(),
            };
            if let Err(err) = self.save(&mut open.store, change).await {
                tracing::warn!("[Tailscale] {err}");
                let digest = Digest::of_state(BackendState::NeedsLogin);
                let why = format!("saving the login: {err}");
                self.publish(None, digest, MeshLogin::Failed(why), None)
                    .await;
                return Ok(Some(Instant::now() + REQUEST_TIMEOUT));
            }
            // The next map may tell the rest.
            joined.saved = known;
            joined.fresh = false;
        }
        let identity = (own.stable_id.clone(), own.user);
        if self.identity.as_ref().is_some_and(|last| *last != identity) {
            self.epoch = self.epoch.next();
        }
        self.identity = Some(identity);
        Ok(None)
    }

    /// Puts `map` in force, and only then shows it.
    async fn publish(
        &mut self,
        map: Option<Netmap>,
        digest: Digest,
        login: MeshLogin,
        complaint: Option<String>,
    ) {
        let addrs = map.as_ref().map(|map| map.own.addrs.clone());
        let epoch = self.epoch;
        let mut version = 0;
        self.install.send_modify(|install| {
            let before = install.clone();
            install.version += 1;
            version = install.version;
            install.epoch = epoch;
            install.map = map.map(Arc::new);
            // Nobody reads the new map before this is done.
            self.doh.follow(&before, install);
        });
        if self
            .installed
            .wait_for(|installed| installed.version >= version)
            .await
            .is_err()
        {
            return;
        }
        self.view.send_replace(NodeView {
            login,
            digest: Arc::new(digest),
            addrs: addrs.unwrap_or_default(),
            epoch,
            complaint,
        });
    }

    /// The mark on disk comes first: a core that dies during the rest does not join again.
    async fn log_out(&mut self, open: &mut Open) -> Result<(), NodeError> {
        let profile = open.store.current();
        let retire = keys::hash(&open.auth_key);
        self.save(&mut open.store, Change::LoggedOut { retire })
            .await?;
        self.epoch = self.epoch.next();
        self.identity = None;
        self.exit = None;
        let digest = Digest::of_state(BackendState::NeedsLogin);
        self.publish(None, digest, MeshLogin::Fetching, None).await;
        let Some(profile) = profile.filter(|profile| profile.node_key.is_some()) else {
            return Ok(());
        };
        timeout(REQUEST_TIMEOUT, open.reach.log_out(&profile))
            .await
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))??;
        let id = profile.id;
        self.save(&mut open.store, Change::Forget { profile: id })
            .await
    }
}

impl Open {
    async fn goodbye(&self) {
        if let Some(profile) = self.store.current()
            && let Err(err) = self.reach.log_out(&profile).await
        {
            tracing::debug!("[Tailscale] logging the ephemeral node out: {err}");
        }
    }
}

enum Next {
    /// Look at the same map again then.
    At(Option<Instant>),
    SignIn,
}

async fn until(at: Option<Instant>) {
    match at {
        Some(at) => sleep_until(at).await,
        None => std::future::pending().await,
    }
}
