//! A node's runs. The first use starts one, a run that ends is replaced after mihomo's backoff,
//! and the outbound going away stops the last. A run is replaced only once the previous one has
//! stopped.

use std::io;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use concord_common::{CoreError, DialCx, Tasks};
use concord_platform::HomeDir;
use tokio::sync::{Notify, watch};
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::generation::Generation;
use super::underlay::Reach;
use crate::ctx::Underlay;
use crate::node::Egress;

/// mihomo's restart backoff (`adapter/outbound/easytier.go` `easyTierMinBackoff`,
/// `easyTierMaxBackoff`).
const MIN_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(30);

const INSTANCE_ID_FILE: &str = "instance_id";

pub(super) struct Spec {
    pub(super) egress: Egress,
    pub(super) underlay: Underlay,
    pub(super) toml: String,
    pub(super) mtu: usize,
    pub(super) buffers: Option<crate::stack::TcpBufferCeilings>,
    pub(super) ipv4: Option<Ipv4Addr>,
    pub(super) state: Option<(Arc<HomeDir>, PathBuf)>,
    pub(super) tasks: Tasks,
}

impl Spec {
    /// mihomo keeps the instance id in `state-dir`, so peers see the same node after a restart.
    pub(super) fn load_id(&self) -> Option<Uuid> {
        let (home, dir) = self.state.as_ref()?;
        let bytes = home.read_bounded(dir.join(INSTANCE_ID_FILE), 128).ok()?;
        let text = std::str::from_utf8(&bytes).ok()?;
        Uuid::parse_str(text.trim()).ok()
    }

    fn save_id(&self, id: Uuid) -> io::Result<()> {
        let Some((home, dir)) = &self.state else {
            return Ok(());
        };
        home.create_dir_all(dir)?;
        let text = format!("{id}\n");
        home.write_private(dir.join(INSTANCE_ID_FILE), text.as_bytes())
    }
}

#[derive(Clone)]
enum State {
    Starting,
    Up(Arc<Generation>),
    /// Between runs, with why the last one ended.
    Down(Arc<str>),
    /// No run will follow.
    Broken(Arc<str>),
}

struct Shared {
    spec: Spec,
    state: watch::Sender<State>,
    relink: Notify,
    life: CancellationToken,
    started: AtomicBool,
}

/// An outbound's hold on its node. Dropping it stops the node.
pub(super) struct Runs(Arc<Shared>);

impl Drop for Runs {
    fn drop(&mut self) {
        self.0.life.cancel();
    }
}

impl Runs {
    pub(super) fn new(spec: Spec) -> Runs {
        Runs(Arc::new(Shared {
            life: spec.tasks.child_token(),
            spec,
            state: watch::Sender::new(State::Starting),
            relink: Notify::new(),
            started: AtomicBool::new(false),
        }))
    }

    /// The running node, started if this is its first use.
    pub(super) async fn current(&self, cx: &DialCx<'_>) -> io::Result<Arc<Generation>> {
        let shared = &self.0;
        // The node's own connections leave through its `dialer-proxy`, which may be what is barred.
        if shared.spec.egress.is_via()
            && let Some(barred) = cx.barred()
        {
            return Err(CoreError::BarredNode(barred.to_string()).into());
        }
        if !shared.started.swap(true, Ordering::AcqRel) {
            shared.spec.tasks.spawn_to_end(run(shared.clone()));
        }
        let mut state = shared.state.subscribe();
        let settled = state.wait_for(|state| !matches!(state, State::Starting));
        let settled = match cx.remaining() {
            Some(wait) => timeout(wait, settled).await.map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "the easytier node is not up yet")
            })?,
            None => settled.await,
        };
        let settled = settled
            .map_err(|_| io::Error::other("the easytier node was closed"))?
            .clone();
        match settled {
            State::Up(generation) => Ok(generation),
            State::Down(why) | State::Broken(why) => Err(io::Error::other(why.to_string())),
            State::Starting => Err(io::Error::other("the easytier node is not up yet")),
        }
    }

    /// Replaces a running node, whose sockets belong to the network that was.
    pub(super) fn link_changed(&self) {
        if matches!(&*self.0.state.borrow(), State::Up(_)) {
            self.0.relink.notify_one();
        }
    }
}

enum Outcome {
    Closed,
    Relink,
    Ended { ran: bool },
}

async fn run(shared: Arc<Shared>) {
    let spec = &shared.spec;
    let name = spec.egress.name().clone();
    let Some(env) = spec.underlay.env() else {
        let why = "the easytier node was built without a network environment";
        shared.state.send_replace(State::Broken(Arc::from(why)));
        return;
    };
    let reach = Arc::new(Reach::new(
        spec.egress.clone(),
        env,
        spec.underlay.outside_mesh(),
    ));
    let mut backoff = MIN_BACKOFF;
    loop {
        let Some(outcome) = run_once(&shared, reach.clone()).await else {
            let why = "this EasyTier node could not be stopped; restart Concord to use it again";
            tracing::error!("[EasyTier]({name}) {why}");
            shared.state.send_replace(State::Broken(Arc::from(why)));
            return;
        };
        match outcome {
            Outcome::Closed => return,
            Outcome::Relink => {
                backoff = MIN_BACKOFF;
                continue;
            }
            Outcome::Ended { ran } => {
                if ran {
                    backoff = MIN_BACKOFF;
                }
            }
        }
        if shared
            .life
            .run_until_cancelled(sleep(backoff))
            .await
            .is_none()
        {
            return;
        }
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

async fn run_once(shared: &Shared, reach: Arc<Reach>) -> Option<Outcome> {
    let (generation, up) = Generation::start(reach, &shared.spec);
    let mut up = pin!(up);
    let (outcome, stopped) = match shared.unless_interrupted(up.as_mut()).await {
        Ok(up) => {
            let outcome = follow(shared, &generation, up).await;
            (outcome, generation.stop().await)
        }
        // `up` goes on meanwhile, so that an instance still starting is stopped and not dropped.
        Err(interrupted) => {
            let stopped = tokio::select! {
                stopped = generation.stop() => stopped,
                () = async { let _ = up.await; std::future::pending().await } => false,
            };
            (interrupted, stopped)
        }
    };
    // As mihomo closes its host second.
    generation.revoke();
    stopped.then_some(outcome)
}

async fn follow(
    shared: &Shared,
    generation: &Arc<Generation>,
    up: Result<Uuid, Arc<str>>,
) -> Outcome {
    let name = shared.spec.egress.name();
    let ran = up.is_ok();
    let why = match up {
        Ok(id) => {
            if let Err(err) = shared.spec.save_id(id) {
                tracing::warn!("[EasyTier]({name}) can't keep the instance id: {err}");
            }
            tracing::info!("[EasyTier]({name}) node running");
            shared.state.send_replace(State::Up(generation.clone()));
            match shared.unless_interrupted(generation.ended()).await {
                Ok(why) => why,
                Err(interrupted) => return interrupted,
            }
        }
        Err(why) => why,
    };
    tracing::warn!("[EasyTier]({name}) node ended: {why}");
    shared.state.send_replace(State::Down(why));
    Outcome::Ended { ran }
}

impl Shared {
    async fn unless_interrupted<T>(&self, work: impl Future<Output = T>) -> Result<T, Outcome> {
        tokio::select! {
            () = self.life.cancelled() => {
                let why = Arc::from("the easytier node was closed");
                self.state.send_replace(State::Broken(why));
                Err(Outcome::Closed)
            }
            () = self.relink.notified() => {
                self.state.send_replace(State::Starting);
                Err(Outcome::Relink)
            }
            done = work => Ok(done),
        }
    }
}
