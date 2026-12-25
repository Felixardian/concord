use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use concord_platform::HomeDir;
use tokio::sync::{OwnedMutexGuard, watch};

use super::{Engine, Exclusive};
use crate::error::Failure;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Stage {
    /// Tickets of this epoch are issued; the engine may or may not be initialized.
    #[default]
    Open,
    /// A shutdown owns the epoch until its teardown finishes.
    Ending,
    /// A teardown was dropped before it finished.
    Owed,
    Closed,
}

impl Stage {
    fn admits(self) -> Result<(), Failure> {
        match self {
            Stage::Open => Ok(()),
            Stage::Ending => Err(Failure::EngineBusy("shutting_down")),
            Stage::Owed => Err(Failure::EngineBusy("teardown_owed")),
            Stage::Closed => Err(Failure::core(super::NOT_INITIALIZED)),
        }
    }
}

struct Opened {
    home: Arc<HomeDir>,
    running: bool,
}

#[derive(Default)]
struct Life {
    epoch: u64,
    stage: Stage,
    opened: Option<Opened>,
    /// The last init's, which a shutdown leaves: the platform asks for it at any time.
    sdk: i32,
}

/// The lifetime of the engine a request began in, from an init to the shutdown that ends it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LifeTicket {
    engine: u64,
    epoch: u64,
}

/// May be read under any lock, as no other is taken while one of these is read.
pub(crate) struct Lifecycle {
    engine: u64,
    life: watch::Sender<Life>,
}

impl Default for Lifecycle {
    fn default() -> Self {
        static NEXT_ENGINE: AtomicU64 = AtomicU64::new(0);
        Self {
            engine: NEXT_ENGINE.fetch_add(1, Ordering::Relaxed),
            life: watch::Sender::default(),
        }
    }
}

pub(crate) enum Claim {
    Ours(Teardown),
    /// Another shutdown is ending the lifetime.
    Theirs,
}

/// The one right to leave `Ending`. Dropped unfinished, it leaves the teardown owed.
pub(crate) struct Teardown {
    life: Arc<Lifecycle>,
    finished: bool,
}

impl Teardown {
    /// The caller still holds the config lock, so no init runs between its teardown and this.
    pub(super) fn finish(mut self) {
        self.finished = true;
    }
}

impl Drop for Teardown {
    fn drop(&mut self) {
        self.life.life.send_modify(|life| {
            if self.finished {
                (life.stage, life.opened) = (Stage::Closed, None);
            } else {
                life.stage = Stage::Owed;
            }
        });
    }
}

impl Lifecycle {
    pub(crate) fn is_open(&self) -> bool {
        self.life.borrow().stage == Stage::Open
    }

    pub(super) fn is_initialized(&self) -> bool {
        self.life.borrow().opened.is_some()
    }

    pub(crate) fn is_running(&self) -> bool {
        let life = self.life.borrow();
        life.opened.as_ref().is_some_and(|opened| opened.running)
    }

    pub(super) fn home(&self) -> Option<Arc<HomeDir>> {
        let life = self.life.borrow();
        life.opened.as_ref().map(|opened| opened.home.clone())
    }

    pub(super) fn sdk(&self) -> i32 {
        self.life.borrow().sdk
    }

    pub(crate) fn initialized(&self, home: Arc<HomeDir>, sdk: i32) {
        self.life.send_modify(|life| {
            life.sdk = sdk;
            let running = life.opened.as_ref().is_some_and(|opened| opened.running);
            life.opened = Some(Opened { home, running });
        });
    }

    pub(crate) fn set_running(&self, running: bool) {
        self.life.send_modify(|life| {
            if let Some(opened) = &mut life.opened {
                opened.running = running;
            }
        });
    }

    #[cfg(test)]
    pub(super) fn stage(&self) -> Stage {
        self.life.borrow().stage
    }

    pub(super) fn ticket(&self) -> Result<LifeTicket, Failure> {
        let life = self.life.borrow();
        life.stage.admits()?;
        Ok(LifeTicket {
            engine: self.engine,
            epoch: life.epoch,
        })
    }

    pub(super) fn still(&self, ticket: LifeTicket) -> Result<(), Failure> {
        if ticket.engine != self.engine {
            return Err(Failure::core("the ticket belongs to another engine"));
        }
        let life = self.life.borrow();
        life.stage.admits()?;
        if life.epoch == ticket.epoch {
            Ok(())
        } else {
            Err(Failure::EngineBusy("shutting_down"))
        }
    }

    /// Opens a closed engine again; refused while a teardown runs or is owed.
    fn reopen(&self) -> Result<(), Stage> {
        let mut refused = None;
        self.life.send_if_modified(|life| match life.stage {
            Stage::Open => false,
            Stage::Closed => {
                life.stage = Stage::Open;
                true
            }
            stage @ (Stage::Ending | Stage::Owed) => {
                refused = Some(stage);
                false
            }
        });
        refused.map_or(Ok(()), Err)
    }

    pub(super) async fn reopen_once_ended(&self) -> Result<(), Failure> {
        let mut changes = self.life.subscribe();
        loop {
            match self.reopen() {
                Ok(()) => return Ok(()),
                Err(Stage::Owed) => return Err(Failure::TeardownOwed),
                Err(_) => {
                    let _ = changes.changed().await;
                }
            }
        }
    }

    /// For an init holding the config lock. A teardown finishes inside that lock, so one still
    /// `Ending` has yet to start and will end what this init sets up.
    pub(super) fn reopen_queued(&self) -> Result<(), Failure> {
        match self.reopen() {
            Err(Stage::Owed) => Err(Failure::TeardownOwed),
            _ => Ok(()),
        }
    }

    /// Only this ends an open lifetime: from here its tickets are refused. `None` when it is
    /// closed already.
    pub(crate) fn claim(self: &Arc<Self>) -> Option<Claim> {
        let mut theirs = false;
        let ours = self.life.send_if_modified(|life| match life.stage {
            Stage::Open | Stage::Owed => {
                if life.stage == Stage::Open {
                    life.epoch += 1;
                }
                life.stage = Stage::Ending;
                true
            }
            Stage::Ending => {
                theirs = true;
                false
            }
            Stage::Closed => false,
        });
        if ours {
            Some(Claim::Ours(Teardown {
                life: Arc::clone(self),
                finished: false,
            }))
        } else {
            theirs.then_some(Claim::Theirs)
        }
    }

    /// Waits out the teardown another shutdown runs; `true` when it was left owed, which the
    /// next `claim` takes up.
    pub(super) async fn left_owed(&self) -> bool {
        self.life
            .subscribe()
            .wait_for(|life| life.stage != Stage::Ending)
            .await
            .is_ok_and(|life| life.stage == Stage::Owed)
    }
}

impl Engine {
    /// Runs `work`, which owns the config guard and everything it commits, on a task the
    /// caller going away does not stop; the caller only waits for the outcome.
    pub(super) async fn hand_over<T, F>(&self, work: F) -> Result<T, Failure>
    where
        F: Future<Output = Result<T, Failure>> + Send + 'static,
        T: Send + 'static,
    {
        self.own
            .spawn_to_end_join(work)
            .await
            .map_err(|_| Failure::core("engine task aborted"))?
    }
}

impl Engine {
    /// Taken where a request first reaches the engine, before it waits for a lock or reads a
    /// file, and passed down with the work it began.
    pub fn life_ticket(&self) -> Result<LifeTicket, Failure> {
        self.life.ticket()
    }

    /// The config guard, once `ticket`'s lifetime admits the work: work from a lifetime that
    /// has ended changes nothing.
    pub(super) async fn admitted(
        &self,
        ticket: LifeTicket,
    ) -> Result<OwnedMutexGuard<Exclusive>, Failure> {
        let state = self.config.turn.clone().lock_owned().await;
        self.life.still(ticket)?;
        if !self.is_initialized() {
            return Err(Failure::core(super::NOT_INITIALIZED));
        }
        Ok(state)
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use concord_common::NullSink;

    use super::*;
    use crate::route::RouteCounters;
    use crate::route::tests::is_numbering;

    /// The stop commits once the reset holds the route's lock, or gives up waiting for it.
    #[test]
    fn a_reset_racing_a_stop_reports_the_core_stopped() {
        let life = Arc::<Lifecycle>::default();
        life.initialized(Arc::new(HomeDir::new(".")), 0);
        life.set_running(true);
        let route = Arc::new(RouteCounters::new(Arc::new(NullSink), life.clone()));
        let mut reset = None;
        let mut held = false;
        life.life.send_modify(|now| {
            let racing = route.clone();
            reset = Some(std::thread::spawn(move || racing.reset()));
            let deadline = Instant::now() + Duration::from_secs(5);
            while !held && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(1));
                held = is_numbering(&route);
            }
            now.opened.as_mut().unwrap().running = false;
        });
        reset.unwrap().join().unwrap();
        assert!(
            held,
            "the reset read the running state before it had a number"
        );
        assert!(!route.view().running);
    }
}
