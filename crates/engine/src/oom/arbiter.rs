//! The process's memory pressure: the host's signals and the watchdog's reading, published as
//! one value while the engine's lifetime is open.

use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use concord_common::Tasks;
use concord_common::pressure::{MemoryPressure, PressurePublisher};
use concord_common::sync::lock;
use concord_mitm::{PRESSURE_NO_SCRIPTS, PRESSURE_NONE, PRESSURE_RELAY};
use tokio::sync::Notify;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::engine::{Claim, Lifecycle, MitmService};

const PRESSURE_HOLD: Duration = Duration::from_secs(60);

/// What a host reports as `core.setPressure` takes it.
fn reported(level: i32) -> MemoryPressure {
    match level {
        ..=0 => MemoryPressure::None,
        1 => MemoryPressure::Warning,
        2.. => MemoryPressure::Critical,
    }
}

fn to_mitm_level(level: MemoryPressure) -> u8 {
    match level {
        MemoryPressure::None => PRESSURE_NONE,
        MemoryPressure::Warning => PRESSURE_NO_SCRIPTS,
        MemoryPressure::Critical => PRESSURE_RELAY,
    }
}

struct HostHold {
    level: MemoryPressure,
    timer: CancellationToken,
}

impl Drop for HostHold {
    fn drop(&mut self) {
        self.timer.cancel();
    }
}

#[derive(Default)]
pub(super) struct Levels {
    host: Option<HostHold>,
    watchdog: MemoryPressure,
}

impl Levels {
    fn host_level(&self) -> MemoryPressure {
        self.host
            .as_ref()
            .map_or(MemoryPressure::None, |hold| hold.level)
    }

    /// Holds `level` until its timer, which the returned token stops, lets it go; a signal below
    /// the level held changes nothing.
    fn hold_host(&mut self, level: MemoryPressure) -> Option<CancellationToken> {
        if level == MemoryPressure::None || level < self.host_level() {
            return None;
        }
        let timer = CancellationToken::new();
        self.host = Some(HostHold {
            level,
            timer: timer.clone(),
        });
        Some(timer)
    }

    fn effective(&self) -> MemoryPressure {
        self.host_level().max(self.watchdog)
    }
}

/// Every host or watchdog write checks the lifetime and lands in one hold of `levels`, which a
/// shutdown claims the lifetime in too: nothing admitted by that check happens after the claim.
pub(crate) struct PressureArbiter {
    life: Arc<Lifecycle>,
    levels: Mutex<Levels>,
    publisher: PressurePublisher,
    /// Has the watchdog sample at once.
    wake: Arc<Notify>,
    mitm: Arc<MitmService>,
    tasks: Tasks,
    /// On a host with a memory budget MITM goes on until the watchdog triggers.
    has_budget: bool,
}

impl PressureArbiter {
    pub(crate) fn new(
        mitm: Arc<MitmService>,
        tasks: Tasks,
        life: Arc<Lifecycle>,
        has_budget: bool,
    ) -> Self {
        Self {
            life,
            levels: Mutex::default(),
            publisher: PressurePublisher::new(),
            wake: Arc::default(),
            mitm,
            tasks,
            has_budget,
        }
    }

    fn mitm_level(&self, levels: &Levels) -> u8 {
        if self.has_budget && levels.watchdog < MemoryPressure::Critical {
            return PRESSURE_NONE;
        }
        to_mitm_level(levels.effective())
    }

    pub(super) fn wake(&self) -> &Arc<Notify> {
        &self.wake
    }

    /// Work that found the process where the watchdog arms. Between two samples of an unarmed
    /// watchdog it can go far past that; an armed one keeps its own pace.
    pub(crate) fn line_reached(&self) {
        if lock(&self.levels).watchdog == MemoryPressure::None {
            self.wake.notify_one();
        }
    }

    fn publish_locked(&self, levels: &Levels) {
        self.publisher.set(levels.effective());
        self.mitm.apply_effective_pressure(self.mitm_level(levels));
    }

    /// Claims the lifetime and clears in one hold of `levels`, after any action under way.
    pub(crate) fn seal(&self) -> Option<Claim> {
        let mut levels = lock(&self.levels);
        let claim = self.life.claim()?;
        *levels = Levels::default();
        self.publish_locked(&levels);
        Some(claim)
    }

    pub(crate) fn clear(&self) {
        let mut levels = lock(&self.levels);
        *levels = Levels::default();
        self.publish_locked(&levels);
    }

    pub(crate) fn install_mitm<T>(&self, swap: impl FnOnce(u8) -> T) -> T {
        let levels = lock(&self.levels);
        self.publisher.set(levels.effective());
        swap(self.mitm_level(&levels))
    }

    /// The token check and synchronous effects share the lock used by revocation and `clear`.
    pub(super) fn with_watchdog_action<T>(
        &self,
        stop: &CancellationToken,
        action: impl FnOnce(&mut Levels) -> T,
    ) -> Option<T> {
        let mut levels = lock(&self.levels);
        if stop.is_cancelled() || !self.life.is_open() {
            return None;
        }
        Some(action(&mut levels))
    }

    pub(super) fn write_watchdog_locked(&self, levels: &mut Levels, level: MemoryPressure) {
        levels.watchdog = level;
        self.publish_locked(levels);
    }

    pub(super) fn retire_watchdog(&self, stop: &CancellationToken) {
        let mut levels = lock(&self.levels);
        stop.cancel();
        self.write_watchdog_locked(&mut levels, MemoryPressure::None);
    }

    pub(crate) fn set_host_with_actions(self: &Arc<Self>, level: i32, on_pressure: impl FnOnce()) {
        let level = reported(level);
        let held = {
            let mut levels = lock(&self.levels);
            if !self.life.is_open() {
                return;
            }
            let held = levels
                .hold_host(level)
                .map(|stop| (Instant::now() + PRESSURE_HOLD, stop));
            self.publish_locked(&levels);
            held
        };
        if let Some((deadline, stop)) = held {
            self.tasks
                .spawn_to_end(run_host_hold_timer(Arc::downgrade(self), deadline, stop));
        }
        if level != MemoryPressure::None {
            on_pressure();
        }
    }
}

async fn run_host_hold_timer(
    weak: Weak<PressureArbiter>,
    deadline: Instant,
    stop: CancellationToken,
) {
    if stop
        .run_until_cancelled(tokio::time::sleep_until(deadline))
        .await
        .is_none()
    {
        return;
    }
    let Some(arbiter) = weak.upgrade() else {
        return;
    };
    let mut levels = lock(&arbiter.levels);
    if !stop.is_cancelled() {
        levels.host = None;
        arbiter.publish_locked(&levels);
    }
}
