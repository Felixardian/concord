use crate::Outbounds;
use std::collections::HashMap;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

use concord_common::sync::lock;
use concord_common::{CoreEvent, EventSink};
use concord_download::Fetcher;
use concord_platform::HomeDir;
use concord_tls::TrustStore;
use tokio::sync::Notify;
use tokio::time::Instant;

use crate::deps::{DEFAULT_TEST_TIMEOUT, GroupDeps, NodeFactory, RouteMoved, TestDefaults};
use crate::selection::SelectionStore;

const LOOP_REPORT_INTERVAL: Duration = Duration::from_secs(3);

/// Which network the outbounds are on, so a test started on an earlier one can be told apart.
#[derive(Default)]
pub(crate) struct NetworkEpoch {
    epoch: Mutex<u64>,
    moved: Notify,
}

impl NetworkEpoch {
    pub fn current(&self) -> u64 {
        *lock(&self.epoch)
    }

    /// Returns the new epoch. `reset` runs before anything can start or publish on it.
    pub fn advance(&self, reset: impl FnOnce()) -> u64 {
        let mut epoch = lock(&self.epoch);
        *epoch += 1;
        reset();
        self.moved.notify_waiters();
        *epoch
    }

    pub async fn left(&self, epoch: u64) {
        let moved = self.moved.notified();
        if self.current() == epoch {
            moved.await;
        }
    }

    /// Runs `publish` while the network is still `epoch`, which cannot move until it returns.
    pub fn publish_on<T>(&self, epoch: u64, publish: impl FnOnce() -> T) -> Option<T> {
        let current = lock(&self.epoch);
        (*current == epoch).then(publish)
    }
}

pub(crate) struct Shared {
    pub events: Arc<dyn EventSink>,
    pub route: Arc<dyn RouteMoved>,
    pub defaults: Arc<dyn TestDefaults>,
    pub default_url: concord_common::TestUrl,
    pub selections: Arc<SelectionStore>,
    pub home: Arc<HomeDir>,
    pub fetcher: Arc<dyn Fetcher>,
    pub factory: Arc<dyn NodeFactory>,
    pub trust: Arc<TrustStore>,
    pub tasks: concord_common::Tasks,
    pub platform: concord_config::Platform,
    pub refresh: Notify,
    pub owner: OnceLock<Weak<Outbounds>>,
    pub network: NetworkEpoch,
    loop_reports: Mutex<HashMap<Arc<str>, Instant>>,
    pub missing_reported: AtomicBool,
    pub etag_support: bool,
}

impl Shared {
    pub fn new(deps: &GroupDeps, platform: concord_config::Platform) -> Arc<Shared> {
        Arc::new(Shared {
            events: deps.events.clone(),
            route: deps.route.clone(),
            defaults: deps.options.clone(),
            default_url: deps.default_url.clone(),
            selections: deps.selections.clone(),
            home: deps.home.clone(),
            fetcher: deps.fetcher.clone(),
            factory: deps.factory.clone(),
            trust: deps.trust.clone(),
            tasks: deps.tasks.clone(),
            platform,
            refresh: Notify::new(),
            owner: OnceLock::new(),
            network: NetworkEpoch::default(),
            loop_reports: Mutex::new(HashMap::new()),
            missing_reported: AtomicBool::new(false),
            etag_support: deps.etag_support,
        })
    }

    pub fn default_timeout(&self) -> Duration {
        self.defaults
            .delay_timeout()
            .filter(|timeout| !timeout.is_zero())
            .unwrap_or(DEFAULT_TEST_TIMEOUT)
    }

    pub fn emit(&self, event: impl FnOnce() -> CoreEvent) {
        if self.events.enabled() {
            self.events.publish(event());
        }
    }

    /// Every dial through a looping dialer fails; one report stands for the burst.
    pub fn report_loop(&self, name: &Arc<str>) {
        let now = Instant::now();
        {
            let mut reports = lock(&self.loop_reports);
            if let Some(last) = reports.get(name)
                && now.duration_since(*last) < LOOP_REPORT_INTERVAL
            {
                return;
            }
            reports.insert(name.clone(), now);
        }
        self.emit(|| CoreEvent::DialerLoop(name.clone()));
    }

    pub fn outbounds(&self) -> Option<Arc<Outbounds>> {
        self.owner.get()?.upgrade()
    }

    pub fn request_refresh(&self) {
        self.refresh.notify_one();
    }
}

#[cfg(test)]
mod tests {
    use super::NetworkEpoch;

    impl NetworkEpoch {
        pub(crate) fn is_held(&self) -> bool {
            self.epoch.try_lock().is_err()
        }
    }

    #[test]
    fn the_epoch_cannot_move_during_a_publication_or_be_read_during_a_reset() {
        let network = NetworkEpoch::default();
        assert_eq!(network.publish_on(0, || network.is_held()), Some(true));
        let mut held = false;
        network.advance(|| held = network.is_held());
        assert!(held);
        assert_eq!(network.publish_on(0, || ()), None);
    }
}
