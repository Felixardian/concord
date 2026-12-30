use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::watch;

use concord_common::sync::lock;
use concord_common::{EventSink, RouteStamp, RouteView};

use crate::engine::Lifecycle;

#[derive(Clone, Default)]
pub struct RouteWatch(Arc<AtomicBool>);

impl RouteWatch {
    pub fn set(&self, watched: bool) {
        self.0.store(watched, Ordering::SeqCst);
    }
}

pub struct RouteCounters {
    state: Mutex<RouteView>,
    life: Arc<Lifecycle>,
    watched: RouteWatch,
    sink: Arc<dyn EventSink>,
    rule_sets: watch::Sender<()>,
    changes: watch::Sender<()>,
}

impl RouteCounters {
    pub(crate) fn new(sink: Arc<dyn EventSink>, life: Arc<Lifecycle>) -> Self {
        RouteCounters {
            state: Mutex::default(),
            life,
            watched: RouteWatch::default(),
            sink,
            rule_sets: watch::Sender::new(()),
            changes: watch::Sender::new(()),
        }
    }

    /// A rule provider holds new content, or the providers themselves were replaced.
    pub(crate) fn rule_sets_changed(&self) {
        self.rule_sets.send_replace(());
    }

    pub(crate) fn rule_sets(&self) -> watch::Receiver<()> {
        self.rule_sets.subscribe()
    }

    /// Wakes for every move of the route; those not yet seen count as one.
    pub(crate) fn changes(&self) -> watch::Receiver<()> {
        self.changes.subscribe()
    }

    pub fn stamp(&self) -> RouteStamp {
        self.view().stamp
    }

    pub fn view(&self) -> RouteView {
        *lock(&self.state)
    }

    pub fn reset(&self) {
        self.advance(true);
    }

    pub fn moved(&self) {
        self.advance(false);
    }

    /// Reads the core under this lock, so a later version never carries an older reading.
    fn advance(&self, reset: bool) {
        let mut view = lock(&self.state);
        if reset {
            view.stamp.epoch += 1;
            view.running = self.life.is_running();
        }
        view.stamp.version += 1;
        self.changes.send_replace(());
        if self.watched.0.load(Ordering::SeqCst) {
            let notify = self.sink.enqueue_route(*view);
            drop(view);
            if let Some(notify) = notify {
                notify();
            }
        }
    }

    pub(crate) fn watch_handle(&self) -> RouteWatch {
        self.watched.clone()
    }

    pub fn watch(&self, watched: bool) -> RouteView {
        let view = lock(&self.state);
        self.watched.set(watched);
        *view
    }
}

impl concord_group::RouteMoved for RouteCounters {
    fn moved(&self) {
        RouteCounters::moved(self);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Mutex as StdMutex;

    use concord_common::CoreEvent;

    use super::*;

    pub(crate) fn is_numbering(route: &RouteCounters) -> bool {
        route.state.try_lock().is_err()
    }

    #[derive(Default)]
    struct Collect(StdMutex<Vec<RouteView>>);

    impl EventSink for Collect {
        fn enabled(&self) -> bool {
            true
        }

        fn publish(&self, event: CoreEvent) {
            if let CoreEvent::RouteChanged(view) = event {
                lock(&self.0).push(view);
            }
        }
    }

    #[test]
    fn counters_always_advance_and_events_only_flow_while_watched() {
        let sink = Arc::new(Collect::default());
        let route = RouteCounters::new(sink.clone(), Default::default());
        route.moved();
        assert_eq!(
            route.stamp(),
            RouteStamp {
                epoch: 0,
                version: 1
            }
        );
        assert!(lock(&sink.0).is_empty());

        assert_eq!(
            route.watch(true).stamp,
            RouteStamp {
                epoch: 0,
                version: 1
            }
        );
        route.reset();
        assert_eq!(
            lock(&sink.0).as_slice(),
            [RouteView {
                stamp: RouteStamp {
                    epoch: 1,
                    version: 2
                },
                running: false,
            }]
        );

        route.watch(false);
        route.moved();
        assert_eq!(lock(&sink.0).len(), 1);
        assert_eq!(
            route.stamp(),
            RouteStamp {
                epoch: 1,
                version: 3
            }
        );
    }

    #[test]
    fn concurrent_advances_are_published_in_stamp_order() {
        let sink = Arc::new(Collect::default());
        let route = Arc::new(RouteCounters::new(sink.clone(), Default::default()));
        route.watch(true);

        let workers: Vec<_> = (0..8)
            .map(|worker| {
                let route = route.clone();
                std::thread::spawn(move || {
                    for step in 0..100 {
                        if (worker + step) % 10 == 0 {
                            route.reset();
                        } else {
                            route.moved();
                        }
                    }
                })
            })
            .collect();
        for worker in workers {
            worker.join().unwrap();
        }

        let seen = lock(&sink.0);
        assert_eq!(seen.len(), 800);
        assert!(
            seen.windows(2)
                .all(|pair| pair[0].stamp.version + 1 == pair[1].stamp.version
                    && pair[0].stamp.epoch <= pair[1].stamp.epoch)
        );
    }

    #[test]
    fn the_listeners_state_travels_with_the_epoch() {
        let sink = Arc::new(Collect::default());
        let life = Arc::<Lifecycle>::default();
        let route = RouteCounters::new(sink.clone(), life.clone());
        route.watch(true);

        life.initialized(Arc::new(concord_platform::HomeDir::new(".")), 0);
        life.set_running(true);
        route.reset();
        life.set_running(false);
        route.moved();
        route.reset();

        let running: Vec<_> = lock(&sink.0)
            .iter()
            .map(|view| (view.stamp.epoch, view.running))
            .collect();
        assert_eq!(running, [(1, true), (1, true), (2, false)]);
        assert_eq!(route.view().running, route.watch(true).running);
    }
}
