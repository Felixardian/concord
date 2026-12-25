//! Single ordered event outlet owned by [`super::Engine`].
//!
//! All sequenced `StateChange` events (`Applied`, `Selected`, `General`, and background selection
//! changes) and MITM `ResourceUpdate` events flow through this single FIFO queue and are delivered
//! by one consumer task outside all engine and store locks.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use concord_common::sync::lock;
use concord_common::{Change, CoreEvent, EventSink, Origin, ResourceUpdate, StateChange, Tasks};
use tokio::sync::Mutex as AsyncMutex;

#[derive(Default)]
struct QueueState {
    queue: VecDeque<CoreEvent>,
    running: bool,
}

pub(crate) type Changes = Arc<AsyncMutex<Numbering>>;

pub(crate) struct Numbering {
    last: u64,
    events: OrderedEvents,
}

impl Numbering {
    pub(super) fn new(events: OrderedEvents) -> Self {
        Self { last: 0, events }
    }

    pub(super) fn last(&self) -> u64 {
        self.last
    }

    pub(super) fn publish(&mut self, origin: Origin, change: Change) {
        self.last += 1;
        self.events.enqueue(CoreEvent::State(StateChange {
            seq: self.last,
            origin,
            change,
        }));
    }
}

#[derive(Clone)]
pub(crate) struct OrderedEvents {
    sink: Arc<dyn EventSink>,
    own: Tasks,
    inner: Arc<Mutex<QueueState>>,
}

impl OrderedEvents {
    pub(crate) fn new(sink: Arc<dyn EventSink>, own: Tasks) -> Self {
        OrderedEvents {
            sink,
            own,
            inner: Arc::new(Mutex::new(QueueState::default())),
        }
    }

    pub(crate) fn sink(&self) -> &Arc<dyn EventSink> {
        &self.sink
    }

    pub(crate) fn enqueue_mitm_resource(&self, update: ResourceUpdate) {
        self.enqueue(CoreEvent::Resource(update));
    }

    fn enqueue(&self, event: CoreEvent) {
        let should_spawn = {
            let mut state = lock(&self.inner);
            state.queue.push_back(event);
            if state.running {
                false
            } else {
                state.running = true;
                true
            }
        };
        if !should_spawn {
            return;
        }
        let this = self.clone();
        self.own.spawn_to_end(async move {
            this.drain_async().await;
        });
    }

    async fn drain_async(&self) {
        loop {
            let next = {
                let mut state = lock(&self.inner);
                match state.queue.pop_front() {
                    Some(event) => event,
                    None => {
                        state.running = false;
                        return;
                    }
                }
            };
            if self.sink.enabled() {
                self.sink.publish(next);
            }
        }
    }
}
