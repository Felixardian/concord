//! The node of the tests of this crate and of its hosts.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use concord_common::sync::lock;
use concord_proxy::stack::DirectRx;
use tokio::sync::Notify;

use crate::launch::NodeOps;

#[derive(Default)]
pub struct HandoverLog {
    pub events: Mutex<Vec<&'static str>>,
    pub opens: AtomicUsize,
    pub closes: AtomicUsize,
    pub in_visit: AtomicBool,
    pub inline_calls: AtomicUsize,
    pub rx_dropped: AtomicBool,
    pub on_open: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    pause_once: AtomicBool,
    pause_inline_once: AtomicBool,
    release_visit: (Mutex<bool>, std::sync::Condvar),
}

impl HandoverLog {
    pub fn arm_pause(&self) {
        *lock(&self.release_visit.0) = false;
        self.pause_once.store(true, Ordering::SeqCst);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn arm_inline_pause(&self) {
        *lock(&self.release_visit.0) = false;
        self.pause_inline_once.store(true, Ordering::SeqCst);
    }

    pub fn release(&self) {
        *lock(&self.release_visit.0) = true;
        self.release_visit.1.notify_all();
    }
}

pub struct ReleaseOnDrop(pub Arc<HandoverLog>);

impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        self.0.release();
    }
}

struct ControlledRx {
    wake: Arc<Notify>,
    log: Arc<HandoverLog>,
}

impl DirectRx for ControlledRx {
    fn open(&mut self) {
        self.log.opens.fetch_add(1, Ordering::SeqCst);
        lock(&self.log.events).push("open");
        let hook = lock(&self.log.on_open).take();
        if let Some(hook) = hook {
            hook();
        }
    }

    fn close(&mut self) {
        assert!(
            !self.log.in_visit.load(Ordering::SeqCst),
            "ring closed while an earlier visit was still active"
        );
        self.log.closes.fetch_add(1, Ordering::SeqCst);
        lock(&self.log.events).push("close");
    }

    fn drain_batches(&mut self, visit: &mut dyn FnMut(&[&[u8]])) {
        if self.log.pause_once.swap(false, Ordering::SeqCst) {
            self.log.in_visit.store(true, Ordering::SeqCst);
            lock(&self.log.events).push("visit_enter");
            visit(&[]);
            tokio::task::block_in_place(|| {
                let mut released = lock(&self.log.release_visit.0);
                while !*released {
                    released = self
                        .log
                        .release_visit
                        .1
                        .wait(released)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                }
            });
            lock(&self.log.events).push("visit_exit");
            self.log.in_visit.store(false, Ordering::SeqCst);
        }
    }

    fn try_drain_single(&mut self, _visit: &mut dyn FnMut(&[u8]) -> bool) -> bool {
        self.log.inline_calls.fetch_add(1, Ordering::SeqCst);
        if self.log.pause_inline_once.swap(false, Ordering::SeqCst) {
            self.log.in_visit.store(true, Ordering::SeqCst);
            lock(&self.log.events).push("inline_enter");
            let mut released = lock(&self.log.release_visit.0);
            while !*released {
                released = self
                    .log
                    .release_visit
                    .1
                    .wait(released)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            }
            lock(&self.log.events).push("inline_exit");
            self.log.in_visit.store(false, Ordering::SeqCst);
        }
        false
    }

    fn wake(&self) -> Arc<Notify> {
        self.wake.clone()
    }
}

impl Drop for ControlledRx {
    fn drop(&mut self) {
        self.log.rx_dropped.store(true, Ordering::SeqCst);
    }
}

pub type SendHook = Box<dyn Fn(&[u8]) + Send + Sync>;
pub type DnsHook = Box<dyn Fn(u64, &[u8]) -> bool + Send + Sync>;
pub type ControlHook = Box<dyn Fn(u64, &str) -> bool + Send + Sync>;

#[derive(Default)]
pub struct TestState {
    pub link_changes: Arc<AtomicUsize>,
    pub dropped: AtomicBool,
    pub drop_count: AtomicUsize,
    pub handover: Arc<HandoverLog>,
    pub block_send: AtomicBool,
    pub no_rx: AtomicBool,
    pub on_send: Mutex<Option<SendHook>>,
    pub on_dns: Mutex<Option<DnsHook>>,
    pub on_control: Mutex<Option<ControlHook>>,
    pub on_peerapi:
        Mutex<Option<tokio::sync::mpsc::UnboundedSender<(i64, SocketAddr, SocketAddr)>>>,
}

/// The node of a test: silent until its state is given something to do.
pub struct TestNode {
    state: Arc<TestState>,
    rx_taken: bool,
    _guard: Box<dyn Send>,
}

impl TestNode {
    pub fn new(state: Arc<TestState>) -> Self {
        Self::holding(state, Box::new(()))
    }

    pub fn idle() -> Self {
        Self::new(Arc::default())
    }

    pub fn guarded(guard: impl Send + 'static) -> Self {
        Self::holding(Arc::default(), Box::new(guard))
    }

    /// Drops `guard` where the real node would stop.
    pub fn holding(state: Arc<TestState>, guard: Box<dyn Send>) -> Self {
        Self {
            state,
            rx_taken: false,
            _guard: guard,
        }
    }

    pub fn answering(on_dns: impl Fn(u64, &[u8]) -> bool + Send + Sync + 'static) -> Self {
        let state = TestState::default();
        *lock(&state.on_dns) = Some(Box::new(on_dns));
        Self::new(Arc::new(state))
    }
}

impl NodeOps for TestNode {
    fn send_gso<'p>(&self, packets: impl IntoIterator<Item = (&'p [u8], u16)>) -> usize {
        if self.state.block_send.load(Ordering::SeqCst) {
            return 0;
        }
        let mut n = 0;
        for (pkt, _) in packets {
            if let Some(cb) = lock(&self.state.on_send).as_ref() {
                cb(pkt);
            }
            n += 1;
        }
        n
    }

    fn take_rx(&mut self, wake: Arc<Notify>) -> Option<Box<dyn DirectRx>> {
        if self.rx_taken || self.state.no_rx.load(Ordering::SeqCst) {
            return None;
        }
        self.rx_taken = true;
        Some(Box::new(ControlledRx {
            wake,
            log: self.state.handover.clone(),
        }))
    }

    fn query_dns(&self, id: u64, query: &[u8]) -> bool {
        lock(&self.state.on_dns)
            .as_ref()
            .is_some_and(|reply| reply(id, query))
    }

    fn control(&self, id: u64, request: &str) -> bool {
        lock(&self.state.on_control)
            .as_ref()
            .is_some_and(|cb| cb(id, request))
    }

    fn serve_peerapi(&self, conn: i64, remote: SocketAddr, local: SocketAddr) -> bool {
        lock(&self.state.on_peerapi)
            .as_ref()
            .is_some_and(|tx| tx.send((conn, remote, local)).is_ok())
    }

    fn link_changed(&self) {
        self.state.link_changes.fetch_add(1, Ordering::SeqCst);
    }
}

impl Drop for TestNode {
    fn drop(&mut self) {
        self.state.dropped.store(true, Ordering::SeqCst);
        self.state.drop_count.fetch_add(1, Ordering::SeqCst);
    }
}
