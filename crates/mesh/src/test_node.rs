//! The node of the tests of this crate and of its hosts.

use std::io::{self, IoSlice};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use concord_common::Tasks;
use concord_common::mesh::MeshPing;
use concord_common::sync::lock;
use concord_proxy::stack::{DirectRx, DirectTx};
use concord_tailscale::Traffic;
use tokio::sync::{Notify, oneshot};

use crate::launch::{Answer, ManagedNode};

#[derive(Default)]
pub struct HandoverLog {
    pub events: Mutex<Vec<&'static str>>,
    pub opens: AtomicUsize,
    pub closes: AtomicUsize,
    pub in_visit: AtomicBool,
    /// Wakes the stack that holds the receive side.
    pub wake: Arc<Notify>,
    pub rx_dropped: AtomicBool,
    pub on_open: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    pause_once: AtomicBool,
    pub panic_once: AtomicBool,
    release_visit: (Mutex<bool>, std::sync::Condvar),
}

impl HandoverLog {
    pub fn arm_pause(&self) {
        *lock(&self.release_visit.0) = false;
        self.pause_once.store(true, Ordering::SeqCst);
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

struct ControlledRx(Arc<HandoverLog>, Arc<TestState>);

impl DirectRx for ControlledRx {
    fn open(&mut self) {
        self.0.opens.fetch_add(1, Ordering::SeqCst);
        lock(&self.0.events).push("open");
        let hook = lock(&self.0.on_open).take();
        if let Some(hook) = hook {
            hook();
        }
    }

    fn sender(&self) -> Option<Box<dyn DirectTx>> {
        Some(Box::new(TestTx(self.1.clone())))
    }

    fn close(&mut self) {
        assert!(
            !self.0.in_visit.load(Ordering::SeqCst),
            "ring closed while an earlier visit was still active"
        );
        self.0.closes.fetch_add(1, Ordering::SeqCst);
        lock(&self.0.events).push("close");
    }

    fn drain_batches(&mut self, visit: &mut dyn FnMut(&[&[u8]])) {
        assert!(
            !self.0.panic_once.swap(false, Ordering::SeqCst),
            "a test had the driver panic"
        );
        if self.0.pause_once.swap(false, Ordering::SeqCst) {
            self.0.in_visit.store(true, Ordering::SeqCst);
            lock(&self.0.events).push("visit_enter");
            visit(&[]);
            tokio::task::block_in_place(|| {
                let mut released = lock(&self.0.release_visit.0);
                while !*released {
                    released = self
                        .0
                        .release_visit
                        .1
                        .wait(released)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                }
            });
            lock(&self.0.events).push("visit_exit");
            self.0.in_visit.store(false, Ordering::SeqCst);
        }
    }

    fn wake(&self) -> Arc<Notify> {
        self.0.wake.clone()
    }
}

impl Drop for ControlledRx {
    fn drop(&mut self) {
        self.0.rx_dropped.store(true, Ordering::SeqCst);
    }
}

pub(crate) struct TestTx(pub(crate) Arc<TestState>);

impl DirectTx for TestTx {
    fn has_room(&self) -> bool {
        let blocked = self.0.block_send.load(Ordering::SeqCst);
        self.0.held_back.fetch_or(blocked, Ordering::SeqCst);
        !blocked
    }

    fn send(&mut self, head: &[u8], payload: &[IoSlice<'_>], _segment: u16) {
        if let Some(hook) = lock(&self.0.on_send).as_ref() {
            let parts = payload.iter().flat_map(|part| part.iter());
            hook(&head.iter().chain(parts).copied().collect::<Vec<u8>>());
        }
    }
}

pub type SendHook = Box<dyn Fn(&[u8]) + Send + Sync>;
pub type Reply<T> = oneshot::Sender<io::Result<T>>;
pub type DnsHook = Box<dyn Fn(&[u8], Reply<Vec<u8>>) + Send + Sync>;
pub type AskHook = Box<dyn Fn(Ask) + Send + Sync>;

/// A request the node answers later; one it drops has failed.
pub enum Ask {
    Login(Reply<()>),
    Logout(Reply<()>),
    Ping(IpAddr, Reply<MeshPing>),
    Traffic(Reply<Vec<Traffic>>),
}

#[derive(Default)]
pub struct TestState {
    pub link_changes: Arc<AtomicUsize>,
    pub dropped: AtomicBool,
    pub handover: Arc<HandoverLog>,
    pub block_send: AtomicBool,
    /// Whether a stack has been told that there is no room.
    pub held_back: AtomicBool,
    pub on_send: Mutex<Option<SendHook>>,
    pub on_dns: Mutex<Option<DnsHook>>,
    pub on_ask: Mutex<Option<AskHook>>,
}

/// The node of a test: silent until its state is given something to do.
pub struct TestNode {
    state: Arc<TestState>,
    /// What is left of the node once it is dropped: a task of `Tasks` that ends with the guard.
    guard: Option<(Tasks, Box<dyn Send>)>,
}

impl TestNode {
    pub fn new(state: Arc<TestState>) -> Self {
        Self { state, guard: None }
    }

    pub fn idle() -> Self {
        Self::new(Arc::default())
    }

    pub fn guarded(tasks: &Tasks, guard: impl Send + 'static) -> Self {
        Self::holding(Arc::default(), tasks, Box::new(guard))
    }

    /// The node has stopped once `guard` has been dropped.
    pub fn holding(state: Arc<TestState>, tasks: &Tasks, guard: Box<dyn Send>) -> Self {
        let mut node = Self::new(state);
        node.guard = Some((tasks.clone(), guard));
        node
    }

    pub fn answering(on_dns: impl Fn(&[u8], Reply<Vec<u8>>) + Send + Sync + 'static) -> Self {
        let state = TestState::default();
        *lock(&state.on_dns) = Some(Box::new(on_dns));
        Self::new(Arc::new(state))
    }

    #[cfg(test)]
    pub(crate) fn state(&self) -> Arc<TestState> {
        self.state.clone()
    }

    pub(crate) fn ready(self) -> (ManagedNode, Box<dyn DirectRx>) {
        let rx = ControlledRx(self.state.handover.clone(), self.state.clone());
        (ManagedNode::Test(self), Box::new(rx))
    }

    pub(crate) fn link_changed(&self) {
        self.state.link_changes.fetch_add(1, Ordering::SeqCst);
    }

    pub(crate) fn query_dns(&self, query: &[u8]) -> Answer<Vec<u8>> {
        answer(|reply| {
            if let Some(ask) = lock(&self.state.on_dns).as_ref() {
                ask(query, reply);
            }
        })
    }

    pub(crate) fn login(&self) -> Answer<()> {
        self.ask(Ask::Login)
    }

    pub(crate) fn logout(&self) -> Answer<()> {
        self.ask(Ask::Logout)
    }

    pub(crate) fn ping(&self, peer: IpAddr) -> Answer<MeshPing> {
        self.ask(|reply| Ask::Ping(peer, reply))
    }

    pub(crate) fn traffic(&self) -> Answer<Vec<Traffic>> {
        self.ask(Ask::Traffic)
    }

    fn ask<T: Send + 'static>(&self, request: impl FnOnce(Reply<T>) -> Ask) -> Answer<T> {
        answer(|reply| {
            if let Some(ask) = lock(&self.state.on_ask).as_ref() {
                ask(request(reply));
            }
        })
    }
}

fn answer<T: Send + 'static>(ask: impl FnOnce(Reply<T>)) -> Answer<T> {
    let (reply, answer) = oneshot::channel();
    ask(reply);
    Box::pin(async move {
        let gone = |_| Err(io::ErrorKind::BrokenPipe.into());
        answer.await.unwrap_or_else(gone)
    })
}

impl Drop for TestNode {
    fn drop(&mut self) {
        self.state.dropped.store(true, Ordering::SeqCst);
        if let Some((tasks, guard)) = self.guard.take() {
            tasks.spawn_blocking(move || drop(guard));
        }
    }
}
