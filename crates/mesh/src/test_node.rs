//! The node of the tests of this crate and of its hosts.

use std::io;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use concord_common::Tasks;
use concord_common::mesh::MeshPing;
use concord_common::sync::lock;
use concord_proxy::stack::DirectRx;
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

struct ControlledRx(Arc<HandoverLog>);

impl DirectRx for ControlledRx {
    fn open(&mut self) {
        self.0.opens.fetch_add(1, Ordering::SeqCst);
        lock(&self.0.events).push("open");
        let hook = lock(&self.0.on_open).take();
        if let Some(hook) = hook {
            hook();
        }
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

    pub(crate) fn send_gso<'p>(
        &self,
        packets: impl IntoIterator<Item = (&'p [u8], u16)>,
    ) -> Option<usize> {
        if self.state.block_send.load(Ordering::SeqCst) {
            return Some(0);
        }
        let mut n = 0;
        for (pkt, _) in packets {
            if let Some(cb) = lock(&self.state.on_send).as_ref() {
                cb(pkt);
            }
            n += 1;
        }
        Some(n)
    }

    pub(crate) fn ready(self) -> (ManagedNode, Box<dyn DirectRx>) {
        let rx = ControlledRx(self.state.handover.clone());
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
