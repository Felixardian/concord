//! A fake control server, a fake relay and an [`Env`](crate::Env) on loopback, for tests.
//!
//! A fake owns every task it starts. Dropping it ends them, and panics if one of them panicked.

mod control;
mod env;
mod relay;

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

pub use control::{Device, FakeControl};
pub use env::TestEnv;
pub use relay::FakeRelay;

#[derive(Clone)]
struct Scope {
    stop: CancellationToken,
    panicked: Arc<AtomicBool>,
}

struct PanicNote(Arc<AtomicBool>);

impl Drop for PanicNote {
    fn drop(&mut self) {
        if thread::panicking() {
            self.0.store(true, Ordering::SeqCst);
        }
    }
}

impl Scope {
    fn new() -> Self {
        Self {
            stop: CancellationToken::new(),
            panicked: Arc::default(),
        }
    }

    fn child(&self) -> Self {
        Self {
            stop: self.stop.child_token(),
            panicked: self.panicked.clone(),
        }
    }

    fn cancel(&self) {
        self.stop.cancel();
    }

    fn spawn(&self, task: impl Future<Output = ()> + Send + 'static) {
        let stop = self.stop.clone();
        let note = PanicNote(self.panicked.clone());
        tokio::spawn(async move {
            let _note = note;
            tokio::select! {
                () = stop.cancelled() => {}
                () = task => {}
            }
        });
    }

    fn check(&self) {
        assert!(
            !self.panicked.load(Ordering::SeqCst),
            "a task of a fake server panicked; its message is above"
        );
    }
}

/// Keeps HTTP/2 streams inside the scope, which `tokio::spawn` would not.
impl<F> hyper::rt::Executor<F> for Scope
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    fn execute(&self, task: F) {
        self.spawn(async move {
            task.await;
        });
    }
}

/// The root of a fake's tasks, held by the fake alone.
struct Owner(Scope);

impl Drop for Owner {
    fn drop(&mut self) {
        self.0.cancel();
        if !thread::panicking() {
            self.0.check();
        }
    }
}

async fn bind() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a loopback listener");
    let addr = listener.local_addr().expect("a bound listener");
    (listener, addr)
}

fn accept(scope: &Scope, listener: TcpListener, mut serve: impl FnMut(TcpStream) + Send + 'static) {
    scope.spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            serve(stream);
        }
    });
}

async fn until_changed<T>(state: &watch::Sender<T>, mut done: impl FnMut() -> bool) {
    let mut changes = state.subscribe();
    loop {
        drop(changes.borrow_and_update());
        if done() || changes.changed().await.is_err() {
            return;
        }
    }
}
