//! Places at which a test can watch or hold the code. Outside tests a probe does nothing.

#[cfg(any(test, feature = "test-support"))]
pub use scripted::*;
#[cfg(not(any(test, feature = "test-support")))]
pub(crate) use silent::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Point {
    /// An admitted call holds the node gate and has not reached the node.
    AdmittedCall,
    DrainWaits,
    /// The calls admitted under the old view are over and the new one is not visible yet.
    Drained,
    NameWaits,
    BeforeHandOut,
    /// Inline RX borrowed the stack and has not entered it.
    InlineBorrowed,
    DetachWaits,
    DetachTimedOut,
    /// Tells the send task's `AbortHandle`.
    SendSpawned,
    SendBlocked,
    SendEnded,
    Supervise,
    /// Tells the `TaskTracker` of the stopping node that is waited for.
    StopWaits,
    StateRead,
    WritesEnded,
    BeforeSuffixWrite,
    /// Tells whether the suffix write succeeded.
    SuffixWritten,
}

#[cfg(not(any(test, feature = "test-support")))]
mod silent {
    use std::future::Ready;

    use super::Point;

    #[derive(Clone, Default)]
    pub(crate) struct Probes {}

    const _: () = assert!(size_of::<Probes>() == 0);

    impl Probes {
        #[inline(always)]
        pub(crate) fn hit(&self, _: Point) {}

        #[inline(always)]
        pub(crate) fn tell<T>(&self, _: Point, _: impl FnOnce() -> T) {}

        #[inline(always)]
        pub(crate) fn pause(&self, _: Point) -> Ready<()> {
            std::future::ready(())
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
mod scripted {
    use std::any::Any;
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex, mpsc};
    use std::time::Duration;

    use concord_common::sync::lock;
    use tokio::sync::{Notify, mpsc as async_mpsc, oneshot};

    use super::Point;

    type Teller = Box<dyn Fn(Box<dyn Any>) + Send>;

    #[derive(Default)]
    struct Script {
        hits: usize,
        once: VecDeque<Box<dyn FnOnce() + Send>>,
        stalls: VecDeque<(oneshot::Sender<()>, oneshot::Receiver<()>)>,
        teller: Option<Teller>,
    }

    struct Shared {
        scripts: Mutex<[Script; Point::SuffixWritten as usize + 1]>,
        hit: Notify,
    }

    #[derive(Clone)]
    pub struct Probes(Arc<Shared>);

    impl Default for Probes {
        fn default() -> Self {
            let scripts = Mutex::new(std::array::from_fn(|_| Script::default()));
            // The first lock allocates on macOS, which inline RX is tested not to do.
            drop(lock(&scripts));
            Self(Arc::new(Shared {
                scripts,
                hit: Notify::new(),
            }))
        }
    }

    impl Probes {
        pub(crate) fn hit(&self, point: Point) {
            self.tell(point, || ());
        }

        pub(crate) fn tell<T: 'static>(&self, point: Point, value: impl FnOnce() -> T) {
            let once = self.script(point, |script| {
                script.hits += 1;
                if let Some(teller) = &script.teller {
                    teller(Box::new(value()));
                }
                script.once.pop_front()
            });
            self.0.hit.notify_waiters();
            if let Some(once) = once {
                once();
            }
        }

        pub(crate) async fn pause(&self, point: Point) {
            let stall = self.script(point, |script| script.stalls.pop_front());
            if let Some((entered, release)) = stall {
                let _ = entered.send(());
                let _ = release.await;
            }
        }

        pub fn once(&self, point: Point, f: impl FnOnce() + Send + 'static) {
            self.script(point, |script| script.once.push_back(Box::new(f)));
        }

        pub fn hold(&self, point: Point) -> Hold {
            let (entered_tx, entered) = mpsc::channel();
            let (release, release_rx) = mpsc::channel::<()>();
            self.once(point, move || {
                let _ = entered_tx.send(());
                let _ = release_rx.recv();
            });
            Hold {
                point,
                entered,
                _release: release,
            }
        }

        pub fn stall(&self, point: Point) -> Stall {
            let (entered_tx, entered) = oneshot::channel();
            let (release, release_rx) = oneshot::channel();
            self.script(point, |script| {
                script.stalls.push_back((entered_tx, release_rx));
            });
            Stall {
                point,
                entered,
                _release: release,
            }
        }

        /// What every hit from now on tells: `()` at a point that says nothing more.
        pub fn told<T: Send + 'static>(&self, point: Point) -> Told<T> {
            let (tx, rx) = async_mpsc::unbounded_channel();
            let teller = move |value: Box<dyn Any>| {
                let value = value.downcast().expect("the point tells another type");
                let _ = tx.send(*value);
            };
            self.script(point, |script| script.teller = Some(Box::new(teller)));
            Told { point, rx }
        }

        pub async fn reached(&self, point: Point, hits: usize) {
            loop {
                let mut hit = std::pin::pin!(self.0.hit.notified());
                hit.as_mut().enable();
                if self.script(point, |script| script.hits) >= hits {
                    return;
                }
                hit.await;
            }
        }

        fn script<R>(&self, point: Point, f: impl FnOnce(&mut Script) -> R) -> R {
            f(&mut lock(&self.0.scripts)[point as usize])
        }
    }

    pub struct Hold {
        point: Point,
        entered: mpsc::Receiver<()>,
        _release: mpsc::Sender<()>,
    }

    impl Hold {
        pub fn entered(&self) {
            if self.entered.recv_timeout(Duration::from_secs(2)).is_err() {
                panic!("nothing reached {:?}", self.point);
            }
        }

        pub fn release(self) {}
    }

    pub struct Stall {
        point: Point,
        entered: oneshot::Receiver<()>,
        _release: oneshot::Sender<()>,
    }

    impl Stall {
        pub async fn entered(&mut self) {
            match tokio::time::timeout(Duration::from_secs(2), &mut self.entered).await {
                Ok(Ok(())) => {}
                _ => panic!("nothing paused at {:?}", self.point),
            }
        }

        pub fn release(self) {}
    }

    pub struct Told<T> {
        point: Point,
        rx: async_mpsc::UnboundedReceiver<T>,
    }

    impl<T> Told<T> {
        pub async fn next(&mut self) -> T {
            match tokio::time::timeout(Duration::from_secs(2), self.rx.recv()).await {
                Ok(Some(value)) => value,
                _ => panic!("nothing reached {:?}", self.point),
            }
        }

        pub fn try_next(&mut self) -> Option<T> {
            self.rx.try_recv().ok()
        }
    }
}
