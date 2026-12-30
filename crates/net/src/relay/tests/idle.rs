use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use tokio::time::timeout;

use super::*;

const HOUR: Duration = Duration::from_secs(3600);

type Finish = fn(&IdleRelay);
type Expected = fn(&RelayEnd) -> bool;

struct IdleRelay {
    session: Arc<Session>,
    meter: Arc<Counters>,
    cancel: CancellationToken,
    polls: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<RelayOutcome>,
    _far: TcpStream,
}

impl IdleRelay {
    async fn start() -> IdleRelay {
        let (near, far) = crate::test_support::loopback_pair().await;
        tokio::time::pause();
        let session = Arc::<Session>::default();
        let stack = Attaching {
            outgoing: Vec::new(),
            session: session.clone(),
            on_attach: Some(Box::new(drop)),
        };
        let meter = Arc::new(Counters::default());
        let cancel = CancellationToken::new();
        let polls = Arc::new(AtomicUsize::new(0));
        let task = tokio::spawn({
            let (meter, cancel, polls) = (meter.clone(), cancel.clone(), polls.clone());
            async move {
                let mut relaying = pin!(relay(
                    Box::new(stack),
                    Box::new(near),
                    meter.as_ref(),
                    &cancel
                ));
                poll_fn(|cx| {
                    polls.fetch_add(1, Ordering::Relaxed);
                    relaying.as_mut().poll(cx)
                })
                .await
            }
        });
        IdleRelay {
            session,
            meter,
            cancel,
            polls,
            task,
            _far: far,
        }
    }

    /// Uploads as the stack does: it wakes the relay only when that asked for it.
    fn upload(&self, bytes: u64) {
        self.session.up.fetch_add(bytes, Ordering::Relaxed);
        if self.session.parked.swap(false, Ordering::Relaxed) {
            self.wake();
        }
    }

    fn wake(&self) {
        if let Some(waker) = lock(&self.session.waker).take() {
            waker.wake();
        }
    }

    fn reported(&self) -> u64 {
        self.meter.up.load(Ordering::Relaxed)
    }

    async fn polls_over(&self, time: Duration) -> usize {
        let before = self.polls.load(Ordering::Relaxed);
        sleep(time).await;
        self.polls.load(Ordering::Relaxed) - before
    }
}

#[tokio::test]
async fn an_idle_attached_relay_sleeps_until_bytes_move() {
    let relay = IdleRelay::start().await;
    sleep(Duration::from_secs(3)).await;
    for sent in [7, 14] {
        assert_eq!(relay.polls_over(HOUR).await, 0, "an idle relay woke up");

        relay.upload(3);
        sleep(Duration::from_millis(1)).await;
        assert_eq!(relay.reported(), sent - 4);

        relay.upload(4);
        let polls = relay.polls_over(ATTACHED_REPORT).await;
        assert_eq!(
            relay.reported(),
            sent,
            "a moving relay reports every period"
        );
        assert_eq!(polls, 1);
        sleep(Duration::from_secs(3)).await;
    }
}

#[tokio::test]
async fn bytes_that_move_as_an_attached_relay_parks_are_reported() {
    let relay = IdleRelay::start().await;
    relay.session.racing.store(9, Ordering::Relaxed);
    sleep(Duration::from_secs(3)).await;
    assert_eq!(relay.session.racing.load(Ordering::Relaxed), 0);
    assert_eq!(relay.reported(), 9, "bytes moved while parking were missed");
    assert_eq!(relay.polls_over(HOUR).await, 0);
}

#[tokio::test]
async fn an_idle_attached_relay_ends_at_once_with_its_last_bytes() {
    let ends: [(Finish, Expected); 3] = [
        (
            |relay| relay.cancel.cancel(),
            |end| matches!(end, RelayEnd::Cancelled),
        ),
        (
            |relay| {
                relay.session.failed.store(true, Ordering::Release);
                relay.wake();
            },
            |end| matches!(end, RelayEnd::Error(_)),
        ),
        (
            |relay| {
                relay.session.done.store(true, Ordering::Release);
                relay.wake();
            },
            |end| matches!(end, RelayEnd::Eof),
        ),
    ];
    for (finish, expected) in ends {
        let mut relay = IdleRelay::start().await;
        sleep(HOUR).await;
        relay.session.up.fetch_add(5, Ordering::Relaxed);
        finish(&relay);
        let outcome = timeout(Duration::from_millis(1), &mut relay.task)
            .await
            .expect("an idle relay did not hear of its end")
            .unwrap();
        assert!(expected(&outcome.end), "{:?}", outcome.end);
        assert_eq!((outcome.upload, relay.reported()), (5, 5));
        tokio::time::resume();
    }
}
