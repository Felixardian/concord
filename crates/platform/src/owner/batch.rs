use std::sync::{Arc, Mutex};
use std::time::Duration;

use concord_common::sync;
use tokio::sync::oneshot;

type Waiting<Q, A> = Vec<(Q, oneshot::Sender<A>)>;

/// Lets callers that wait while a table is being read share the next read. Nobody is
/// answered from a read already under way: it may have passed the row they need.
pub struct Batch<Q, A, S> {
    waiting: Arc<Mutex<Waiting<Q, A>>>,
    reader: Arc<tokio::sync::Mutex<S>>,
}

impl<Q, A, S: Default> Default for Batch<Q, A, S> {
    fn default() -> Self {
        Self {
            waiting: Arc::default(),
            reader: Arc::default(),
        }
    }
}

impl<Q: Send + 'static, A: Send + 'static, S: Send + 'static> Batch<Q, A, S> {
    pub async fn ask(
        &self,
        query: Q,
        read: impl FnOnce(&mut S, &[Q]) -> Vec<A> + Send + 'static,
    ) -> Option<A> {
        let (reply, mut answer) = oneshot::channel();
        sync::lock(&self.waiting).push((query, reply));
        let mut state = tokio::select! {
            biased;
            answer = &mut answer => return answer.ok(),
            state = self.reader.clone().lock_owned() => state,
        };
        let waiting = self.waiting.clone();
        super::blocking(move || {
            let (queries, replies): (Vec<_>, Vec<_>) = std::mem::take(&mut *sync::lock(&waiting))
                .into_iter()
                .filter(|(_, reply)| !reply.is_closed())
                .unzip();
            if queries.is_empty() {
                return;
            }
            for (reply, answer) in replies.into_iter().zip(read(&mut state, &queries)) {
                let _ = reply.send(answer);
            }
        })
        .await?;
        answer.await.ok()
    }

    /// `ask`, after which `expire` runs once `lifetime` has passed, even when nobody asks again.
    pub async fn ask_keeping(
        &self,
        query: Q,
        lifetime: Duration,
        expire: fn(&mut S),
        read: impl FnOnce(&mut S, &[Q]) -> Vec<A> + Send + 'static,
    ) -> Option<A> {
        let kept = Arc::downgrade(&self.reader);
        self.ask(query, move |state, queries| {
            let answers = read(state, queries);
            tokio::spawn(async move {
                tokio::time::sleep(lifetime).await;
                if let Some(state) = kept.upgrade() {
                    expire(&mut *state.lock().await);
                }
            });
            answers
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use super::*;

    type Reads = Batch<&'static str, u32, u32>;

    fn answer_all(reads: &mut u32, queries: &[&'static str]) -> Vec<u32> {
        *reads += 1;
        vec![*reads; queries.len()]
    }

    struct Held {
        asked: tokio::task::JoinHandle<Option<u32>>,
        started: oneshot::Receiver<()>,
        release: mpsc::Sender<()>,
    }

    fn ask_and_hold(batch: &Arc<Reads>, name: &'static str) -> Held {
        let (start, started) = oneshot::channel();
        let (release, released) = mpsc::channel();
        let batch = batch.clone();
        let asked = tokio::spawn(async move {
            batch
                .ask(name, move |reads, queries| {
                    let _ = start.send(());
                    let _ = released.recv();
                    answer_all(reads, queries)
                })
                .await
        });
        Held {
            asked,
            started,
            release,
        }
    }

    fn ask(batch: &Arc<Reads>, name: &'static str) -> tokio::task::JoinHandle<Option<u32>> {
        let batch = batch.clone();
        tokio::spawn(async move { batch.ask(name, answer_all).await })
    }

    async fn waiting(batch: &Reads, count: usize) {
        while sync::lock(&batch.waiting).len() != count {
            tokio::task::yield_now().await;
        }
    }

    async fn within<T>(work: impl Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(10), work)
            .await
            .expect("a lookup hung")
    }

    #[tokio::test]
    async fn lookups_that_wait_share_the_next_read_and_not_the_one_under_way() {
        let batch = Arc::new(Reads::default());
        let first = ask_and_hold(&batch, "first");
        within(first.started).await.unwrap();
        let late = [ask(&batch, "second"), ask(&batch, "third")];
        within(waiting(&batch, 2)).await;
        drop(first.release);
        assert_eq!(within(first.asked).await.unwrap(), Some(1));
        for asked in late {
            assert_eq!(within(asked).await.unwrap(), Some(2));
        }
    }

    #[tokio::test]
    async fn a_reader_that_gives_up_still_answers_the_others() {
        let batch = Arc::new(Reads::default());
        let first = ask_and_hold(&batch, "first");
        within(first.started).await.unwrap();
        let reader = ask_and_hold(&batch, "reader");
        within(waiting(&batch, 1)).await;
        let other = ask(&batch, "other");
        within(waiting(&batch, 2)).await;
        drop(first.release);
        within(reader.started).await.unwrap();
        reader.asked.abort();
        assert!(within(reader.asked).await.unwrap_err().is_cancelled());
        drop(reader.release);
        assert_eq!(within(other).await.unwrap(), Some(2));
    }

    #[tokio::test(start_paused = true)]
    async fn what_a_read_left_is_dropped_without_another_lookup() {
        let batch = Reads::default();
        let lifetime = Duration::from_secs(1);
        let ask = || batch.ask_keeping("one", lifetime, |reads| *reads = 0, answer_all);
        assert_eq!(ask().await, Some(1));
        assert_eq!(ask().await, Some(2));
        tokio::time::sleep(lifetime * 2).await;
        assert_eq!(ask().await, Some(1));
    }

    #[tokio::test]
    async fn a_read_that_panics_answers_nothing_and_leaves_the_table_readable() {
        let batch = Arc::new(Reads::default());
        let failed = within(batch.ask("first", |_, _| panic!("a broken read"))).await;
        assert_eq!(failed, None);
        assert_eq!(within(batch.ask("second", answer_all)).await, Some(1));
    }
}
