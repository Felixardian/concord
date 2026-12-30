use std::future::poll_fn;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;

use super::*;
use crate::relay::tests::wait_queued;
use crate::test_support::loopback_pair;

/// The batches are the process's, so one test at a time counts them.
static ALONE: Mutex<()> = Mutex::const_new(());

fn payload(len: usize) -> Vec<u8> {
    (0..len).map(|n| (n % 251) as u8).collect()
}

/// Waits for a batch that another relay in this process may hold.
async fn copy(gather: &mut Gather, src: &TcpStream, dst: &TcpStream) -> usize {
    loop {
        match poll_fn(|cx| gather.poll_copy(cx, src, dst)).await.unwrap() {
            Some(moved) => return moved,
            None => tokio::task::yield_now().await,
        }
    }
}

async fn all_batches() -> SemaphorePermit<'static> {
    BATCHES.acquire_many(workers() as u32).await.unwrap()
}

/// Copies until the receiver, which does not read, stops a batch halfway.
async fn block(gather: &mut Gather, src: &TcpStream, dst: &TcpStream) -> usize {
    let mut moved = 0;
    loop {
        src.readable().await.unwrap();
        match poll_fn(|cx| Poll::Ready(gather.poll_copy(cx, src, dst))).await {
            Poll::Ready(step) => moved += step.unwrap().unwrap_or_default(),
            Poll::Pending if gather.batch.is_some() => return moved,
            Poll::Pending => tokio::task::yield_now().await,
        }
    }
}

#[tokio::test]
async fn a_batch_held_by_a_slow_reader_arrives_before_the_end_of_its_source() {
    let _alone = ALONE.lock().await;
    let (mut sender, source) = loopback_pair().await;
    let (mut target, mut receiver) = loopback_pair().await;
    let sent = payload(8 << 20);
    let sending = tokio::spawn({
        let sent = sent.clone();
        async move {
            sender.write_all(&sent).await.unwrap();
            sender.shutdown().await.unwrap();
        }
    });
    let mut gather = Gather::default();
    let mut moved = block(&mut gather, &source, &target).await;
    let receiving = tokio::spawn(async move {
        let mut received = Vec::new();
        receiver.read_to_end(&mut received).await.unwrap();
        received
    });
    loop {
        match copy(&mut gather, &source, &target).await {
            0 => break,
            step => moved += step,
        }
    }
    target.shutdown().await.unwrap();
    sending.await.unwrap();
    assert_eq!(moved, sent.len());
    assert!(receiving.await.unwrap() == sent);
}

#[tokio::test]
async fn a_dropped_batch_gives_its_place_back() {
    let _alone = ALONE.lock().await;
    let (mut sender, source) = loopback_pair().await;
    let (target, _receiver) = loopback_pair().await;
    let sending = tokio::spawn(async move { sender.write_all(&payload(8 << 20)).await });
    let returned = async {
        let mut gather = Gather::default();
        block(&mut gather, &source, &target).await;
        assert!(BATCHES.available_permits() < workers());
        drop(gather);
        drop(all_batches().await);
    };
    tokio::time::timeout(Duration::from_secs(10), returned)
        .await
        .expect("a batch kept its place");
    sending.abort();
}

#[tokio::test]
async fn no_batch_is_taken_past_one_per_worker() {
    let _alone = ALONE.lock().await;
    let (mut sender, source) = loopback_pair().await;
    let (target, mut receiver) = loopback_pair().await;
    sender.write_all(b"queued").await.unwrap();
    let mut gather = Gather::default();
    let taken = all_batches().await;
    let refused = poll_fn(|cx| gather.poll_copy(cx, &source, &target)).await;
    assert!(matches!(refused, Ok(None)));
    drop(taken);
    assert_eq!(copy(&mut gather, &source, &target).await, 6);
    let mut received = [0; 6];
    receiver.read_exact(&mut received).await.unwrap();
    assert_eq!(&received, b"queued");
}

#[tokio::test]
async fn a_batch_costs_the_task_as_much_budget_as_the_calls_it_replaced() {
    let _alone = ALONE.lock().await;
    let (mut sender, source) = loopback_pair().await;
    let (target, _receiver) = loopback_pair().await;
    let sent = COPY_BUFFER_SIZE + COPY_BUFFER_SIZE / 2;
    sender.write_all(&payload(sent)).await.unwrap();
    wait_queued(&source, sent).await;
    let mut gather = Gather::default();
    let left = |cx: &mut Context<'_>| {
        let mut left = 0;
        while let Poll::Ready(unit) = poll_proceed(cx) {
            unit.made_progress();
            left += 1;
        }
        left
    };
    tokio::task::yield_now().await;
    let whole = poll_fn(|cx| Poll::Ready(left(cx))).await;
    tokio::task::yield_now().await;
    let (moved, rest) = poll_fn(|cx| {
        let moved = match gather.poll_copy(cx, &source, &target) {
            Poll::Ready(step) => step.unwrap(),
            Poll::Pending => return Poll::Pending,
        };
        assert!(gather.poll_copy(cx, &source, &target).is_pending());
        Poll::Ready((moved, left(cx)))
    })
    .await;
    assert_eq!(moved, Some(sent));
    // Two buffers, each read and written once.
    assert!(whole - rest >= 4, "{whole} units before, {rest} after");
}

#[cfg(windows)]
#[tokio::test]
async fn bare_tcp_sockets_move_batches_once_the_transfer_is_long() {
    use crate::relay::{Half, Step};

    let _alone = ALONE.lock().await;
    let (mut sender, mut source) = loopback_pair().await;
    let (mut target, mut receiver) = loopback_pair().await;
    let payload = payload(3_000_000);
    let sent = payload.clone();
    let sending = tokio::spawn(async move {
        sender.write_all(&sent).await.unwrap();
        sender.shutdown().await.unwrap();
    });
    let receiving = tokio::spawn(async move {
        let mut received = Vec::new();
        receiver.read_to_end(&mut received).await.unwrap();
        received
    });
    let steps = std::cell::RefCell::new(Vec::new());
    let note = |bytes| steps.borrow_mut().push(bytes);
    let mut half = Half::new();
    loop {
        let left = payload.len() - half.total as usize;
        if left > 0 {
            wait_queued(&source, left.min(COPY_BUFFER_SIZE + 1)).await;
        }
        let step = poll_fn(|cx| half.poll(cx, &mut source, &mut target, &note)).await;
        if let Step::Finished = step.unwrap() {
            break;
        }
    }
    sending.await.unwrap();
    assert!(receiving.await.unwrap() == payload);
    let mut before = 0;
    let (mut single, mut batched) = (0, 0);
    for step in steps.into_inner() {
        let side = if before < AFTER {
            &mut single
        } else {
            &mut batched
        };
        *side = step.max(*side);
        before += step;
    }
    assert!(
        single <= COPY_BUFFER_SIZE as u64,
        "{single} bytes at once before the threshold"
    );
    assert!(
        batched > COPY_BUFFER_SIZE as u64,
        "{batched} bytes at once after it"
    );
}
