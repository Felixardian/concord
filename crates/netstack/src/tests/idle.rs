use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Wake, Waker};

use concord_common::{Attached, DirectIo};

use super::*;

#[derive(Default)]
pub(super) struct Woken(AtomicBool);

impl Wake for Woken {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
}

impl Woken {
    fn park(self: &Arc<Self>, attached: &mut Box<dyn Attached>) {
        let waker = Waker::from(self.clone());
        let done = attached.poll_done(&mut Context::from_waker(&waker));
        assert!(done.is_pending());
        attached.wake_on_move();
        self.0.store(false, Ordering::Relaxed);
    }

    pub(super) fn take(&self) -> bool {
        self.0.swap(false, Ordering::Relaxed)
    }
}

#[tokio::test(flavor = "current_thread")]
async fn bytes_either_way_wake_a_parked_relay_once_they_are_counted() {
    let mut link = Link::new(0, 0);
    let (client_addr, server_addr) = addrs();
    let mut client = link
        .client
        .connect(client_addr, server_addr, Congestion::Cubic)
        .unwrap();
    drive(&mut link, |l| !l.accepted.is_empty(), 10).await;
    let mut server = link.accepted.pop().unwrap();
    let (near, mut far) = concord_test_support::tcp_pair().await;
    let mut attached = server.attach_owned(&mut Some(near.into())).unwrap();
    let woken = Arc::new(Woken::default());
    woken.park(&mut attached);
    run_for(&mut link, Duration::from_millis(300)).await;
    assert!(!woken.take(), "nothing moved");

    client.write_all(b"lone upload").await.unwrap();
    link.client.poll(&mut link.to_server);
    let batch = std::mem::take(&mut link.to_server.packets);
    link.deliver_batch(&batch);
    assert_eq!(attached.moved(), (11, 0), "counted as it was written");
    assert!(woken.take());

    client.write_all(b"more").await.unwrap();
    drive(&mut link, |_| attached.moved().0 == 15, 10).await;
    assert!(!woken.take(), "a relay with a timer is not woken");

    woken.park(&mut attached);
    far.write_all(b"answer").await.unwrap();
    drive(&mut link, |_| attached.moved().1 == 6, 10).await;
    assert!(woken.take());
}
