// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// SPDX-License-Identifier: MPL-2.0

// Concord: the timer task sleeps until the next deadline.

use std::sync::Arc;
use std::time::Duration;

use futures::{FutureExt, Stream, StreamExt};
use mock_instant::thread_local::MockClock;
use tokio::task::yield_now;

use super::mock::{self, MockDevice};
use super::{get_first_and_only_peer, send_and_expect_delivery};
use crate::noise::TimerParams;
use crate::packet::WgKind;

const MS: Duration = Duration::from_millis(1);

const fn secs(secs: u64) -> Duration {
    Duration::from_secs(secs)
}

/// Let every task run until it waits.
async fn settle() {
    for _ in 0..200 {
        yield_now().await;
    }
}

/// Advance the clock WireGuard reads together with the one tokio's timers run on, in steps that
/// keep what falls due in between in its order.
async fn advance(mut time: Duration) {
    settle().await;
    while !time.is_zero() {
        let step = time.min(secs(1));
        MockClock::advance(step);
        tokio::time::advance(step).await;
        settle().await;
        time -= step;
    }
}

/// The next packet is sent when `time` has passed, and none before.
async fn sent_after(packets: &mut (impl Stream<Item = WgKind> + Unpin), time: Duration) -> WgKind {
    advance(time - MS).await;
    let early = packets.next().now_or_never();
    assert!(early.is_none(), "sent before {time:?}: {early:?}");
    advance(MS).await;
    let sent = packets.next().now_or_never().flatten();
    sent.unwrap_or_else(|| panic!("nothing was sent after {time:?}"))
}

fn is_keepalive(packet: &WgKind) -> bool {
    matches!(packet, WgKind::Data(data) if data.is_keepalive())
}

async fn has_session(device: &MockDevice) -> bool {
    device.device.peers().await[0].stats.last_handshake.is_some()
}

/// The clock WireGuard reads is moved past the life of the session, so that a visit to the peers
/// shows: it drops the session.
#[tokio::test(start_paused = true)]
async fn an_idle_tunnel_does_not_wake() {
    let (alice, mut bob, _eve) = mock::device_pair().await;
    send_and_expect_delivery(&alice, &mut bob, &mock::packet(b"data")).await;
    // Bob's passive keepalive is the last thing due before the session is replaced.
    advance(secs(16)).await;
    MockClock::advance(secs(200));

    tokio::time::advance(secs(60)).await;
    settle().await;
    assert!(has_session(&alice).await && has_session(&bob).await);

    // Asking for the session read the clock, which wakes the task past its deadline.
    settle().await;
    assert!(!has_session(&alice).await && !has_session(&bob).await);
}

#[tokio::test(start_paused = true)]
async fn a_handshake_started_while_the_timers_sleep_is_retried_on_time() {
    let (mut alice, bob, eve) = mock::device_pair().await;
    bob.device.suspend().await;
    let key = get_first_and_only_peer(&alice).await.public_key;
    let params = TimerParams {
        rekey_timeout: secs(5)..=secs(5),
        ..TimerParams::default()
    };
    let set = |peer: &mut crate::device::configure::PeerMut| {
        peer.dangerously_set_timer_params(Some(params));
    };
    assert!(alice.device.modify_peer(&key, set).await.unwrap());
    advance(secs(60)).await;

    let mut packets = std::pin::pin!(eve.wg());
    alice.app_tx.send(mock::packet(b"data")).await;
    settle().await;
    let first = packets.next().now_or_never().flatten();
    assert!(matches!(first, Some(WgKind::HandshakeInit(_))));
    for _ in 0..3 {
        let retry = sent_after(&mut packets, secs(5)).await;
        assert!(matches!(retry, WgKind::HandshakeInit(_)));
    }
}

#[tokio::test(start_paused = true)]
async fn keepalives_and_the_rekey_are_sent_at_their_deadlines() {
    let (mut alice, mut bob, eve) = mock::device_pair().await;
    advance(secs(60)).await;
    send_and_expect_delivery(&alice, &mut bob, &mock::packet(b"data")).await;
    advance(secs(10)).await;
    let mut packets = std::pin::pin!(eve.wg());

    // The session is 10 s old.
    send_and_expect_delivery(&alice, &mut bob, &mock::packet(b"data")).await;
    settle().await;
    assert!(packets.next().now_or_never().is_some());
    assert!(is_keepalive(&sent_after(&mut packets, secs(10)).await));

    let key = get_first_and_only_peer(&alice).await.public_key;
    let set = |peer: &mut crate::device::configure::PeerMut| peer.set_keepalive(Some(25));
    assert!(alice.device.modify_peer(&key, set).await.unwrap());
    settle().await;
    let first = packets.next().now_or_never().flatten();
    assert!(first.as_ref().is_some_and(is_keepalive));
    for _ in 0..3 {
        assert!(is_keepalive(&sent_after(&mut packets, secs(25)).await));
    }
    // The session is 120 s old.
    let rekey = sent_after(&mut packets, secs(25)).await;
    assert!(matches!(rekey, WgKind::HandshakeInit(_)));
}

#[tokio::test(start_paused = true)]
async fn sessions_are_replaced_and_dropped_at_their_deadlines() {
    let (alice, mut bob, eve) = mock::device_pair().await;
    advance(secs(60)).await;
    send_and_expect_delivery(&alice, &mut bob, &mock::packet(b"data")).await;
    advance(secs(1)).await;
    send_and_expect_delivery(&alice, &mut bob, &mock::packet(b"data")).await;
    advance(secs(19)).await;
    bob.device.suspend().await;

    let mut packets = std::pin::pin!(eve.wg());
    let rekey = sent_after(&mut packets, secs(100)).await;
    assert!(matches!(rekey, WgKind::HandshakeInit(_)));

    let session = async || {
        let peers = alice.device.peers().await;
        peers[0].stats.last_handshake
    };
    advance(secs(60) - MS).await;
    assert_eq!(session().await, Some(secs(180) - MS));
    advance(MS).await;
    assert_eq!(session().await, None);
}

/// Resuming makes the persistent keepalive due without a word to the timer task.
#[tokio::test(start_paused = true)]
async fn a_resumed_device_visits_its_peers_at_once() {
    let (mut alice, _bob, eve) = mock::device_pair().await;
    let key = get_first_and_only_peer(&alice).await.public_key;
    let set = |peer: &mut crate::device::configure::PeerMut| peer.set_keepalive(Some(25));
    assert!(alice.device.modify_peer(&key, set).await.unwrap());
    advance(secs(1)).await;
    alice.device.suspend().await;

    let mut packets = std::pin::pin!(eve.wg());
    alice.device.resume().await.unwrap();
    settle().await;
    let first = packets.next().now_or_never().flatten();
    assert!(matches!(first, Some(WgKind::HandshakeInit(_))), "{first:?}");
}

/// The timer task ends with the device although it sleeps for minutes.
#[tokio::test(start_paused = true)]
async fn a_sleeping_timer_task_ends_with_its_device() {
    let (alice, bob, _eve) = mock::device_pair().await;
    settle().await;
    let mut wakes = vec![];
    for device in [&alice, &bob] {
        let state = device.device.inner.read().await;
        wakes.push(Arc::downgrade(&state.timer_wake));
    }
    alice.device.stop().await;
    drop(bob);
    settle().await;
    assert!(wakes.iter().all(|wake| wake.strong_count() == 0));
}

/// Off the runtime nothing can stop the device's tasks but the end of the device itself.
#[tokio::test(start_paused = true)]
async fn a_device_dropped_off_the_runtime_is_freed_while_its_timer_task_sleeps() {
    let (alice, _bob, _eve) = mock::device_pair().await;
    settle().await;
    let state = Arc::downgrade(&alice.device.inner);
    std::thread::spawn(move || drop(alice)).join().unwrap();
    settle().await;
    assert_eq!(state.strong_count(), 0);
}

/// tokio's timers do not count the time the system sleeps.
#[tokio::test(start_paused = true)]
async fn the_first_packet_after_a_system_sleep_does_not_use_the_expired_session() {
    let (alice, mut bob, eve) = mock::device_pair().await;
    send_and_expect_delivery(&alice, &mut bob, &mock::packet(b"data")).await;
    settle().await;
    MockClock::advance(secs(200));

    let mut packets = std::pin::pin!(eve.wg());
    alice.app_tx.send(mock::packet(b"data")).await;
    settle().await;
    let first = packets.next().now_or_never().flatten();
    assert!(matches!(first, Some(WgKind::HandshakeInit(_))), "{first:?}");
}

/// The keys of the old session are due to be cleared, which must not end the new handshake.
#[tokio::test(start_paused = true)]
async fn a_handshake_started_after_a_long_system_sleep_completes() {
    let (alice, mut bob, _eve) = mock::device_pair().await;
    send_and_expect_delivery(&alice, &mut bob, &mock::packet(b"data")).await;
    settle().await;
    MockClock::advance(secs(3600));
    send_and_expect_delivery(&alice, &mut bob, &mock::packet(b"data")).await;
}
