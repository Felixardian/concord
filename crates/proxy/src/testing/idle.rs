use std::net::SocketAddr;

use concord_common::{Address, BoxStream, DialCx, Initiator, Outbound};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn open(outbound: &dyn Outbound, target: SocketAddr) -> BoxStream {
    let env = super::test_env();
    let cx = DialCx::new(&env, Initiator::Other, None);
    let mut stream = outbound
        .connect(&cx, &Address::Socket(target))
        .await
        .unwrap();
    stream.write_all(b"ping").await.unwrap();
    stream.flush().await.unwrap();
    let mut echoed = [0u8; 4];
    stream.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"ping");
    stream
}

pub(crate) async fn echo_once(outbound: &dyn Outbound, target: SocketAddr) {
    drop(open(outbound, target).await);
}

/// Takes a node through not being kept. `dials` counts the connections its server has seen, and
/// `closed` returns once the server has none open.
pub(crate) async fn lets_go_when_idle(
    outbound: &dyn Outbound,
    dials: impl Fn() -> usize,
    closed: impl AsyncFn(),
) {
    let target = concord_test_support::tcp_echo().await;
    lets_go_when_idle_at(outbound, target, dials, closed).await;
}

/// The same with an echo server only the node can reach.
pub(crate) async fn lets_go_when_idle_at(
    outbound: &dyn Outbound,
    target: SocketAddr,
    dials: impl Fn() -> usize,
    closed: impl AsyncFn(),
) {
    let idle = outbound.idle().expect("the node keeps connections");

    echo_once(outbound, target).await;
    echo_once(outbound, target).await;
    assert_eq!(dials(), 1, "a kept node dialed again");
    idle.keep(false);
    closed().await;

    let first = open(outbound, target).await;
    let last = open(outbound, target).await;
    drop(first);
    echo_once(outbound, target).await;
    assert_eq!(dials(), 2, "the connection closed under an open stream");
    drop(last);
    closed().await;

    let stream = open(outbound, target).await;
    let held = idle.hold();
    drop(stream);
    echo_once(outbound, target).await;
    assert_eq!(dials(), 3, "a held connection closed with its stream");
    drop(held);
    closed().await;

    let stream = open(outbound, target).await;
    idle.keep(true);
    drop(stream);
    echo_once(outbound, target).await;
    assert_eq!(
        dials(),
        4,
        "a node kept again dropped the connection in use"
    );
}
