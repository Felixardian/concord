use concord_common::{Address, Initiator, IpVersion};
use tokio::io::DuplexStream;

use super::super::data::DataKey;
use super::super::keys::Digest;
use super::super::tests::pair;
use super::*;
use crate::testing::{assert_reads_are_handed_over, test_env, test_tasks};

/// One end of an established tunnel, over a TCP carrier.
fn end(address: &str, key: DataKey, carrier: DuplexStream) -> Arc<Tunnel> {
    let tasks = test_tasks();
    let wired = Stack::start_framed(
        &StackConfig {
            addrs: vec![address.parse().unwrap()],
            mtu: 1500,
            gso: false,
        },
        HEADROOM,
        None,
        &tasks,
    );
    let (read, write) = tokio::io::split(carrier);
    let reader = Reader::Tcp {
        read: Box::new(read),
        buf: vec![0; 1 << 17],
        start: 0,
        end: 0,
    };
    let wiring = Arc::new(Wiring {
        link: Arc::new(Link::Tcp(tokio::sync::Mutex::new(Box::new(write)))),
        keys: Arc::new(ArcSwap::from_pointee(Keys::first(Arc::new(key)))),
        activity: Arc::new(Activity::new()),
        lzo: false,
    });
    let tunnel = Arc::new(Tunnel {
        net: TunnelNet::new(wired.stack, &[], IpVersion::Dual, Default::default()),
        stop: tasks.child_token(),
        driver: wired.driver,
    });
    let (control, _) = mpsc::channel(1);
    tunnel.spawn(&tasks, "send", send(wired.recv, wiring.clone()));
    tunnel.spawn(
        &tasks,
        "receive",
        receive(reader, wired.send, control, wiring),
    );
    tunnel
}

#[tokio::test]
async fn a_download_reaches_the_writer_in_the_chunk_it_arrived_in() {
    let (near, far) = tokio::io::duplex(1 << 16);
    let (client, server) = pair("AES-128-GCM", Digest::Sha256, 1);
    let client = end("10.8.0.2", client, near);
    let server = end("10.8.0.1", server, far);
    server.net.stack.serve_tcp_echo(7);
    let env = test_env();
    let cx = DialCx::new(&env, Initiator::Direct, None);
    let stream = crate::stack::net::connect(client, &cx, &Address::new("10.8.0.1", 7))
        .await
        .unwrap();
    assert_reads_are_handed_over(stream).await;
}
