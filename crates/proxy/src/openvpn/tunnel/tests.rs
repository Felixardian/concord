use concord_common::{Address, Initiator, IpVersion, Outbound};
use tokio::io::{AsyncWriteExt, DuplexStream};

use super::super::OpenVpn;
use super::super::data::DataKey;
use super::super::keys::Digest;
use super::super::tests::{node, pair};
use super::super::wire::{CONTROL, DATA_V2};
use super::*;
use crate::testing::{assert_reads_are_handed_over, echo_once, test_env, test_tasks};

/// One end of an established tunnel, over a TCP carrier.
fn end(address: &str, key: DataKey, carrier: DuplexStream) -> Arc<Tunnel> {
    let tasks = test_tasks();
    let wired = Stack::start_framed(
        &StackConfig {
            addrs: vec![address.parse().unwrap()],
            mtu: 1500,
        },
        HEADROOM,
        None,
        &tasks,
    );
    let (read, write) = tokio::io::split(carrier);
    let reader = Reader::tcp(Box::new(read));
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

fn frame(op: u8, body: &[u8]) -> Vec<u8> {
    let len = u16::try_from(1 + body.len()).unwrap();
    [&len.to_be_bytes()[..], &[op << 3], body].concat()
}

#[tokio::test]
async fn data_that_arrives_with_the_last_handshake_packet_is_kept() {
    let (near, mut far) = tokio::io::duplex(1 << 16);
    let mut reader = Reader::tcp(Box::new(near));
    let sent = [frame(CONTROL, b"push reply"), frame(DATA_V2, b"first")].concat();
    far.write_all(&sent).await.unwrap();
    let mut control = Vec::new();
    reader.recv_control(&mut control).await.unwrap();
    assert_eq!(control.len(), 1);
    let mut data = Vec::new();
    let read = reader.recv(|raw| data.push(raw.to_vec()));
    tokio::time::timeout(Duration::from_secs(5), read)
        .await
        .expect("the datagram is still there")
        .unwrap();
    assert_eq!(data, [frame(DATA_V2, b"first")[2..].to_vec()]);
}

#[tokio::test]
async fn a_control_packet_lost_from_a_stream_ends_the_tunnel() {
    let (near, mut far) = tokio::io::duplex(1 << 16);
    let (read, write) = tokio::io::split(near);
    let (key, _) = pair("AES-128-GCM", Digest::Sha256, 1);
    let tasks = test_tasks();
    let wired = Stack::start_framed(
        &StackConfig {
            addrs: vec!["10.8.0.2".parse().unwrap()],
            mtu: 1500,
        },
        HEADROOM,
        None,
        &tasks,
    );
    let wiring = Arc::new(Wiring {
        link: Arc::new(Link::Tcp(tokio::sync::Mutex::new(Box::new(write)))),
        keys: Arc::new(ArcSwap::from_pointee(Keys::first(Arc::new(key)))),
        activity: Arc::new(Activity::new()),
        lzo: false,
    });
    let (control, _queued) = mpsc::channel(1);
    let sent = [frame(CONTROL, b"one"), frame(CONTROL, b"two")].concat();
    far.write_all(&sent).await.unwrap();
    let ended = receive(Reader::tcp(Box::new(read)), wired.send, control, wiring);
    tokio::time::timeout(Duration::from_secs(5), ended)
        .await
        .expect("the loss is noticed")
        .unwrap_err();
}

#[tokio::test]
#[allow(clippy::disallowed_methods, reason = "the server is a loopback socket")]
async fn a_node_not_kept_idle_closes_its_tunnel_after_the_last_stream_and_dials_again() {
    let listening = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let shared = node(|opts| opts.port = listening.local_addr().unwrap().port());
    let (near, far) = tokio::io::duplex(1 << 16);
    let (client, server) = pair("AES-128-GCM", Digest::Sha256, 1);
    let client = end("10.8.0.2", client, near);
    let server = end("10.8.0.1", server, far);
    server.net.stack.serve_tcp_echo(7);
    let tunnel = Arc::downgrade(&client);
    let env = test_env();
    let cx = DialCx::new(&env, Initiator::Direct, None);
    let held = shared
        .slot
        .offer(&cx, Tunnel::usable, async move |_| Ok(client), |_| {})
        .await;
    drop(held.unwrap());

    let node = OpenVpn { shared };
    let idle = node.idle().expect("the node keeps its tunnel");
    let target = "10.8.0.1:7".parse().unwrap();
    echo_once(&node, target).await;
    let stream = node.connect(&cx, &Address::Socket(target)).await.unwrap();
    idle.keep(false);
    echo_once(&node, target).await;
    drop(stream);
    let closed = async {
        while tunnel.strong_count() > 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), closed)
        .await
        .expect("the idle tunnel stayed open");

    let soon = tokio::time::Instant::now() + Duration::from_millis(200);
    let cx = DialCx::new(&env, Initiator::Direct, Some(soon));
    let dialing = node.connect(&cx, &Address::Socket(target)).await;
    assert!(dialing.is_err(), "nobody answers the handshake");
    let mut packet = [0; 2048];
    listening
        .try_recv_from(&mut packet)
        .expect("the closed tunnel was not dialed again");
}
