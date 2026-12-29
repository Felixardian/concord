use concord_common::{Address, Initiator, IpVersion};
use tokio::io::{AsyncWriteExt, DuplexStream};

use super::super::data::DataKey;
use super::super::keys::Digest;
use super::super::tests::pair;
use super::super::wire::{CONTROL, DATA_V2};
use super::*;
use crate::testing::{assert_reads_are_handed_over, test_env, test_tasks};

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
