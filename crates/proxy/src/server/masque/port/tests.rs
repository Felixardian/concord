#![allow(clippy::unwrap_used, reason = "tests build fixed packets")]

use std::net::SocketAddr;

use concord_common::InboundKind;
use concord_netstack::wire::{
    FLAG_ACK, L4Checksum, TcpHeader, TcpOptions, build_udp, emit_tcp, options_len,
};

use super::*;
use crate::connect_ip::address::{everywhere, ranges};

fn tcp(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let (header, options) = (
        TcpHeader {
            src,
            dst,
            seq: 1,
            ack: 1,
            flags: FLAG_ACK,
            window: 1024,
        },
        TcpOptions::default(),
    );
    let mut packet = vec![0; 40 + options_len(&options) + payload.len()];
    let fill = |room: &mut [u8]| {
        room.copy_from_slice(payload);
        Some(())
    };
    let full = L4Checksum::Full;
    emit_tcp(&mut packet, &header, &options, payload.len(), full, fill).unwrap();
    packet
}

fn udp(src: SocketAddr, dst: SocketAddr) -> Vec<u8> {
    let mut packet = vec![0; 28];
    build_udp(&mut packet, src, dst, &[], L4Checksum::Full).unwrap();
    packet
}

#[test]
fn a_client_that_takes_nothing_loses_only_its_own_download() {
    let clients = Arc::new(TunnelClients::new(Vec::new()));
    let (_arriving, port) = TunnelPort::new(clients.clone(), 1280, 1);
    let far: SocketAddr = "198.51.100.7:443".parse().unwrap();
    let [stuck, busy] = ["10.0.0.2:1000", "10.0.0.3:1000"].map(|addr| addr.parse().unwrap());
    let join = |addr: SocketAddr| {
        let inbound = InboundInfo::new(InboundKind::Masque);
        let (client, leaving) = Client::new(inbound, ranges(&everywhere(), 0));
        clients.insert(addr.ip(), client.clone());
        (client, leaving)
    };
    let (stuck_client, mut held) = join(stuck);
    let (busy_client, mut taken) = join(busy);

    let lost = 5;
    for _ in 0..LEAVING + lost {
        port.send(&tcp(far, stuck, b"download"));
    }
    let (acknowledgment, query) = (tcp(far, stuck, b""), udp(far, stuck));
    port.send(&acknowledgment);
    port.send(&query);
    let other = tcp(far, busy, b"download");
    port.send(&other);

    let all = |leaving: &mut Leaving| -> Vec<Vec<u8>> {
        let packets = std::iter::from_fn(|| leaving.pop());
        let unframed = |packet: Packet| packet.get(datagram::HEADER_MAX..).unwrap().to_vec();
        packets.map(unframed).collect()
    };
    assert_eq!(all(&mut taken), [other]);
    let kept = all(&mut held);
    assert!(kept.contains(&acknowledgment) && kept.contains(&query));
    assert_eq!(kept.len(), LEAVING + 2);
    let dropped = |client: &Client| client.dropped.load(Ordering::Relaxed);
    assert_eq!(dropped(&stuck_client), lost as u64);
    assert_eq!(dropped(&busy_client), 0);
}
