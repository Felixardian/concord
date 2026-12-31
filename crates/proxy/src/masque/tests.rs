#![allow(
    clippy::disallowed_methods,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "tests use loopback peers and fixed wire shapes"
)]

mod fixture;
mod names;
mod review;

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::{Buf, Bytes};
use concord_common::{Address, DialCx, Initiator, Outbound, PacketBuf, recv_packet, send_packet};
use concord_config::{Capabilities, parse_proxy};
use concord_netstack::wire::{finish, sum_bytes};
use concord_tls::TrustStore;
use gotatun::packet::PacketBufPool;
use gotatun::tun::{IpRecv, IpSend};
use hickory_proto::op::Message;
use hickory_proto::rr::{RData, Record, RecordType, rdata::A};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;
use crate::stack::{Stack, StackConfig, Wired};
use crate::testing::test_env;

fn stack() -> Wired {
    let wired = Stack::start_within(
        &StackConfig {
            addrs: vec!["10.8.0.1".parse().unwrap(), "fd08::1".parse().unwrap()],
            mtu: 9000,
        },
        None,
        &crate::testing::test_tasks(),
    );
    wired.stack.serve_tcp_echo(7);
    wired.stack.serve_tcp_count(9);
    wired.stack.serve_udp(7, |data| Some(data.to_vec()));
    wired.stack.serve_udp(53, dns_answer);
    wired
}

fn dns_answer(query: &[u8]) -> Option<Vec<u8>> {
    let request = Message::from_vec(query).ok()?;
    let mut response = Message::response(request.metadata.id, request.metadata.op_code);
    for q in request.queries {
        response.add_query(q.clone());
        if q.query_type == RecordType::A {
            response.add_answer(Record::from_rdata(
                q.name,
                60,
                RData::A(A("10.8.0.1".parse().unwrap())),
            ));
        }
    }
    response.to_vec().ok()
}

fn definition(
    server: &fixture::Server,
    network: &str,
    extra: Value,
) -> concord_config::proxy::ProxyDef {
    let mut raw = json!({
        "name":"warp", "type":"masque", "server":server.addr.ip().to_string(), "port":server.addr.port(),
        "private-key":server.private, "public-key":server.public, "ip":"10.8.0.2", "ipv6":"fd08::2",
        "network":network, "udp":true, "sni":"name-is-not-the-endpoint.example"
    });
    raw.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    parse_proxy(raw.as_object().unwrap(), &Capabilities::full()).unwrap()
}

fn client(server: &fixture::Server, network: &str, extra: Value) -> Arc<dyn Outbound> {
    let def = definition(server, network, extra);
    super::build(
        &def,
        match &def.kind {
            concord_config::proxy::ProxyKind::Masque(opts) => opts,
            _ => unreachable!(),
        },
        &BuildCtx::new(TrustStore::new(b"", vec![]), crate::testing::test_tasks()),
    )
    .unwrap()
}

async fn tcp_echo(node: &dyn Outbound, target: &Address, suffix: &[u8]) {
    let env = test_env();
    let cx = DialCx::new(
        &env,
        Initiator::Direct,
        Some(tokio::time::Instant::now() + Duration::from_secs(10)),
    );
    let stream = node.connect(&cx, target).await.unwrap();
    let (mut read, mut write) = stream.into_split();
    let data: Vec<u8> = (0..65536).map(|n| (n % 251) as u8).collect();
    let sent = data.clone();
    let sending = tokio::spawn(async move {
        write.write_all(&sent).await.unwrap();
        write.shutdown().await.unwrap();
    });
    let mut received = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), read.read_to_end(&mut received))
        .await
        .unwrap()
        .unwrap();
    sending.await.unwrap();
    assert_eq!(&received[..data.len()], data);
    assert_eq!(&received[data.len()..], suffix);
}

async fn udp_echo(node: &dyn Outbound, target: &Address) {
    let env = test_env();
    let cx = DialCx::new(
        &env,
        Initiator::Direct,
        Some(tokio::time::Instant::now() + Duration::from_secs(10)),
    );
    let session = node.associate(&cx, target).await.unwrap();
    let data: Vec<u8> = (0..1200).map(|n| (n % 239) as u8).collect();
    let mut packet = PacketBuf::from_slice(&data);
    send_packet(&*session, &mut packet, target).await.unwrap();
    let (received, from) = tokio::time::timeout(Duration::from_secs(10), recv_packet(&*session))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received.as_slice(), data);
    assert_eq!(from.port(), target.port());
    session.close();
}

#[tokio::test]
async fn masque_h3_and_h2_carry_tcp_udp_ipv4_ipv6_and_remote_dns() {
    for network in ["h3", "h2"] {
        let server = if network == "h2" {
            fixture::h2_server(200).await
        } else {
            fixture::h3_server(false, 200).await
        };
        let node = client(
            &server,
            network,
            json!({"remote-dns-resolve":true,"dns":["10.8.0.1"]}),
        );
        tcp_echo(&*node, &Address::new("10.8.0.1", 7), b"").await;
        tcp_echo(&*node, &Address::new("fd08::1", 7), b"").await;
        tcp_echo(&*node, &Address::new("inside-tunnel.invalid", 7), b"").await;
        udp_echo(&*node, &Address::new("10.8.0.1", 7)).await;
        udp_echo(&*node, &Address::new("fd08::1", 7)).await;
        udp_echo(&*node, &Address::new("inside-tunnel.invalid", 7)).await;
        assert_eq!(
            server
                .connections
                .load(std::sync::atomic::Ordering::Relaxed),
            1
        );
        node.reset_sessions();
        tcp_echo(&*node, &Address::new("10.8.0.1", 7), b"").await;
        assert_eq!(
            server
                .connections
                .load(std::sync::atomic::Ordering::Relaxed),
            2
        );
    }
}

#[tokio::test]
async fn masque_h3_and_h2_carry_tcp_through_a_bbr_ip_stack() {
    for network in ["h3", "h2"] {
        let server = if network == "h2" {
            fixture::h2_server(200).await
        } else {
            fixture::h3_server(false, 200).await
        };
        let node = client(
            &server,
            network,
            json!({"ip-stack":{"congestion-controller":"bbr"}}),
        );
        tcp_echo(&*node, &Address::new("10.8.0.1", 7), b"").await;
        tcp_echo(&*node, &Address::new("fd08::1", 7), b"").await;
    }
}

#[tokio::test]
async fn masque_l4_reuses_h3_streams_and_preserves_half_close_but_rejects_udp() {
    let server = fixture::h3_server(true, 200).await;
    let node = client(&server, "h3-l4proxy", json!({"ip":"", "ipv6":""}));
    assert!(!node.info().udp);
    for _ in 0..3 {
        tcp_echo(&*node, &Address::new("10.8.0.1", 7), b"after-fin").await;
    }
    assert_eq!(
        server
            .connections
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
    let env = test_env();
    let cx = DialCx::new(&env, Initiator::Direct, None);
    assert!(
        node.associate(&cx, &Address::new("10.8.0.1", 7))
            .await
            .is_err()
    );
    node.reset_sessions();
    tcp_echo(&*node, &Address::new("10.8.0.1", 7), b"after-fin").await;
}

#[tokio::test]
async fn masque_pins_the_endpoint_key_and_checks_connect_status() {
    for network in ["h3", "h2", "h3-l4proxy"] {
        let server = if network == "h2" {
            fixture::h2_server(200).await
        } else {
            fixture::h3_server(network == "h3-l4proxy", 200).await
        };
        let (_, wrong) = fixture::keys();
        let node = client(
            &server,
            network,
            json!({"public-key":STANDARD.encode(&wrong)}),
        );
        let env = test_env();
        let cx = DialCx::new(
            &env,
            Initiator::Direct,
            Some(tokio::time::Instant::now() + Duration::from_secs(2)),
        );
        assert!(
            node.connect(&cx, &Address::new("10.8.0.1", 7))
                .await
                .is_err()
        );
        let node = client(
            &server,
            network,
            json!({"public-key":STANDARD.encode(wrong),"skip-cert-verify":true}),
        );
        tcp_echo(
            &*node,
            &Address::new("10.8.0.1", 7),
            if network == "h3-l4proxy" {
                b"after-fin"
            } else {
                b""
            },
        )
        .await;
        let reject = if network == "h2" {
            fixture::h2_server(403).await
        } else {
            fixture::h3_server(network == "h3-l4proxy", 403).await
        };
        let node = client(&reject, network, json!({}));
        assert!(
            node.connect(&cx, &Address::new("10.8.0.1", 7))
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn masque_capsules_have_exact_bytes_and_skip_unknown_types_without_buffering_them() {
    let (mut a, mut b) = tokio::io::duplex(64);
    let sending = tokio::spawn(async move {
        capsule::send(&mut a, 123, b"unknown").await.unwrap();
        capsule::send(&mut a, 0, b"\x45\0ip").await.unwrap();
    });
    assert_eq!(capsule::varint(&mut b).await.unwrap(), 123);
    let len = capsule::varint(&mut b).await.unwrap();
    capsule::skip(&mut b, len).await.unwrap();
    let mut rest = Vec::new();
    b.read_to_end(&mut rest).await.unwrap();
    assert_eq!(rest, b"\0\x04\x45\0ip");
    sending.await.unwrap();
    // Fixed IPv4/UDP fixture; RFC 1071 checksum, cross-checked against mihomo's
    // transport/masque/client_h2.go::calculateIPv4Checksum (full 20-byte header).
    let mut ipv4 =
        hex::decode("450000211234400040113c61c0000201c633640230390035000d000068656c6c6f").unwrap();
    assert!(capsule::decrement_hop(&mut ipv4));
    assert_eq!(
        &ipv4[..20],
        hex::decode("45000021123440003f113d61c0000201c6336402").unwrap()
    );
    ipv4[8] = 1;
    assert!(!capsule::decrement_hop(&mut ipv4));
    let mut options = hex::decode("460000191234400040113a68c0000201c633640201010000").unwrap();
    options[10..12].fill(0);
    let sum = finish(sum_bytes(0, &options));
    options[10..12].copy_from_slice(&sum.to_be_bytes());
    options.push(7);
    assert!(capsule::decrement_hop(&mut options));
    assert_eq!(finish(sum_bytes(0, &options[..24])), 0);
    options[0] = 0x4f;
    assert!(!capsule::decrement_hop(&mut options));
    let mut invalid = vec![0; 20];
    invalid[0] = 0x45;
    invalid[8] = 64;
    invalid[10..12].copy_from_slice(&0xfeffu16.to_be_bytes());
    assert!(capsule::decrement_hop(&mut invalid));
    assert_eq!(&invalid[10..12], &0x7bffu16.to_be_bytes());
    let mut ipv6 = vec![0; 40];
    ipv6[0] = 0x60;
    ipv6[7] = 64;
    assert!(capsule::decrement_hop(&mut ipv6));
    assert_eq!(ipv6[7], 63);
}

#[tokio::test]
async fn masque_a_received_datagram_becomes_the_packet_unless_its_memory_is_shared() {
    let (client, server, _client_ep, _server_ep) = crate::tuic::udp::test_quic_pair(|_| {}).await;
    let pool: PacketBufPool = PacketBufPool::new(0);
    for shared in [false, true] {
        server
            .send_datagram(Bytes::from_static(b"\0\0\x45 packet"))
            .unwrap();
        let datagram = tokio::time::timeout(Duration::from_secs(10), client.read_datagram())
            .await
            .unwrap()
            .unwrap();
        let other = shared.then(|| datagram.clone());
        let at = datagram[2..].as_ptr();
        let packet = tunnel::ip_packet(datagram, 2, &pool);
        assert_eq!(&packet[..], b"\x45 packet");
        let batched = cfg!(any(target_os = "linux", target_os = "android"));
        assert_eq!(packet.as_ptr() == at, !shared && !batched);
        assert!(other.is_none_or(|other| other[..] == b"\0\0\x45 packet"[..]));
    }
}

#[tokio::test]
async fn masque_reset_and_close_wake_parked_udp_readers() {
    for network in ["h3", "h2"] {
        let server = if network == "h2" {
            fixture::h2_server(200).await
        } else {
            fixture::h3_server(false, 200).await
        };
        let node = client(&server, network, json!({}));
        let env = test_env();
        let cx = DialCx::new(&env, Initiator::Direct, None);
        let target = Address::new("10.8.0.1", 7);
        let session = node.associate(&cx, &target).await.unwrap();
        let mut waiting = std::pin::pin!(recv_packet(&*session));
        std::future::poll_fn(|cx| {
            use std::future::Future;
            assert!(waiting.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        node.reset_sessions();
        assert!(
            tokio::time::timeout(Duration::from_secs(2), waiting)
                .await
                .unwrap()
                .is_err()
        );
        let session = node.associate(&cx, &target).await.unwrap();
        let mut waiting = std::pin::pin!(recv_packet(&*session));
        std::future::poll_fn(|cx| {
            use std::future::Future;
            assert!(waiting.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        session.close();
        assert!(
            tokio::time::timeout(Duration::from_secs(2), waiting)
                .await
                .unwrap()
                .is_err()
        );
    }
}

#[tokio::test]
async fn masque_l4_remote_tcp_dns_travels_over_the_proxy_stream() {
    let server = fixture::h3_server(true, 200).await;
    let node = client(
        &server,
        "h3-l4proxy",
        json!({"remote-dns-resolve":true,"dns":["tcp://10.8.0.1"]}),
    );
    tcp_echo(
        &*node,
        &Address::new("inside-proxy.invalid", 7),
        b"after-fin",
    )
    .await;
    assert_eq!(
        server
            .connections
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
}

#[tokio::test]
async fn masque_h2_honors_an_inner_mtu_larger_than_the_packet_pool_default() {
    let server = fixture::h2_server(200).await;
    let node = client(&server, "h2", json!({"mtu":9000}));
    tcp_echo(&*node, &Address::new("10.8.0.1", 7), b"").await;
    let env = test_env();
    let cx = DialCx::new(&env, Initiator::Direct, None);
    let target = Address::new("10.8.0.1", 7);
    let session = node.associate(&cx, &target).await.unwrap();
    let data = vec![42; 8000];
    let mut packet = PacketBuf::from_slice(&data);
    send_packet(&*session, &mut packet, &target).await.unwrap();
    let (received, _) = tokio::time::timeout(Duration::from_secs(2), recv_packet(&*session))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received.as_slice(), data);
}

#[tokio::test]
async fn the_hosts_tcp_buffer_ceilings_reach_the_stack() {
    let ceilings = Some(crate::stack::TcpBufferCeilings {
        receive: std::num::NonZeroU32::new(300_000).unwrap(),
        send: std::num::NonZeroU32::new(200_000).unwrap(),
    });
    let server = fixture::h3_server(false, 200).await;
    let def = definition(&server, "", json!({}));
    let concord_config::proxy::ProxyKind::Masque(opts) = &def.kind else {
        unreachable!()
    };
    let mut ctx = BuildCtx::new(TrustStore::new(b"", vec![]), crate::testing::test_tasks());
    ctx.tcp_buffers = ceilings;
    let egress = crate::node::Egress::new(&def.name, &def.common);
    let config = super::config::Config::new(opts, egress, &ctx).unwrap();
    assert_eq!(config.tcp_buffers, ceilings);
}

#[tokio::test]
async fn masque_l4_goaway_moves_new_streams_and_keeps_the_open_one() {
    let options = fixture::H3Options {
        goaway_after_first: true,
        ..Default::default()
    };
    let server = fixture::h3_server_options(true, 200, options).await;
    let node = client(&server, "h3-l4proxy", json!({"ip":"", "ipv6":""}));
    let env = test_env();
    let cx = DialCx::new(&env, Initiator::Direct, None);
    let target = Address::new("10.8.0.1", 7);
    let mut old = node.connect(&cx, &target).await.unwrap();
    let mut byte = [0; 1];
    old.write_all(b"a").await.unwrap();
    old.read_exact(&mut byte).await.unwrap();
    tcp_echo(&*node, &target, b"after-fin").await;
    let connections = server
        .connections
        .load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(connections, 2);
    old.write_all(b"b").await.unwrap();
    let read = tokio::time::timeout(Duration::from_secs(5), old.read_exact(&mut byte));
    read.await.unwrap().unwrap();
    assert_eq!(&byte, b"b");
}

#[tokio::test]
async fn a_node_not_kept_idle_closes_its_connection_after_the_last_stream() {
    for (l4, network, addrs) in [
        (false, "h3", json!({})),
        (true, "h3-l4proxy", json!({"ip":"", "ipv6":""})),
    ] {
        let server = fixture::h3_server(l4, 200).await;
        let node = client(&server, network, addrs);
        let dials = || {
            server
                .connections
                .load(std::sync::atomic::Ordering::Relaxed)
        };
        let target = "10.8.0.1:7".parse().unwrap();
        let closed = async || server.drained().await;
        crate::testing::lets_go_when_idle_at(&*node, target, dials, closed).await;
    }
}

#[tokio::test]
async fn a_node_with_a_stack_of_its_own_resolves_udp_names_by_its_ip_version() {
    let (private, public) = fixture::keys();
    let key = STANDARD.encode([2u8; 32]);
    for mut node in [
        json!({"type":"masque", "private-key":private, "public-key":STANDARD.encode(public), "ip":"10.8.0.2"}),
        json!({"type":"masque", "protocol":"connect-ip"}),
        json!({"type":"wireguard", "private-key":key, "public-key":key, "ip":"10.8.0.2"}),
    ] {
        let kind = node.to_string();
        node["name"] = json!("n");
        node["server"] = json!("192.0.2.1");
        node["port"] = json!(443);
        node["ip-version"] = json!("ipv6");
        let version = crate::testing::outbound(&node).info().ip_version;
        assert_eq!(version, concord_common::IpVersion::Ipv6, "{kind}");
    }
}

#[test]
fn what_only_this_core_lacks_leaves_a_masque_node_unavailable() {
    let (private, public) = fixture::keys();
    let base = json!({"name":"n", "type":"masque", "server":"192.0.2.1", "port":443, "ip":"10.8.0.2",
        "private-key":private, "public-key":STANDARD.encode(public)});
    let build = |extra: Value| {
        let mut node = base.clone();
        node.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let def = parse_proxy(node.as_object().unwrap(), &Capabilities::full()).unwrap();
        let trust = TrustStore::new(b"", Vec::new());
        let ctx = crate::BuildCtx::new(trust, crate::testing::test_tasks());
        crate::build::build_usable(&def, &ctx).err()
    };
    assert!(build(json!({})).is_none());
    let encrypted = "https://1.1.1.1/dns-query";
    for extra in [
        json!({"remote-dns-resolve": true, "dns": [encrypted]}),
        json!({"uri": "https://a/{x}"}),
    ] {
        let err = build(extra.clone()).unwrap();
        assert!(
            matches!(err, crate::BuildError::Unavailable(_)),
            "{extra}: {err}"
        );
    }
    assert!(build(json!({"dns": [encrypted]})).is_none());
    let secret = "https://user:hunter2@a.test/dns-query?token=hunter2";
    let dns = json!({"remote-dns-resolve": true, "dns": ["tcp://1.1.1.1", secret]});
    let err = build(dns).unwrap().to_string();
    assert!(err.contains("dns[1]") && !err.contains("hunter2"), "{err}");
    for mtu in [1, 70000] {
        let err = build(json!({"mtu": mtu}));
        assert!(matches!(err, Some(crate::BuildError::Invalid(_))), "{mtu}");
        let l4 = build(json!({"mtu": mtu, "network": "h3-l4proxy"}));
        assert!(l4.is_none(), "{mtu}: {l4:?}");
    }
    let congestion = json!({"ip-stack": {"congestion-controller": "abc"}});
    assert!(matches!(
        build(congestion),
        Some(crate::BuildError::Invalid(_))
    ));
}
