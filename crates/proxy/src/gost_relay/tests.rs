#![allow(
    clippy::disallowed_methods,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "loopback fixtures assert protocol bytes"
)]

use super::*;
use crate::dgram::{Decoded, Decoder, Encoder};
use crate::testing::{LoopbackHop, test_env_with};
use concord_common::{CoreError, Initiator, PacketBuf, recv_packet, send_packet};
use concord_config::{Capabilities, ProxyParse, parse_proxy};
use concord_tls::TrustStore;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

#[test]
fn gost_relay_connect_and_forward_requests_match_mihomo() {
    // mihomo transport/gost/relay.go:262-316 writes auth, address, then network.
    let target = Address::new("example.com", 443);
    let mut expected = vec![1, 1, 0, 30, 1, 0, 4, 1, b'u', 1, b'p', 2, 0, 15, 3, 11];
    expected.extend_from_slice(b"example.com");
    expected.extend_from_slice(&[1, 187, 4, 0, 2, 0, 0]);
    assert_eq!(
        wire::request(Some(&target), false, "u", "p").unwrap(),
        expected
    );
    assert_eq!(
        wire::request(None, true, "", "").unwrap(),
        [1, 129, 0, 5, 4, 0, 2, 0, 1]
    );
    assert_eq!(
        wire::request(Some(&Address::new("1.2.3.4", 53)), true, "", "").unwrap(),
        [1, 129, 0, 15, 2, 0, 7, 1, 1, 2, 3, 4, 0, 53, 4, 0, 2, 0, 1]
    );
    let mapped = Address::Socket("[::ffff:1.2.3.4]:53".parse().unwrap());
    assert_eq!(
        wire::request(Some(&mapped), true, "", "").unwrap(),
        wire::request(Some(&Address::new("1.2.3.4", 53)), true, "", "").unwrap()
    );
    assert!(wire::request(None, false, &"u".repeat(256), "").is_err());
    assert!(wire::request(None, false, "", &"p".repeat(256)).is_err());
    let v6 = wire::request(Some(&Address::new("::1", 443)), false, "", "").unwrap();
    assert_eq!(v6.len(), 31);
    assert_eq!(v6[7], 4);
}

async fn answer(near: tokio::io::DuplexStream) -> io::Result<[u8; 2]> {
    let mut data = [0; 2];
    wire::response_first(Box::new(near))
        .read_exact(&mut data)
        .await?;
    Ok(data)
}

#[tokio::test]
async fn gost_relay_response_consumes_features_without_eating_payload_and_rejects_status() {
    for (status, text) in [
        (1, "bad request"),
        (2, "unauthorized"),
        (3, "forbidden"),
        (4, "timeout"),
        (5, "service unavailable"),
        (6, "host unreachable"),
        (7, "network unreachable"),
        (8, "internal server error"),
        (255, "unknown"),
    ] {
        let (near, mut far) = duplex(16);
        far.write_all(&[1, status, 0, 0]).await.unwrap();
        assert!(
            answer(near)
                .await
                .unwrap_err()
                .to_string()
                .contains(&format!("0x{status:02x} ({text})"))
        );
    }
    for (status, refused) in [(1, false), (2, false), (3, true), (7, true), (8, false)] {
        let (near, mut far) = duplex(16);
        far.write_all(&[1, status, 0, 0]).await.unwrap();
        let err = answer(near).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(
            matches!(CoreError::of(&err), Some(CoreError::TargetRefused(_))),
            refused,
            "status {status}"
        );
    }
    for version in [0, 2, 255] {
        let (near, mut far) = duplex(16);
        far.write_all(&[version, 0, 0, 0]).await.unwrap();
        assert!(answer(near).await.is_err());
    }
    let (near, mut far) = duplex(16);
    far.write_all(&[1, 0, 0, 3, 1, 2, 3, b'o', b'k'])
        .await
        .unwrap();
    assert_eq!(&answer(near).await.unwrap(), b"ok");
    let (large_near, mut large_far) = duplex(256);
    let writer = tokio::spawn(async move {
        large_far.write_all(&[1, 0, 255, 255]).await.unwrap();
        large_far.write_all(&vec![7; 65535]).await.unwrap();
        large_far.write_all(b"ok").await.unwrap();
    });
    assert_eq!(&answer(large_near).await.unwrap(), b"ok");
    writer.await.unwrap();
    let (near, mut far) = duplex(16);
    far.write_all(&[1, 0, 0, 3, 1]).await.unwrap();
    drop(far);
    assert_eq!(
        answer(near).await.unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
}

#[test]
fn gost_relay_udp_lengths_and_destination_binding_match_mihomo() {
    let target = Address::new("1.2.3.4", 53);
    let mut codec = wire::Frames(target.clone());
    for len in [0, 1, 65535] {
        let mut packet = PacketBuf::with_headroom(2);
        packet.extend_from_slice(&vec![7; len]);
        codec.encode(&mut packet, &target).unwrap();
        assert_eq!(&packet.as_slice()[..2], &(len as u16).to_be_bytes());
        let mut bytes = packet.as_slice().to_vec();
        let Decoded::Packet {
            payload, consumed, ..
        } = codec.decode(&mut bytes).unwrap()
        else {
            panic!("short")
        };
        assert_eq!(payload.len(), len);
        assert_eq!(consumed, len + 2);
    }
    let mut packet = PacketBuf::with_headroom(2);
    packet.extend_from_slice(b"hi");
    assert!(
        codec
            .encode(&mut packet, &Address::new("1.2.3.5", 53))
            .is_err()
    );
    assert!(matches!(
        codec.decode(&mut [0, 3, 1, 2]).unwrap(),
        Decoded::NeedMore
    ));
    let mut packet = PacketBuf::with_headroom(2);
    packet.extend_from_slice(&vec![0; 65536]);
    assert!(codec.encode(&mut packet, &target).is_err());
}

#[tokio::test]
async fn gost_relay_outbound_handshakes_before_payload_and_binds_udp_through_dialer_proxy() {
    // `late` is GOST's default: its response leaves with the target's first bytes.
    let cases = [
        (false, false, false, false),
        (true, false, false, false),
        (false, true, false, false),
        (true, true, false, false),
        (false, false, true, false),
        (true, true, true, false),
        (false, false, true, true),
        (true, true, true, true),
    ];
    for (late, (forward, udp, mux, tls)) in [false, true]
        .into_iter()
        .flat_map(|late| cases.map(|case| (late, case)))
    {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let target = Address::new("127.0.0.1", 53);
        let want = wire::request((!forward).then_some(&target), udp, "u", "p").unwrap();
        let (config, _) = concord_test_support::localhost_tls(rustls::DEFAULT_VERSIONS);
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let server = tokio::spawn(async move {
            let (io, _) = listener.accept().await.unwrap();
            let mut io: Box<dyn TestIo> = if tls {
                let io = acceptor.accept(io).await.unwrap();
                assert_eq!(io.get_ref().1.server_name(), Some("localhost"));
                Box::new(io)
            } else {
                Box::new(io)
            };
            if mux {
                let mut syn = [0; 8];
                io.read_exact(&mut syn).await.unwrap();
                assert_eq!(syn, [1, 0, 0, 0, 3, 0, 0, 0]);
                read_smux_header(&mut io, want.len()).await;
            }
            let mut request = vec![0; want.len()];
            io.read_exact(&mut request).await.unwrap();
            assert_eq!(request, want);
            if !late {
                write_response(&mut io, mux).await;
            }
            if mux {
                read_smux_header(&mut io, if udp { 4 } else { 2 }).await;
            }
            let mut data = vec![0; if udp { 4 } else { 2 }];
            io.read_exact(&mut data).await.unwrap();
            assert_eq!(
                data,
                if udp {
                    vec![0, 2, b'h', b'i']
                } else {
                    b"hi".to_vec()
                }
            );
            if late {
                write_response(&mut io, mux).await;
            }
            if mux {
                write_smux_header(&mut io, data.len()).await;
            }
            io.write_all(&data).await.unwrap();
            io.flush().await.unwrap();
        });
        let config = json!({"name":"relay", "type":"gost-relay", "server":"127.0.0.1", "port":port,
            "forward":forward, "mux":mux, "tls":tls, "sni":"localhost", "skip-cert-verify":true, "username":"u", "password":"p", "udp":true, "dialer-proxy":"hop"});
        let ProxyParse::Ok(def) =
            parse_proxy(config.as_object().unwrap(), &Capabilities::full()).unwrap()
        else {
            panic!("quarantined")
        };
        let ctx = BuildCtx::new(
            TrustStore::new(b"", Vec::new()),
            crate::testing::test_tasks(),
        );
        let outbound = crate::build_outbound(&def, &ctx).unwrap();
        assert!(!outbound.multi_destination_udp());
        let env = test_env_with(Arc::new(LoopbackHop::default()));
        let cx = DialCx::new(&env, Initiator::App, None);
        if udp {
            let hint = Address::new("localhost", 53);
            let session = opened(outbound.associate(&cx, &hint)).await;
            assert!(session.has_one_destination());
            let mut packet = PacketBuf::with_headroom(session.headroom());
            packet.extend_from_slice(b"hi");
            send_packet(session.as_ref(), &mut packet, &target)
                .await
                .unwrap();
            let (received, from) = recv_packet(session.as_ref()).await.unwrap();
            assert_eq!(from, target);
            assert_eq!(received.as_slice(), b"hi");
        } else {
            let mut stream = opened(outbound.connect(&cx, &target)).await;
            stream.write_all(b"hi").await.unwrap();
            let mut received = [0; 2];
            stream.read_exact(&mut received).await.unwrap();
            assert_eq!(&received, b"hi");
        }
        crate::testing::settled(server).await;
    }
}

async fn opened<T>(open: impl Future<Output = io::Result<T>>) -> T {
    tokio::time::timeout(std::time::Duration::from_secs(5), open)
        .await
        .expect("opening waits for the relay's response")
        .unwrap()
}

async fn write_response(io: &mut Box<dyn TestIo>, mux: bool) {
    if mux {
        write_smux_header(io, 6).await;
    }
    for byte in [1, 0, 0, 2, 0xaa, 0xbb] {
        io.write_all(&[byte]).await.unwrap();
    }
    io.flush().await.unwrap();
}

trait TestIo: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> TestIo for T {}

async fn read_smux_header(io: &mut Box<dyn TestIo>, len: usize) {
    let mut header = [0; 8];
    io.read_exact(&mut header).await.unwrap();
    let [a, b] = (len as u16).to_le_bytes();
    assert_eq!(header, [1, 2, a, b, 3, 0, 0, 0]);
}

async fn write_smux_header(io: &mut Box<dyn TestIo>, len: usize) {
    let [a, b] = (len as u16).to_le_bytes();
    io.write_all(&[1, 2, a, b, 3, 0, 0, 0]).await.unwrap();
}

async fn read_message(io: &mut Box<dyn TestIo>) -> Vec<u8> {
    let mut head = [0; 2];
    io.read_exact(&mut head).await.unwrap();
    assert_eq!(head[1] & 0x80, 0x80, "a client masks its frames");
    let mut len = usize::from(head[1] & 0x7f);
    if len == 126 {
        len = usize::from(io.read_u16().await.unwrap());
    }
    let mut mask = [0; 4];
    io.read_exact(&mut mask).await.unwrap();
    let mut data = vec![0; len];
    io.read_exact(&mut data).await.unwrap();
    for (byte, key) in data.iter_mut().zip(mask.iter().cycle()) {
        *byte ^= key;
    }
    data
}

#[tokio::test]
async fn gost_relay_runs_over_websocket_with_smux_inside() {
    for (tls, mux, headers, sni) in [
        (false, false, false, None),
        (false, true, true, None),
        (true, false, true, None),
        (true, true, true, Some("localhost")),
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let target = Address::new("127.0.0.1", 53);
        let request = wire::request(Some(&target), false, "", "").unwrap();
        let framed = |data: &[u8]| {
            let mut out = Vec::new();
            if mux {
                let [a, b] = (data.len() as u16).to_le_bytes();
                out.extend([1, 2, a, b, 3, 0, 0, 0]);
            }
            out.extend(data);
            out
        };
        let mut want = if mux {
            vec![1, 0, 0, 0, 3, 0, 0, 0]
        } else {
            Vec::new()
        };
        want.extend(framed(&request));
        want.extend(framed(b"hi"));
        let reply = framed(&[1, 0, 0, 0, b'o', b'k']);
        let (mut config, _) = concord_test_support::localhost_tls(rustls::DEFAULT_VERSIONS);
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let server = tokio::spawn(async move {
            let (io, _) = listener.accept().await.unwrap();
            let mut io: Box<dyn TestIo> = if tls {
                let io = acceptor.accept(io).await.unwrap();
                // mihomo takes `sni`, then the `Host` header, then the server.
                let name = io.get_ref().1.server_name();
                assert_eq!(name, Some(sni.unwrap_or("edge.example")));
                assert_eq!(io.get_ref().1.alpn_protocol(), Some(b"http/1.1".as_slice()));
                Box::new(io)
            } else {
                Box::new(io)
            };
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(io.read_u8().await.unwrap());
            }
            let head = String::from_utf8(head).unwrap();
            let (path, host) = if headers {
                ("/relay", "\r\nHost: edge.example\r\n")
            } else {
                ("/ws", "\r\nHost: 127.0.0.1")
            };
            assert!(
                head.starts_with(&format!("GET {path} HTTP/1.1\r\n")),
                "{head}"
            );
            assert!(head.contains(host), "{head}");
            io.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
                .await
                .unwrap();
            let mut got = Vec::new();
            while got.len() < want.len() {
                got.extend(read_message(&mut io).await);
            }
            assert_eq!(got, want);
            io.write_all(&[0x82, reply.len() as u8]).await.unwrap();
            io.write_all(&reply).await.unwrap();
            io.flush().await.unwrap();
            io
        });
        let mut config = json!({"name":"relay", "type":"gost-relay", "server":"127.0.0.1", "port":port,
            "ws":true, "mux":mux, "tls":tls, "skip-cert-verify":true, "dialer-proxy":"hop"});
        if headers {
            config["ws-opts"] = json!({"path":"/relay", "headers":{"Host":"edge.example"}});
        }
        if let Some(sni) = sni {
            config["sni"] = json!(sni);
        }
        let ProxyParse::Ok(def) =
            parse_proxy(config.as_object().unwrap(), &Capabilities::full()).unwrap()
        else {
            panic!("quarantined")
        };
        let ctx = BuildCtx::new(
            TrustStore::new(b"", Vec::new()),
            crate::testing::test_tasks(),
        );
        let outbound = crate::build_outbound(&def, &ctx).unwrap();
        let env = test_env_with(Arc::new(LoopbackHop::default()));
        let cx = DialCx::new(&env, Initiator::App, None);
        let exchange = async {
            let mut stream = opened(outbound.connect(&cx, &target)).await;
            stream.write_all(b"hi").await.unwrap();
            let mut received = [0; 2];
            stream.read_exact(&mut received).await.unwrap();
            assert_eq!(&received, b"ok");
            let _io = server.await.unwrap();
        };
        let done = tokio::time::timeout(std::time::Duration::from_secs(10), exchange).await;
        done.expect("the relay answers over the websocket");
    }
}
