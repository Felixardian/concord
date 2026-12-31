use std::future::poll_fn;
use std::time::SystemTime;

use concord_common::{Address, PacketSession as _};
use tokio::io::DuplexStream;

use super::super::header::RequestOptions;
use super::super::{VmessPacketMode, VmessPackets};
use super::*;
use crate::addr_codec::PACKET_ADDR;
use crate::testing::{pattern, read_with, refused, test_tasks, trickle};

const AEAD: [Security; 2] = [Security::Aes128Gcm, Security::Chacha20Poly1305];

fn stream(security: Security, padded: bool, target: RequestTarget) -> (BoxedVmess, DuplexStream) {
    let options = RequestOptions {
        global_padding: padded,
        authenticated_length: padded,
    };
    let cfg = Arc::new(VmessCfg::new(
        "00000000-0000-0000-0000-000000000001",
        0,
        security,
        options,
        Arc::new(SystemTime::now),
    ));
    let (near, far) = tokio::io::duplex(1301);
    (
        VmessStream::new(Box::new(near) as _, cfg, target).unwrap(),
        far,
    )
}

fn response(stream: &BoxedVmess, chunks: &[&[u8]]) -> Vec<u8> {
    let request = &stream.request;
    let (key, nonce) = request.response_aead_keys();
    let mut encoder = BodyEncoder::new(request, &key, &nonce).unwrap();
    let mut wire = stream.test_response_head();
    for chunk in chunks {
        encoder.seal(chunk, &mut wire).unwrap();
    }
    wire
}

fn tcp() -> RequestTarget {
    RequestTarget::Tcp(Address::new("example.com", 443))
}

#[tokio::test]
async fn chunks_reach_large_and_small_buffers_in_order() {
    let data = pattern(15_000);
    let chunks: Vec<&[u8]> = [1, 700, 15_000, 14_999, 5000, 15_000, 2]
        .iter()
        .map(|&len| &data[..len])
        .collect();
    for security in AEAD {
        for padded in [false, true] {
            for sizes in [&[32 * 1024][..], &[7000], &[32 * 1024, 15_000, 700, 9]] {
                let (mut stream, far) = stream(security, padded, tcp());
                trickle(far, response(&stream, &chunks));
                let got = read_with(&mut stream, sizes).await.unwrap();
                assert!(got == chunks.concat(), "{security:?} {padded} {sizes:?}");
            }
        }
    }
}

#[tokio::test]
async fn an_altered_chunk_is_opened_in_the_callers_memory_and_never_reported() {
    for security in AEAD {
        for (size, touched) in [(4096, 900), (100, 0)] {
            let (mut stream, far) = stream(security, false, tcp());
            let mut wire = response(&stream, &[&pattern(900)]);
            *wire.last_mut().unwrap() ^= 1;
            trickle(far, wire);
            let refused = refused(&mut stream, size).await;
            assert_eq!(refused.filled, 0, "{}", refused.error);
            assert_eq!(refused.touched, touched);
        }
    }
}

#[tokio::test]
async fn datagrams_keep_their_bounds_and_source_and_an_altered_one_fails() {
    let dst = Address::new("1.1.1.1", 53);
    let data = pattern(9000);
    for security in AEAD {
        for packet_addr in [false, true] {
            let (stream, far) = stream(security, false, RequestTarget::Udp(dst.clone()));
            let mut packets = Vec::new();
            for len in [1, 1200, 9000, 40, 30] {
                let mut packet = Vec::new();
                if packet_addr {
                    packet.resize(PACKET_ADDR.len(&dst), 0);
                    PACKET_ADDR.write_into(&dst, &mut packet).unwrap();
                }
                packet.extend(&data[..len]);
                packets.push(packet);
            }
            let chunks: Vec<&[u8]> = packets.iter().map(Vec::as_slice).collect();
            let mut wire = response(&stream, &chunks);
            *wire.last_mut().unwrap() ^= 1;
            trickle(far, wire);
            let mode = if packet_addr {
                VmessPacketMode::PacketAddr
            } else {
                VmessPacketMode::Fixed(dst.clone())
            };
            let session = VmessPackets::new(stream, mode, &test_tasks());
            assert_eq!(session.has_one_destination(), !packet_addr);
            for len in [1, 1200, 9000, 40] {
                let mut packet = PacketBuf::take();
                let from = poll_fn(|cx| session.poll_recv(cx, &mut packet))
                    .await
                    .unwrap();
                assert_eq!(from, dst);
                assert!(packet.as_slice() == &data[..len], "{security:?} {len}");
            }
            let mut packet = PacketBuf::take();
            assert!(
                poll_fn(|cx| session.poll_recv(cx, &mut packet))
                    .await
                    .is_err()
            );
            assert!(packet.is_empty());
        }
    }
}
