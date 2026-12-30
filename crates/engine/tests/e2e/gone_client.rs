use super::*;

const UUID: [u8; 16] = 0xb831_381d_6324_4d53_ad4f_8cda_48b3_0811_u128.to_be_bytes();
const DATA: u8 = 0;
const HEADERS: u8 = 1;
const RST_STREAM: u8 = 3;
const SETTINGS: u8 = 4;
const END_STREAM: u8 = 1;
const END_HEADERS: u8 = 4;
const UPLOAD: &[u8] = b"the whole upload";

fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut frame = (payload.len() as u32).to_be_bytes()[1..].to_vec();
    frame.extend([kind, flags]);
    frame.extend(stream.to_be_bytes());
    frame.extend(payload);
    frame
}

/// A whole gRPC request that carries VLESS and `UPLOAD` to `target`.
fn request(target: SocketAddr) -> Vec<u8> {
    let SocketAddr::V4(target) = target else {
        panic!("tests use IPv4 targets");
    };
    let mut vless = vec![0];
    vless.extend(UUID);
    vless.extend([0, 1]);
    vless.extend(target.port().to_be_bytes());
    vless.push(1);
    vless.extend(target.ip().octets());
    vless.extend(UPLOAD);
    let mut message = vec![0, 0, 0, 0, vless.len() as u8 + 2, 0x0a, vless.len() as u8];
    message.extend(vless);

    // POST and https from the static table, then :path, :authority and content-type as literals.
    let mut head = vec![0x83, 0x87];
    for (name, value) in [
        (&[0x04][..], "/tg/Tun"),
        (&[0x01], "localhost"),
        (&[0x0f, 0x10], "application/grpc"),
    ] {
        head.extend(name);
        head.push(value.len() as u8);
        head.extend(value.as_bytes());
    }

    let mut sent = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    sent.extend(frame(SETTINGS, 0, 0, &[]));
    sent.extend(frame(HEADERS, END_HEADERS, 1, &head));
    sent.extend(frame(DATA, END_STREAM, 1, &message));
    sent
}

/// Sends `request` and then `rest` in one write, so the server has both before it answers.
/// Returns the client and the target's side of the flow, whose upload has ended.
async fn uploaded(rig: &Rig, rest: &[u8]) -> (TcpStream, TcpStream) {
    let port = port_to_bind_later();
    rig.apply(&format!(
        "listeners:\n  - {{name: in, type: vless, listen: 127.0.0.1, port: {port}, allow-insecure: true, grpc-service-name: tg, users: [{{uuid: b831381d-6324-4d53-ad4f-8cda48b30811}}]}}\nrules:\n  - MATCH,DIRECT\n"
    ))
    .await
    .unwrap();
    rig.engine.start_listeners().await;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();

    let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
    let mut sent = request(listener.local_addr().unwrap());
    sent.extend(rest);
    client.write_all(&sent).await.unwrap();

    let (mut target, _) = timeout(PATIENCE, listener.accept())
        .await
        .expect("the target was never dialled")
        .unwrap();
    let mut got = Vec::new();
    timeout(PATIENCE, target.read_to_end(&mut got))
        .await
        .expect("the target never saw the upload end")
        .unwrap();
    assert_eq!(got, UPLOAD);
    (client, target)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_upload_whose_client_reset_before_the_answer_does_not_wait_for_its_target() {
    let rig = Rig::new();
    let cancel = frame(RST_STREAM, 0, 1, &8u32.to_be_bytes());
    let (_client, _target) = uploaded(&rig, &cancel).await;
    assert!(
        eventually(|| rig.engine.connection_count() == 0).await,
        "the flow still waits for a target that stays open"
    );
    rig.engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_that_ended_its_upload_still_gets_what_the_target_sends_later() {
    let rig = Rig::new();
    let (mut client, mut target) = uploaded(&rig, &[]).await;
    target.write_all(b"late").await.unwrap();
    let mut got = Vec::new();
    timeout(PATIENCE, async {
        while !got.windows(4).any(|part| part == b"late") {
            assert_ne!(client.read_buf(&mut got).await.unwrap(), 0, "{got:?}");
        }
    })
    .await
    .expect("the late answer never came");
    rig.engine.shutdown().await;
}
