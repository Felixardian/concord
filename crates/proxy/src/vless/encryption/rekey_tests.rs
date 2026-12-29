use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::super::record::{Encrypted, Receive, Session};
use super::*;
use crate::testing::{pattern, read_with, refused, trickle};

const UNITED: &[u8] = b"united";
const LENGTHS: [usize; 7] = [5000, 8192, 1, 8192, 300, 8191, 40];

/// Three records before the nonce wraps, and the key with it.
fn near_the_wrap(context: &[u8], aes: bool) -> Aead {
    let mut aead = Aead::new(context, UNITED, aes).unwrap();
    aead.nonce = [255; 12];
    aead.nonce[11] = 253;
    aead
}

/// The records sealed in place, with the key derived anew from the one that wraps the nonce.
fn records(mut aead: Aead) -> (Vec<u8>, Vec<u8>) {
    let data = pattern(8192);
    let (mut wire, mut plain) = (Vec::new(), Vec::new());
    for len in LENGTHS {
        let sealed = u16::try_from(len + 16).unwrap().to_be_bytes();
        let header = [23, 3, 3, sealed[0], sealed[1]];
        let mut body = data[..len].to_vec();
        aead.seal(&mut body, &header).unwrap();
        let record = [&header[..], &body].concat();
        if aead.nonce == [0; 12] {
            aead = Aead::new(&record, UNITED, aead.aes).unwrap();
        }
        wire.extend(record);
        plain.extend(&data[..len]);
    }
    (wire, plain)
}

fn stream(aes: bool) -> (Encrypted, tokio::io::DuplexStream) {
    let (near, far) = tokio::io::duplex(1301);
    let session = Session {
        united: UNITED.into(),
        send: near_the_wrap(b"upload", aes),
        receive: Receive::Keyed {
            aead: near_the_wrap(b"download", aes),
            iv: [0; 16],
            padding: None,
        },
        iv: [0; 16],
        prewrite: Vec::new(),
        random: false,
    };
    (Encrypted::new(Box::new(near), session), far)
}

#[tokio::test]
async fn the_key_changes_at_the_nonce_wrap_in_both_directions() {
    for aes in [true, false] {
        let (wire, plain) = records(near_the_wrap(b"download", aes));
        for sizes in [&[20_000][..], &[100], &[8192, 100, 8191]] {
            let (mut io, far) = stream(aes);
            trickle(far, wire.clone());
            let got = read_with(&mut io, sizes).await.unwrap();
            assert!(got == plain, "aes {aes} {sizes:?}");
        }

        let (wire, plain) = records(near_the_wrap(b"upload", aes));
        let (mut io, mut far) = stream(aes);
        let sending = tokio::spawn(async move {
            let mut rest = &plain[..];
            for len in LENGTHS {
                let (chunk, more) = rest.split_at(len);
                io.write_all(chunk).await.unwrap();
                rest = more;
            }
            io.shutdown().await.unwrap();
        });
        let mut sent = Vec::new();
        far.read_to_end(&mut sent).await.unwrap();
        sending.await.unwrap();
        assert!(sent == wire, "aes {aes}");
    }
}

#[tokio::test]
async fn an_altered_record_is_opened_in_the_callers_memory_and_never_reported() {
    for (size, touched) in [(8192, 5000), (100, 0)] {
        let (mut wire, _) = records(near_the_wrap(b"download", true));
        wire[5 + 5000] ^= 1;
        let (mut io, far) = stream(true);
        trickle(far, wire);
        let refused = refused(&mut io, size).await;
        assert_eq!(refused.filled, 0, "{}", refused.error);
        assert_eq!(refused.touched, touched);
    }
}
