use std::future::poll_fn;

use concord_common::BoxStream;
use concord_common::stream_buffer::{BufferRequirements, ReadBufferOptions};
use tokio::io::AsyncWriteExt;

use super::{TEST_WAIT, pattern};

/// `stream` leads to an echo. Only the stack's own chunk has room for more than one write takes.
pub(crate) async fn assert_reads_are_handed_over(mut stream: BoxStream) {
    let writer = BufferRequirements {
        mtu: 16_383,
        front: 18,
        rear: 16,
        ..Default::default()
    };
    let options = ReadBufferOptions::for_copy(Default::default(), writer).unwrap();
    let early = poll_fn(|cx| stream.poll_read_buffer(cx, options).is_pending().into()).await;
    assert!(early, "the echo has nothing to say yet");

    let sent = pattern(10_000);
    stream.write_all(&sent).await.unwrap();
    stream.flush().await.unwrap();
    let mut got = Vec::new();
    while got.len() < sent.len() {
        let read = poll_fn(|cx| stream.poll_read_buffer(cx, options));
        let buffer = tokio::time::timeout(TEST_WAIT, read)
            .await
            .unwrap()
            .unwrap();
        assert!(!buffer.is_empty(), "the echo ended early");
        assert!(options.fits(&buffer));
        let size = buffer.headroom() + buffer.len() + buffer.tailroom();
        assert!(size > 18 + 16_383 + 16, "the bytes were copied out");
        got.extend_from_slice(buffer.as_slice());
    }
    assert_eq!(got, sent);
}
