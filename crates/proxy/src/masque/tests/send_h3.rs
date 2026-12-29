use std::io;

use super::{Client, Datagrams, Dialect, StackRecv, StackSend, link, send};

/// The send loop of HTTP/3 alone, on a request stream nobody reads.
pub(in super::super) async fn send_h3(
    outgoing: StackRecv,
    incoming: &StackSend,
    client: &Client,
    id: u64,
) -> io::Result<()> {
    let datagrams = Datagrams::new(client.quic.conn.clone(), id)?;
    let (stream, _far) = tokio::io::duplex(1);
    let dialect = Dialect::Cloudflare { mtu: 0 };
    let (mut link, _recv) = link(Box::new(stream), Some(datagrams), dialect);
    send::<false>(outgoing, incoming, &mut link).await
}
