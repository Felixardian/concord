use std::io;
use std::net::SocketAddr;

use concord_common::{Address, BoxStream, DialCx};
use concord_net::dial_found;

use super::Shared;
use super::body::Body;
use crate::util::bounded;

impl Shared {
    /// Opens `dst` as a CONNECT stream of its own, with no IP stack in between.
    pub(super) async fn l4_connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        let client = self.l4(cx).await?;
        let open = |target: SocketAddr| {
            let client = client.clone();
            async move {
                let authority = target.to_string();
                let request = client.request(&self.config, Some(&authority));
                let stream = bounded(cx.remaining(), request).await?;
                Ok(Box::new(Body::new(stream, client)) as BoxStream)
            }
        };
        let host = match dst {
            Address::Socket(addr) => return open(*addr).await,
            Address::Domain(host, _) => host,
        };
        let version = self.egress.version();
        let found = if self.config.dns.is_empty() {
            let resolver = &cx.env.resolver;
            resolver.lookup(host, version, cx.initiator).await?
        } else {
            self.l4_dns.lookup(None, host, open).await?
        };
        dial_found(cx, found, dst, version, open).await
    }
}
