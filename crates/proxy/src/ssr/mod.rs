mod chacha;
mod chain;
mod cipher;
mod obfs;
mod protocol;
mod stream;

#[cfg(test)]
mod tests;

use std::io;
use std::sync::Arc;

use async_trait::async_trait;
use concord_common::{
    Address, BoxStream, DialCx, Outbound, OutboundInfo, PacketBuf, PacketSession,
};
use concord_config::proxy::{ProxyDef, SsrOpts};
use tokio::io::AsyncWriteExt;

pub(crate) use self::cipher::SsrCipher;
use self::obfs::ObfsFactory;
use self::protocol::{PacketProtocol, ProtocolFactory};
use crate::addr_codec::{MAX_ADDR_LEN, SOCKS};
use crate::ctx::{BuildCtx, BuildError};
use crate::dgram::{Encoder, Opener, UdpRelay, Unframe};
use crate::node::Link;

struct ShadowsocksR {
    info: OutboundInfo,
    link: Link,
    cipher: SsrCipher,
    obfs: ObfsFactory,
    protocol: ProtocolFactory,
}

#[async_trait]
impl Outbound for ShadowsocksR {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    fn underlay(&self) -> concord_common::Underlay<'_> {
        self.link.egress.underlay()
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        let raw = self.link.open(cx).await?;
        let (io, iv) = self.cipher.wrap(self.obfs.open(raw).await?)?;
        let mut stream = self.protocol.wrap(io, iv);
        let mut head = Vec::new();
        SOCKS.write(dst, &mut head)?;
        stream.write_all(&head).await?;
        stream.flush().await?;
        Ok(stream)
    }

    async fn associate(
        &self,
        cx: &DialCx<'_>,
        _hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        let server = self.link.server_socket(cx).await?;
        let codec = SsrUdp {
            cipher: self.cipher.clone(),
            protocol: self.protocol.packet(),
        };
        let session = UdpRelay::open(&self.link.egress, cx, server, codec, None).await?;
        Ok(Arc::new(session))
    }
}

pub(crate) struct SsrUdp {
    cipher: SsrCipher,
    protocol: PacketProtocol,
}

/// A shadowsocks stream cipher is SSR with protocol `origin` and obfs `plain` on the wire: the IV,
/// then everything after it under the cipher. Shadowsocks and trojan's `ss-opts` run djb ChaCha20
/// and XChaCha20, which the `shadowsocks` crate lacks, through this layer.
pub(crate) fn stream_cipher(raw: BoxStream, cipher: &SsrCipher) -> io::Result<BoxStream> {
    Ok(cipher.wrap(raw)?.0)
}

pub(crate) fn stream_udp(cipher: SsrCipher) -> SsrUdp {
    SsrUdp {
        cipher,
        protocol: PacketProtocol::Plain,
    }
}

impl Encoder for SsrUdp {
    fn headroom(&self) -> usize {
        MAX_ADDR_LEN + self.cipher.headroom()
    }

    fn headroom_to(&self, dst: &Address) -> usize {
        SOCKS.len(dst) + self.cipher.headroom()
    }

    fn encode(&self, pkt: &mut PacketBuf, dst: &Address) -> io::Result<()> {
        let len = SOCKS.len(dst);
        SOCKS.write_into(dst, pkt.prepend(len))?;
        if pkt.spare_mut().len() < self.protocol.sealed_tail().unwrap_or_default() {
            return Err(crate::util::invalid_data("udp packet too large"));
        }
        self.protocol.seal(pkt);
        self.cipher.seal_packet(pkt)
    }

    fn unframe(&self) -> Option<Unframe<Self>> {
        self.protocol.sealed_tail()?;
        Some(|codec, pkt| {
            codec.cipher.open_packet(pkt)?;
            let tail = codec.protocol.sealed_tail().unwrap_or_default();
            pkt.truncate(pkt.len().saturating_sub(tail));
            strip_addr(pkt).map(drop)
        })
    }
}

fn strip_addr(pkt: &mut PacketBuf) -> io::Result<Address> {
    let (addr, used) = SOCKS.parse(pkt.as_slice())?.ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "short shadowsocksr udp packet")
    })?;
    pkt.consume(used);
    Ok(addr)
}

impl Opener for SsrUdp {
    fn open(&self, pkt: &mut PacketBuf) -> io::Result<Address> {
        self.cipher.open_packet(pkt)?;
        self.protocol.open(pkt)?;
        strip_addr(pkt)
    }
}

pub(crate) fn build(
    def: &ProxyDef,
    opts: &SsrOpts,
    ctx: &BuildCtx,
) -> Result<Arc<dyn Outbound>, BuildError> {
    let cipher = SsrCipher::pick(&opts.cipher, &opts.password)?;
    let (obfs, obfs_overhead) = ObfsFactory::pick(
        &opts.obfs,
        &opts.server,
        opts.port,
        cipher.key.clone(),
        cipher.iv_len(),
        &opts.obfs_param,
        ctx.clock.clone(),
    )?;
    let protocol = ProtocolFactory::pick(
        &opts.protocol,
        cipher.key.clone(),
        obfs_overhead,
        &opts.protocol_param,
        ctx.clock.clone(),
    )?;
    let link = Link::plain(def, &opts.server, opts.port, &ctx.tasks);
    Ok(Arc::new(ShadowsocksR {
        info: link.egress.info(
            def.kind.outbound_kind(),
            &opts.server,
            opts.port,
            def.common.udp,
        ),
        link,
        cipher,
        obfs,
        protocol,
    }))
}
