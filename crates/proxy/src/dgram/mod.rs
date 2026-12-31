use std::io;
use std::ops::Range;

use concord_common::{Address, PacketBuf};

mod relay;
mod stream;

#[cfg(all(test, unix))]
pub(crate) use self::relay::refused::{
    assert_query_survives_refusal, assert_sealed_anew_in_place, assert_two_layers_keep_order,
    framed,
};
pub(crate) use self::relay::{UdpRelay, Watch};
#[cfg(feature = "server")]
pub(crate) use self::stream::INITIAL_READ_BUFFER;
pub(crate) use self::stream::{StreamOutbox, StreamSession};

pub(crate) enum Decoded {
    NeedMore,
    Skip(usize),
    Packet {
        /// `None` is the session's fixed remote.
        addr: Option<Address>,
        payload: Range<usize>,
        consumed: usize,
    },
}

/// Frames one datagram in front of its payload, in place.
pub(crate) trait Encoder: Send + 'static {
    fn headroom(&self) -> usize;
    fn encode(&self, pkt: &mut PacketBuf, dst: &Address) -> io::Result<()>;

    /// See `PacketSession::has_one_destination`.
    fn has_one_destination(&self) -> bool {
        false
    }

    /// The part of `headroom` a datagram to `dst` needs, without padding, for which `encode`
    /// finds room itself.
    fn headroom_to(&self, _dst: &Address) -> usize {
        self.headroom()
    }

    /// `encode` with `payload`, still in the caller's buffer, after what `pkt` holds.
    fn encode_from(&self, pkt: &mut PacketBuf, dst: &Address, payload: &[u8]) -> io::Result<()> {
        pkt.extend_from_slice(payload);
        self.encode(pkt, dst)
    }

    /// `None` when framing rewrites the payload.
    fn prefix(&self) -> Option<Prefix> {
        None
    }

    fn unframe(&self) -> Option<Unframe<Self>> {
        None
    }

    /// Appends the framed datagram to `out`; a protocol that splits one overrides this.
    fn encode_into(&self, pkt: &mut PacketBuf, dst: &Address, out: &mut Vec<u8>) -> io::Result<()> {
        self.encode(pkt, dst)?;
        out.extend_from_slice(pkt.as_slice());
        Ok(())
    }

    /// For an `encode` that leaves the payload as it is and reads only its length.
    fn encode_slice_into(
        &self,
        payload: &[u8],
        dst: &Address,
        out: &mut Vec<u8>,
    ) -> io::Result<()> {
        let mut around = PacketBuf::with_headroom(self.headroom());
        let front = around.headroom();
        around.advance(payload.len());
        self.encode(&mut around, dst)?;
        let head = front.saturating_sub(around.headroom());
        let frame = around.as_slice();
        let (Some(head), Some(tail)) = (frame.get(..head), frame.get(head + payload.len()..))
        else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "datagram too long",
            ));
        };
        out.extend_from_slice(head);
        out.extend_from_slice(payload);
        out.extend_from_slice(tail);
        Ok(())
    }
}

/// Writes what goes in front of a payload that leaves unchanged, and returns its length.
pub(crate) type Prefix = fn(&Address, &mut [u8]) -> io::Result<usize>;

pub(crate) type Unframe<C> = fn(&C, &mut PacketBuf) -> io::Result<()>;

pub(crate) trait Decoder: Send + 'static {
    fn decode(&mut self, input: &mut [u8]) -> io::Result<Decoded>;
}

/// Reads the header in front of a payload that arrives unchanged: its length, and where the
/// packet came from.
pub(crate) type ReadHeader = fn(&[u8]) -> io::Result<(usize, Address)>;

/// Unframes one whole datagram from a datagram carrier.
pub(crate) trait Opener: Send + Sync + 'static {
    /// Strips the framing and returns where the packet came from.
    fn open(&self, pkt: &mut PacketBuf) -> io::Result<Address>;

    /// `None` when opening rewrites the payload.
    fn header_reader(&self) -> Option<ReadHeader> {
        None
    }
}
