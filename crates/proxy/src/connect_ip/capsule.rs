use std::io;

use bytes::{Buf, BytesMut};
use concord_netstack::wire::{IPV4_HEADER, finish, sum_bytes};
use quinn_proto::VarInt;
use quinn_proto::coding::Codec;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::datagram::HEADER_MAX;

pub(crate) const DATAGRAM: u32 = 0;
pub(crate) const ADDRESS_ASSIGN: u32 = 1;
pub(crate) const ADDRESS_REQUEST: u32 = 2;
pub(crate) const ROUTE_ADVERTISEMENT: u32 = 3;

pub(crate) async fn varint(read: &mut (impl AsyncRead + Unpin)) -> io::Result<u64> {
    let first = read.read_u8().await?;
    let size = 1usize << (first >> 6);
    let mut raw = [first, 0, 0, 0, 0, 0, 0, 0];
    let encoded = raw.get_mut(..size).unwrap_or_default();
    if let Some(rest) = encoded.get_mut(1..) {
        read.read_exact(rest).await?;
    }
    VarInt::decode(&mut &*encoded)
        .map(VarInt::into_inner)
        .map_err(io::Error::other)
}

pub(crate) async fn skip(read: &mut (impl AsyncRead + Unpin), length: u64) -> io::Result<()> {
    let copied = tokio::io::copy(&mut read.take(length), &mut tokio::io::sink()).await?;
    if copied != length {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(())
}

/// Frames the packet that starts at `HEADER_MAX` in `packet`.
pub(crate) fn encode(kind: u32, packet: &mut BytesMut) -> io::Result<()> {
    let mut raw = [0; 16];
    let mut room = raw.as_mut_slice();
    VarInt::from_u32(kind).encode(&mut room);
    VarInt::from_u64(packet.len().saturating_sub(HEADER_MAX) as u64)
        .map_err(io::Error::other)?
        .encode(&mut room);
    let used = 16 - room.len();
    prepend(packet, raw.get(..used).unwrap_or_default())
}

/// As [`encode`] for a DATAGRAM capsule, whose payload opens with the context ID 0.
pub(crate) fn encode_datagram(packet: &mut BytesMut) -> io::Result<()> {
    let mut raw = [0; 16];
    let mut room = raw.as_mut_slice();
    VarInt::from_u32(DATAGRAM).encode(&mut room);
    VarInt::from_u64(packet.len().saturating_sub(HEADER_MAX) as u64 + 1)
        .map_err(io::Error::other)?
        .encode(&mut room);
    VarInt::from_u32(0).encode(&mut room);
    let used = 16 - room.len();
    prepend(packet, raw.get(..used).unwrap_or_default())
}

pub(crate) async fn send(
    write: &mut (impl AsyncWrite + Unpin),
    kind: u32,
    payload: &[u8],
) -> io::Result<()> {
    let mut raw = [0; 16];
    let mut room = raw.as_mut_slice();
    VarInt::from_u32(kind).encode(&mut room);
    VarInt::from_u64(payload.len() as u64)
        .map_err(io::Error::other)?
        .encode(&mut room);
    let used = 16 - room.len();
    write.write_all(raw.get(..used).unwrap_or_default()).await?;
    write.write_all(payload).await?;
    write.flush().await
}

pub(super) fn prepend(packet: &mut BytesMut, head: &[u8]) -> io::Result<()> {
    let start = HEADER_MAX.saturating_sub(head.len());
    packet
        .get_mut(start..HEADER_MAX)
        .filter(|slot| slot.len() == head.len())
        .ok_or(io::ErrorKind::InvalidInput)?
        .copy_from_slice(head);
    packet.advance(start);
    Ok(())
}

pub(crate) fn decrement_hop(packet: &mut [u8]) -> bool {
    match packet.first().map(|b| b >> 4) {
        Some(4) => {
            let Some((header, rest)) = packet.split_first_chunk_mut::<IPV4_HEADER>() else {
                return false;
            };
            let options = (usize::from(header[0] & 0x0f) * 4).checked_sub(IPV4_HEADER);
            let Some(options) = options.and_then(|len| rest.get(..len)) else {
                return false;
            };
            if header[8] <= 1 {
                return false;
            }
            header[8] -= 1;
            header[10..12].fill(0);
            let sum = finish(sum_bytes(sum_bytes(0, header), options));
            header[10..12].copy_from_slice(&sum.to_be_bytes());
            true
        }
        Some(6) => match packet.first_chunk_mut::<40>() {
            Some(header) if header[7] > 1 => {
                header[7] -= 1;
                true
            }
            _ => false,
        },
        _ => false,
    }
}
