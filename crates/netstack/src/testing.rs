use crate::wire::{DropReason, IpView, Parsed, parse_packet};

/// Like `parse_packet` but treats every fragment as a drop.
pub fn parse_ip(packet: &[u8]) -> Result<IpView<'_>, DropReason> {
    match parse_packet(packet)? {
        Parsed::Packet(view) => Ok(view),
        Parsed::Fragment(_) => Err(DropReason::Fragment),
    }
}
