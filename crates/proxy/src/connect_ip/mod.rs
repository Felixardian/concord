//! IP proxying over HTTP (RFC 9484): what its client and its server share.

pub(crate) mod address;
pub(crate) mod capsule;
pub(crate) mod datagram;
pub(crate) mod icmp;
pub(crate) mod link;
pub(crate) mod template;

pub(crate) const PROTOCOL: &str = "connect-ip";
pub(crate) const DEFAULT_MTU: usize = 1280;
/// Added to the tunnel's MTU for the size of the first QUIC packets.
pub(crate) const QUIC_OVERHEAD: usize = 51;
/// What IPv6 asks of every link (RFC 8200 §5), so a tunnel that carries less ends.
pub(crate) const MIN_LINK_MTU: usize = 1280;
