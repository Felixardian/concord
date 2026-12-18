//! The table, the chains and the fw4 file of `auto-redirect` have the same names in every
//! process, so a network namespace has one of it. An abstract unix socket is scoped to the network
//! namespace and is unbound when its process ends, however that ends: whoever holds this one may
//! write those rules, and whatever of them it finds is left over.

use std::io;
use std::os::linux::net::SocketAddrExt as _;
use std::os::unix::net::{SocketAddr, UnixListener};

const NAME: &[u8] = b"concord-auto-redirect";

pub(crate) struct Lease {
    _socket: UnixListener,
}

impl Lease {
    /// `None` while someone else holds it.
    pub(crate) fn take() -> io::Result<Option<Self>> {
        match UnixListener::bind_addr(&SocketAddr::from_abstract_name(NAME)?) {
            Ok(socket) => Ok(Some(Lease { _socket: socket })),
            Err(err) if err.kind() == io::ErrorKind::AddrInUse => Ok(None),
            Err(err) => Err(err),
        }
    }
}
