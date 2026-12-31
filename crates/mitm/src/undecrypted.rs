use std::fmt;

/// Why a connection to a host the section decrypts is not decrypted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Undecrypted {
    Pressure,
    Untrusted,
    Sessions,
    Bodies,
    Silent,
    ServerFirst,
    Foreign,
    Malformed,
    Protocol,
    Unlisted,
    Unreached,
    Cut,
    Unaccepted,
    Unsigned,
    Unfinished,
}

impl Undecrypted {
    /// A limit of the engine's own, not something about the client or the server.
    pub(crate) fn is_shortage(self) -> bool {
        matches!(
            self,
            Undecrypted::Pressure | Undecrypted::Sessions | Undecrypted::Bodies
        )
    }
}

impl fmt::Display for Undecrypted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Undecrypted::Pressure => "memory is short",
            Undecrypted::Untrusted => "there is no CA in use that the device trusts",
            Undecrypted::Sessions => "as many connections as allowed are decrypted already",
            Undecrypted::Bodies => "the bodies being worked on fill the buffer",
            Undecrypted::Silent => "its client did not begin in time",
            Undecrypted::ServerFirst => "its server spoke before its client",
            Undecrypted::Foreign => "it carries neither TLS nor HTTP",
            Undecrypted::Malformed => "its ClientHello cannot be read",
            Undecrypted::Protocol => "its client offers no protocol served here",
            Undecrypted::Unlisted => "the server name its client sent is not listed",
            Undecrypted::Unreached => "the server could not be reached, and it is closed",
            Undecrypted::Cut => "the server did not finish its handshake",
            Undecrypted::Unaccepted => "the server's certificate or TLS is not accepted",
            Undecrypted::Unsigned => "no certificate could be signed for it",
            Undecrypted::Unfinished => "its client did not finish its handshake",
        })
    }
}
