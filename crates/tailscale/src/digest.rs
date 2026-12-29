use std::net::IpAddr;

use time::OffsetDateTime;

use crate::types::BackendState;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Digest {
    pub state: BackendState,
    pub tailnet: String,
    pub magic_dns_suffix: String,
    pub own: Option<DigestPeer>,
    pub peers: Vec<DigestPeer>,
    pub exit_node: String,
    pub exit_wanted: bool,
    pub dns: DigestDns,
}

impl Digest {
    pub(crate) fn of_state(state: BackendState) -> Self {
        Self {
            state,
            ..Self::default()
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DigestPeer {
    pub id: String,
    pub name: String,
    pub dns_name: String,
    pub addrs: Vec<IpAddr>,
    pub os: String,
    pub online: bool,
    pub exit_option: bool,
    pub last_seen: Option<OffsetDateTime>,
    pub key_expiry: Option<OffsetDateTime>,
    /// Tailnet addresses it answers for besides its own, whatever `accept-routes` says.
    pub hosted_addrs: Vec<IpAddr>,
    /// Subnets, while the node accepts routes; an exit node's default routes are not among them.
    pub routes: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DigestDns {
    pub search: Vec<String>,
    pub local: Vec<String>,
    pub forward: Vec<String>,
    pub extra: Vec<DigestRecord>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DigestRecord {
    pub name: String,
    pub kind: String,
    pub value: String,
}
