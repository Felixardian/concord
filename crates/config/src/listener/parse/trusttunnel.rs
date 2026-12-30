use indexmap::IndexMap;

use super::quic::quic_ech_refusal;
use super::{R, server_tls, skip, user_list};
use crate::congestion::{bbr_profile, congestion_controller};
use crate::error::Result;
use crate::lenient::Fields;
use crate::listener::{Networks, TrustTunnelServer};

/// mihomo's `listener/inbound/trusttunnel.go` and `listener/trusttunnel/server.go:35-111`.
pub(super) fn trusttunnel_server(f: &mut Fields<'_>) -> R<TrustTunnelServer> {
    let users = basic_users(f)?;
    let missing = f.string("certificate")?.is_empty() || f.string("private-key")?.is_empty();
    let tls = if missing { None } else { server_tls(f)? };
    let Some(tls) = tls else {
        return skip("disallow using TrustTunnel without certificates config");
    };
    let named = f.strings("network")?;
    let mut networks = Networks {
        tcp: named.is_empty(),
        udp: false,
    };
    for name in &named {
        let lower = name.to_ascii_lowercase();
        if lower.starts_with("tcp") {
            networks.tcp = true;
        } else if lower.starts_with("udp") {
            networks.udp = true;
        } else {
            f.note_skipped("network", &format!("unknown network type {name}"));
        }
    }
    if networks == Networks::default() {
        return skip(format!("network names neither tcp nor udp: {named:?}"));
    }
    if networks.udp
        && let Some(reason) = quic_ech_refusal(f)?
    {
        return skip(reason);
    }
    Ok(TrustTunnelServer {
        users,
        tls,
        networks,
        congestion: congestion_controller(f)?,
        cwnd: f.loose("cwnd", 0)?,
        bbr_profile: bbr_profile(f)?,
    })
}

/// `users` that HTTP Basic can carry, by name.
pub(super) fn basic_users(f: &mut Fields<'_>) -> Result<IndexMap<String, String>> {
    let mut users = IndexMap::new();
    for (name, password) in user_list(f, "users", |u| {
        Ok((u.req_string("username")?, u.req_string("password")?))
    })? {
        if name.contains(':') {
            let why = format!("username {name:?} has a colon, which ends a Basic username");
            f.note_skipped("users", &why);
            continue;
        }
        if users.contains_key(&name) {
            let why = format!("username {name:?} is listed again; its last password is used");
            f.note_skipped("users", &why);
        }
        users.insert(name, password);
    }
    Ok(users)
}
