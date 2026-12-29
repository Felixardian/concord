use ipnetwork::IpNetwork;
use serde_json::Value;

use super::quic::quic_ech_refusal;
use super::trusttunnel::basic_users;
use super::{R, server_tls, skip};
use crate::error::ConfigError;
use crate::lenient::Fields;
use crate::listener::{HttpVersions, MasqueServer};

/// sing-box's `option/masque.go`, with the users and certificate of a `trusttunnel` listener.
pub(super) fn masque_server(f: &mut Fields<'_>) -> R<MasqueServer> {
    let users = basic_users(f)?;
    let named = matches!(f.raw("users"), Some(Value::Array(users)) if !users.is_empty());
    if named && users.is_empty() {
        return skip("none of its users can sign in, and without users it would let anyone in");
    }
    if f.string("certificate")?.is_empty() != f.string("private-key")?.is_empty() {
        return skip("TLS needs both certificate and private-key");
    }
    let tls = server_tls(f)?;
    let versions = versions(f)?;
    if versions.h3 {
        if tls.is_none() {
            return skip("h3 needs a certificate; without one, network can name only h2 and h1");
        }
        if let Some(reason) = quic_ech_refusal(f)? {
            return skip(reason);
        }
    }
    let address = prefixes(f, "address")?;
    let v4 = address.iter().filter(|prefix| prefix.is_ipv4()).count();
    if address.is_empty() || v4 > 1 || address.len() - v4 > 1 {
        return skip("address needs one prefix, or one of each IP version");
    }
    Ok(MasqueServer {
        users,
        tls,
        path: f.string("path")?,
        address,
        advertise_routes: prefixes(f, "advertise-routes")?,
        mtu: f.u32("mtu")?,
        versions,
    })
}

fn versions(f: &mut Fields<'_>) -> R<HttpVersions> {
    let named = f.strings("network")?;
    let mut versions = HttpVersions {
        h1: named.is_empty(),
        h2: named.is_empty(),
        h3: named.is_empty(),
    };
    for name in &named {
        match name.as_str() {
            "h1" => versions.h1 = true,
            "h2" => versions.h2 = true,
            "h3" => versions.h3 = true,
            other => return skip(format!("unknown network {other}")),
        }
    }
    Ok(versions)
}

fn prefixes(f: &mut Fields<'_>, key: &str) -> R<Vec<IpNetwork>> {
    let parse = |text: String| {
        text.parse()
            .map_err(|_| ConfigError::new(format!("'{key}': {text:?} is not an IP prefix")).into())
    };
    f.strings(key)?.into_iter().map(parse).collect()
}
