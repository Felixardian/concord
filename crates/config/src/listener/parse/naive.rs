use super::super::tunnel::parse_networks;
use super::{R, client_auth_type, server_tls, skip, user_list};
use crate::congestion::{bbr_profile, congestion_controller};
use crate::error::ConfigError;
use crate::lenient::Fields;
use crate::listener::{Binds, ClientAuth, NaiveServer, TcpTls};
use crate::report::Cause;

/// mihomo refuses here what its other listeners let pass (`listener/naive/server.go:55-121`):
/// half a certificate pair, an unknown client-auth type and a verification without a CA.
pub(super) fn naive_server(f: &mut Fields<'_>, binds: &Binds) -> R<NaiveServer> {
    f.require("users");
    f.unset()?;
    let users = user_list(f, "users", |u| {
        Ok((u.req_string("username")?, u.req_string("password")?))
    })?;
    for (index, (name, _)) in users.iter().enumerate() {
        if users.iter().take(index).any(|(taken, _)| taken == name) {
            return Err(ConfigError::new(format!("naive: duplicate username {name:?}")).into());
        }
    }
    if users.is_empty() {
        return skip("naive: at least one user is required");
    }
    if users
        .iter()
        .any(|(name, _)| name.is_empty() || name.contains(':'))
    {
        return skip("naive: username must be nonempty and cannot contain a colon");
    }
    if f.string("certificate")?.is_empty() != f.string("private-key")?.is_empty() {
        return skip("naive: certificate and private-key must be set together");
    }
    let client_auth = f.string("client-auth-type")?;
    if !client_auth.is_empty() && client_auth_type(&client_auth).is_none() {
        return skip(format!("naive: invalid client-auth-type {client_auth:?}"));
    }
    let tls = server_tls(f)?;
    let without_ca = tls.as_ref().is_some_and(|TcpTls { tls, .. }| {
        let verifies = matches!(
            tls.client_auth,
            ClientAuth::VerifyIfGiven | ClientAuth::RequireAndVerify
        );
        verifies && tls.client_auth_cert.is_empty()
    });
    if without_ca {
        return skip("naive: client-auth-cert is required for client certificate verification");
    }
    let mut names = f.strings("network")?;
    if names.is_empty() {
        names.push("tcp".to_owned());
    }
    let lower: Vec<String> = names.iter().map(|name| name.to_ascii_lowercase()).collect();
    let Ok(networks) = parse_networks(lower.iter().map(String::as_str)) else {
        return skip(format!("naive: unsupported network in {names:?}"));
    };
    match &tls {
        None if networks.udp => {
            return skip("naive: QUIC requires a certificate and private-key");
        }
        Some(tls) if networks.udp && !tls.ech_key.is_empty() => {
            return skip("option 'ech-key' is not supported on QUIC listeners yet");
        }
        None if !binds
            .addrs()
            .iter()
            .all(|a| a.ip().to_canonical().is_loopback()) =>
        {
            let why = "none set: passwords and traffic cross the network unencrypted";
            f.warn_skipped(Cause::ListenerWithoutTls, "certificate", why);
        }
        _ => {}
    }
    Ok(NaiveServer {
        users,
        tls,
        networks,
        congestion: congestion_controller(f)?,
        cwnd: f.loose("cwnd", 0)?,
        bbr_profile: bbr_profile(f)?,
    })
}
