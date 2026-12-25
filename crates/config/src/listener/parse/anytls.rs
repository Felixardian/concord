use super::{R, choose_tcp_security, server_tls, skip, tcp_wrap, user_security_modes};
use crate::lenient::Fields;
use crate::listener::{AnyTlsServer, TcpSecurity};

/// AnyTLS does not parse `reality-config` or `mux-option` (`listener/inbound/anytls.go:12-25`).
pub(super) fn anytls_server(f: &mut Fields<'_>) -> R<AnyTlsServer> {
    let users = f.string_map("users")?;
    let padding_scheme = f.string("padding-scheme")?;
    let tls = server_tls(f)?;
    let security = choose_tcp_security(tls, user_security_modes(f)?.map(tcp_wrap))?;
    if matches!(security, TcpSecurity::Plain) && !f.boolean("allow-insecure")? {
        return skip(
            "disallow using AnyTLS without certificates/shadow-tls/res-tls/jls/allow-insecure config",
        );
    }
    Ok(AnyTlsServer {
        users,
        padding_scheme,
        security,
    })
}
