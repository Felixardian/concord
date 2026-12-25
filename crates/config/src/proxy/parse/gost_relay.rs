use super::tls::certificates;
use super::*;

/// The path of GOST's `ws`, `wss`, `mws` and `mwss` listeners.
const DEFAULT_PATH: &str = "/ws";

fn websocket(f: &mut Fields<'_>) -> R<Option<WsOpts>> {
    let enabled = f.boolean("ws")?;
    let mut ws = WsOpts::default();
    if let Some(mut o) = f.sub("ws-opts")? {
        ws.path = o.string("path")?;
        ws.headers = headers(&mut o, "headers")?;
    }
    if ws.path.is_empty() {
        ws.path = DEFAULT_PATH.into();
    }
    Ok(enabled.then_some(ws))
}

pub(super) fn gost_relay_opts(f: &mut Fields<'_>) -> R<GostRelayOpts> {
    let (server, port) = server_port(f)?;
    if server.is_empty() || port == 0 {
        return Err(Fail::Hard(ConfigError::new(
            "gost-relay requires a valid server and port",
        )));
    }
    let tls = TlsOpts {
        enabled: f.boolean("tls")?,
        server_name: f.string("sni")?,
        client_fingerprint: f.string("client-fingerprint")?,
        ..certificates(f)?
    };
    Ok(GostRelayOpts {
        server,
        port,
        tls,
        forward: f.boolean("forward")?,
        mux: f.boolean("mux")?,
        ws: websocket(f)?,
        username: f.string("username")?,
        password: f.string("password")?,
    })
}
