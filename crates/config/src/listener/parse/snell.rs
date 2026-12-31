use concord_common::plugin::SimpleObfsMode;

use super::{R, non_reality_security, skip};
use crate::error::ConfigError;
use crate::lenient::Fields;
use crate::listener::SnellServer;
use crate::protocol::snell_v6;

pub(super) fn snell_server(f: &mut Fields<'_>) -> R<SnellServer> {
    f.require("psk");
    let psk = f.string("psk")?;
    if psk.is_empty() {
        return Err(ConfigError::new("snell inbound requires psk").into());
    }
    let version = match f.loose("version", 0)? {
        0 => 4u8,
        v @ 1..=6 => v as u8,
        other => {
            let message = format!("snell inbound version {other} is not supported");
            return Err(ConfigError::new(message).into());
        }
    };
    let mode = f.string("mode")?;
    if version != 6 && !mode.is_empty() {
        return skip("snell inbound mode is only supported on version 6");
    }
    let udp = f.opt_bool("udp")?.unwrap_or(true);
    let mut obfs_mode = String::new();
    if let Some(mut opts) = f.sub("obfs-opts")? {
        obfs_mode = opts.string("mode")?;
        let _host = opts.string("host")?;
        opts.finish()?;
    }
    let simple_obfs = SimpleObfsMode::parse(&obfs_mode);
    if simple_obfs.is_none() && !obfs_mode.is_empty() {
        return skip(format!("snell inbound obfs mode error: {obfs_mode}"));
    }
    if version == 6 {
        if simple_obfs.is_some() {
            return skip(format!(
                "snell inbound version 6 does not support obfs mode {obfs_mode}"
            ));
        }
        if let Err(reason) = snell_v6(&psk, &mode) {
            return skip(reason.to_string());
        }
    }
    let security = non_reality_security(f)?;
    Ok(SnellServer {
        psk,
        version,
        mode,
        udp,
        simple_obfs,
        security,
    })
}
