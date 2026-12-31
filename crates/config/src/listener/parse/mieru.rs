use super::{Fail, R, skip};
use crate::error::ConfigError;
use crate::lenient::Fields;
use crate::listener::{Binds, MieruServer, MieruTransport};
use crate::protocol::{TrafficPattern, mieru_credentials};

fn reject(reason: &str) -> Fail {
    ConfigError::new(format!("mieru inbound: {reason}")).into()
}

/// `listener/inbound/mieru.go:27-34,114-200`.
pub(super) fn mieru_server(f: &mut Fields<'_>, binds: &Binds) -> R<MieruServer> {
    f.require("transport");
    f.require("users");
    f.unset()?;
    let transport = match f.string("transport")?.as_str() {
        "TCP" => MieruTransport::Tcp,
        "UDP" => MieruTransport::Udp,
        _ => return Err(reject("transport must be TCP or UDP")),
    };
    let users = f.string_map("users")?;
    let traffic_pattern = f.string("traffic-pattern")?;
    let user_hint_is_mandatory = f.boolean("user-hint-is-mandatory")?;
    let tcp_idle_timeout: i64 = f.loose("tcp-idle-timeout", 0)?;
    if matches!(binds, Binds::Ports { ports, .. } if ports.is_empty()) {
        return Err(reject("port is not set"));
    }
    if users.is_empty() {
        return Err(reject("users is empty"));
    }
    for (username, password) in &users {
        mieru_credentials(username, password).map_err(reject)?;
    }
    TrafficPattern::parse(&traffic_pattern)
        .map_err(|err| reject(&format!("failed to decode traffic-pattern: {err}")))?;
    let Ok(tcp_idle_timeout_secs) = u64::try_from(tcp_idle_timeout) else {
        return skip("invalid TCP idle timeout: minimum supported value is 60");
    };
    let server = MieruServer {
        transport,
        users,
        traffic_pattern,
        user_hint_is_mandatory,
        tcp_idle_timeout_secs,
    };
    if let Err(reason) = server.check() {
        return skip(reason);
    }
    Ok(server)
}
