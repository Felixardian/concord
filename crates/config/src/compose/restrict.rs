use serde_json::{Value, json};

use super::{Report, Source, note};
use crate::Map;

/// What a source may not do, turned off in what it wrote or its script returned. A key the
/// source did not write stays unwritten.
pub fn restrict_source(root: &mut Map, source: &Source, report: &mut Report) {
    if !source.inbounds {
        let list = &mut report.removed;
        report.inbounds += turn_off_inbounds(root, list) + turn_off_ports(root, list);
    }
    if !source.system {
        turn_off_system(root, &mut report.removed);
        drop_trusted_certificates(root, &mut report.removed);
    }
}

/// What `host-effects: false` keeps from the host, whoever wrote it. The plain proxy ports stay,
/// as they serve only the apps sent to them, and so do the certificates TLS trusts, which reach
/// no further than the core.
pub fn withhold_host_effects(root: &mut Map, report: &mut Report) {
    let list = &mut report.host_effects;
    if let Some(Value::Object(tun)) = root.get_mut("tun")
        && tun.insert("enable".into(), Value::Bool(false)) == Some(Value::Bool(true))
    {
        note(list, "/tun/enable".into());
    }
    for key in [
        "external-controller",
        "external-controller-tls",
        "external-controller-unix",
        "external-controller-pipe",
    ] {
        if root.get(key).is_some_and(on) {
            root.insert(key.into(), Value::String(String::new()));
            note(list, format!("/{key}"));
        }
    }
    turn_off_inbounds(root, list);
    turn_off_system(root, list);
}

fn on(value: &Value) -> bool {
    match value {
        Value::Null | Value::Bool(false) => false,
        Value::String(text) => !text.is_empty(),
        Value::Array(items) => !items.is_empty(),
        _ => true,
    }
}

fn turn_off(root: &mut Map, key: &str, off: Value, list: &mut Vec<String>) -> bool {
    let Some(value) = root.get_mut(key) else {
        return false;
    };
    let was_on = on(value);
    *value = off;
    if was_on {
        note(list, format!("/{key}"));
    }
    was_on
}

fn turn_off_inbounds(root: &mut Map, list: &mut Vec<String>) -> usize {
    let entries = |value: Option<&Value>| value.and_then(Value::as_array).map_or(0, Vec::len);
    let tuic_on = root
        .get("tuic-server")
        .and_then(|tuic| tuic.get("enable"))
        .and_then(Value::as_bool)
        == Some(true);
    let mut count = entries(root.get("listeners")) + entries(root.get("tunnels"));
    turn_off(root, "listeners", json!([]), list);
    turn_off(root, "tunnels", json!([]), list);
    for key in ["ss-config", "vmess-config"] {
        let opened = matches!(root.get(key), Some(Value::String(url)) if !url.is_empty());
        if turn_off(root, key, json!(""), list) && opened {
            count += 1;
        }
    }
    if root.contains_key("tuic-server") {
        root.insert("tuic-server".into(), json!({"enable": false}));
        if tuic_on {
            count += 1;
            note(list, "/tuic-server".into());
        }
    }
    if let Some(Value::Object(mesh)) = root.get_mut("mesh")
        && let Some(Value::Object(tailscale)) = mesh.get_mut("tailscale")
        && tailscale.shift_remove("inbound").is_some()
    {
        count += 1;
        note(list, "/mesh/tailscale/inbound".into());
    }
    if let Some(Value::Object(dns)) = root.get_mut("dns")
        && let Some(listen) = dns.get_mut("listen")
    {
        if on(listen) {
            count += 1;
            note(list, "/dns/listen".into());
        }
        *listen = json!("");
    }
    count
}

fn turn_off_ports(root: &mut Map, list: &mut Vec<String>) -> usize {
    let mut count = 0;
    for key in [
        "port",
        "socks-port",
        "mixed-port",
        "redir-port",
        "tproxy-port",
    ] {
        let open = root.get(key).is_some_and(|port| {
            !matches!(port, Value::Number(n) if n.as_u64() == Some(0)) && on(port)
        });
        if open {
            root.insert(key.into(), json!(0));
            note(list, format!("/{key}"));
            count += 1;
        }
    }
    count
}

fn turn_off_system(root: &mut Map, list: &mut Vec<String>) {
    if let Some(iptables) = root.get_mut("iptables") {
        if iptables.get("enable").and_then(Value::as_bool) == Some(true) {
            note(list, "/iptables".into());
        }
        *iptables = json!({"enable": false});
    }
    if let Some(Value::Object(ntp)) = root.get_mut("ntp")
        && let Some(write) = ntp.get_mut("write-to-system")
    {
        if *write == Value::Bool(true) {
            note(list, "/ntp/write-to-system".into());
        }
        *write = Value::Bool(false);
    }
}

fn drop_trusted_certificates(root: &mut Map, list: &mut Vec<String>) {
    let Some(Value::Object(tls)) = root.get_mut("tls") else {
        return;
    };
    for key in ["custom-certificates", "custom-certifactes"] {
        if tls.remove(key).is_some() {
            note(list, format!("/tls/{key}"));
        }
    }
    if tls.is_empty() {
        root.remove("tls");
    }
}
