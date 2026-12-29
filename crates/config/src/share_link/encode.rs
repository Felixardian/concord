use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde_json::{Value, json};

use super::urlx::{EscapeMode, bracketed, escape, query_pairs, user_text, write_pairs};
use crate::Map;
use crate::lenient::{self, scalar_text, to_bool};
use crate::proxy::PacketEncoding;

/// The keys of a node as the core matches them, in any case and with `_` for `-`.
struct Fields<'a>(Option<lenient::Fields<'a>>);

impl<'a> Fields<'a> {
    fn new(map: Option<&'a Map>) -> Self {
        Fields(map.map(|map| lenient::Fields::new(map, "", true)))
    }

    fn raw(&self, key: &str) -> Option<&'a Value> {
        self.0.as_ref()?.raw(key)
    }

    fn map(&self, key: &str) -> Option<&'a Map> {
        self.raw(key)?.as_object()
    }

    fn str(&self, key: &str) -> String {
        self.raw(key).and_then(scalar_text).unwrap_or_default()
    }

    fn flag(&self, key: &str) -> bool {
        self.raw(key).and_then(to_bool).unwrap_or(false)
    }

    fn sub(&self, key: &str) -> Fields<'a> {
        Fields::new(self.map(key))
    }

    fn list(&self, key: &str) -> Vec<String> {
        texts(self.raw(key))
    }

    fn first(&self, key: &str) -> String {
        self.list(key).into_iter().next().unwrap_or_default()
    }
}

fn texts(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| scalar_text(item).unwrap_or_else(|| item.to_string()))
            .collect(),
        Some(Value::String(text)) if !text.is_empty() => vec![text.clone()],
        _ => Vec::new(),
    }
}

/// HTTP obfuscation takes only a header spelled `Host`; WebSocket takes any case.
fn http_host(opts: &Fields<'_>) -> String {
    let host = opts.map("headers").and_then(|headers| headers.get("Host"));
    texts(host).into_iter().next().unwrap_or_default()
}

type Query = BTreeMap<String, String>;

fn set_if(query: &mut Query, key: &str, value: String) {
    if !value.is_empty() {
        query.insert(key.to_string(), value);
    }
}

fn set(query: &mut Query, key: &str, value: &str) {
    query.insert(key.to_string(), value.to_string());
}

fn share_url(scheme: &str, user: Option<String>, host: &str, query: &Query, name: &str) -> String {
    let mut out = format!("{scheme}://");
    if let Some(user) = user {
        out.push_str(&user);
        out.push('@');
    }
    out.push_str(host);
    if !query.is_empty() {
        out.push('?');
        out.push_str(&super::urlx::write_pairs(query));
    }
    if !name.is_empty() {
        out.push('#');
        out.push_str(&escape(name, EscapeMode::Fragment));
    }
    out
}

fn join_host_port(host: &str, port: &str) -> String {
    format!("{}:{port}", bracketed(host))
}

fn host_port(f: &Fields<'_>) -> String {
    join_host_port(&f.str("server"), &f.str("port"))
}

pub fn encode_share_link(proxy: &Map) -> String {
    let f = &Fields::new(Some(proxy));
    if f.str("server").is_empty() {
        return String::new();
    }
    match proxy
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or_default()
    {
        "ss" => ss(f),
        "ssr" => ssr(f),
        "vmess" => vmess(f),
        "vless" => vless(f),
        "trojan" => trojan(f),
        "hysteria" => hysteria(f),
        "hysteria2" => hysteria2(f),
        "tuic" => tuic(f),
        "socks5" if f.flag("tls") => String::new(),
        "socks5" => socks(f, "socks5"),
        "http" => socks(f, if f.flag("tls") { "https" } else { "http" }),
        "anytls" => anytls(f),
        "naive" => naive(f),
        "mieru" => mieru(f),
        _ => String::new(),
    }
}

fn ss(f: &Fields<'_>) -> String {
    let user = user_text(&f.str("cipher"), Some(&f.str("password")));
    let mut query = Query::new();
    if f.flag("udp-over-tcp") {
        set(&mut query, "uot", "1");
    }
    let opts = f.sub("plugin-opts");
    match f.str("plugin").as_str() {
        "" => {}
        "obfs" => {
            let plugin = format!(
                "obfs-local;obfs={};obfs-host={}",
                opts.str("mode"),
                opts.str("host")
            );
            set(&mut query, "plugin", &plugin);
        }
        "v2ray-plugin" => {
            let mut plugin = format!(
                "v2ray-plugin;mode={};host={};path={}",
                opts.str("mode"),
                opts.str("host"),
                opts.str("path")
            );
            if opts.flag("tls") {
                plugin.push_str(";tls");
            }
            set(&mut query, "plugin", &plugin);
        }
        _ => return String::new(),
    }
    share_url("ss", Some(user), &host_port(f), &query, &f.str("name"))
}

fn ssr(f: &Fields<'_>) -> String {
    if f.str("server").contains(':') {
        return String::new();
    }
    let enc = |value: String| URL_SAFE_NO_PAD.encode(value.as_bytes());
    let body = format!(
        "{}/?obfsparam={}&protoparam={}&remarks={}",
        [
            f.str("server"),
            f.str("port"),
            f.str("protocol"),
            f.str("cipher"),
            f.str("obfs"),
            enc(f.str("password")),
        ]
        .join(":"),
        enc(f.str("obfs-param")),
        enc(f.str("protocol-param")),
        enc(f.str("name")),
    );
    format!("ssr://{}", enc(body))
}

/// mihomo reads a `type=httpupgrade` link back as HTTPUpgrade; its own configs spell that
/// `network: ws` with `ws-opts.v2ray-http-upgrade`.
fn share_network(f: &Fields<'_>) -> String {
    let network = f.str("network").to_ascii_lowercase();
    if network == "ws" && f.sub("ws-opts").flag("v2ray-http-upgrade") {
        return "httpupgrade".to_string();
    }
    network
}

fn ws_early_data_path(network: &str, opts: &Fields<'_>) -> String {
    let path = opts.str("path");
    let early = if network == "httpupgrade" {
        if opts.flag("v2ray-http-upgrade-fast-open") {
            "0".to_string()
        } else {
            String::new()
        }
    } else {
        opts.str("max-early-data")
    };
    if early.is_empty() || (network != "httpupgrade" && early == "0") {
        return path;
    }
    let path = path.as_str();
    let (base, query) = path.split_once('?').unwrap_or((path, ""));
    let Some(mut pairs) = query_pairs(query).collect::<Option<Vec<_>>>() else {
        return path.to_string();
    };
    pairs.retain(|(key, _)| key != "ed");
    pairs.push(("ed".to_string(), early));
    pairs.sort_by(|a, b| a.0.cmp(&b.0));
    format!("{base}?{}", write_pairs(pairs.iter().map(|(k, v)| (k, v))))
}

fn vmess(f: &Fields<'_>) -> String {
    let alter = f.str("alterId");
    if alter.is_empty() || alter == "0" {
        let mut query = v_share_query(f, PacketEncoding::of_vmess);
        let cipher = f.str("cipher");
        if !cipher.is_empty() && cipher != "auto" {
            set(&mut query, "encryption", &cipher);
        }
        return share_url(
            "vmess",
            Some(user_text(&f.str("uuid"), None)),
            &host_port(f),
            &query,
            &f.str("name"),
        );
    }
    let mut values: BTreeMap<&str, Value> = BTreeMap::new();
    for (key, value) in [
        ("v", "2".to_string()),
        ("ps", f.str("name")),
        ("add", f.str("server")),
        ("port", f.str("port")),
        ("id", f.str("uuid")),
        ("aid", alter),
        ("scy", f.str("cipher")),
        ("net", "tcp".to_string()),
        ("type", "none".to_string()),
        ("host", String::new()),
        ("path", String::new()),
        ("tls", String::new()),
    ] {
        values.insert(key, json!(value));
    }
    let network = share_network(f);
    match network.as_str() {
        "ws" | "httpupgrade" => {
            let opts = f.sub("ws-opts");
            values.insert("net", json!(network));
            values.insert("host", json!(opts.sub("headers").str("Host")));
            values.insert("path", json!(ws_early_data_path(&network, &opts)));
        }
        "http" => {
            let opts = f.sub("http-opts");
            values.insert("type", json!("http"));
            values.insert("host", json!(http_host(&opts)));
            values.insert("path", json!(opts.first("path")));
        }
        "h2" => {
            let opts = f.sub("h2-opts");
            values.insert("net", json!("h2"));
            values.insert("host", json!(opts.first("host")));
            values.insert("path", json!(opts.str("path")));
        }
        "grpc" => {
            values.insert("net", json!("grpc"));
            values.insert("path", json!(f.sub("grpc-opts").str("grpc-service-name")));
        }
        _ => {}
    }
    if f.flag("tls") {
        values.insert("tls", json!("tls"));
        values.insert("sni", json!(f.str("servername")));
        values.insert("alpn", json!(f.list("alpn").join(",")));
        values.insert("fp", json!(f.str("client-fingerprint")));
    }
    let data = serde_json::to_string(&values).unwrap_or_default();
    format!("vmess://{}", STANDARD.encode(data.as_bytes()))
}

fn vless(f: &Fields<'_>) -> String {
    let mut query = v_share_query(f, |packet_addr, xudp, encoding| {
        Some(PacketEncoding::of_vless(packet_addr, xudp, encoding))
    });
    set_if(&mut query, "flow", f.str("flow"));
    set_if(&mut query, "encryption", f.str("encryption"));
    share_url(
        "vless",
        Some(user_text(&f.str("uuid"), None)),
        &host_port(f),
        &query,
        &f.str("name"),
    )
}

fn v_share_query(f: &Fields<'_>, udp: fn(bool, bool, &str) -> Option<PacketEncoding>) -> Query {
    let mut query = Query::new();
    if f.flag("tls") {
        let reality = f.sub("reality-opts");
        let public_key = reality.str("public-key");
        if public_key.is_empty() {
            set(&mut query, "security", "tls");
        } else {
            set(&mut query, "security", "reality");
            set(&mut query, "pbk", &public_key);
            set_if(&mut query, "sid", reality.str("short-id"));
            set_if(
                &mut query,
                "support-x25519mlkem768",
                reality.str("support-x25519mlkem768"),
            );
        }
        set_if(&mut query, "fp", f.str("client-fingerprint"));
        set_if(&mut query, "alpn", f.list("alpn").join(","));
        set_if(&mut query, "pcs", f.str("fingerprint"));
    }
    set_if(&mut query, "sni", f.str("servername"));
    let (xudp, encoding) = (f.flag("xudp"), f.str("packet-encoding"));
    match udp(f.flag("packet-addr"), xudp, &encoding) {
        Some(PacketEncoding::PacketAddr) => set(&mut query, "packetEncoding", "packet"),
        Some(PacketEncoding::Xudp) if xudp || encoding == "xudp" => {}
        _ => set(&mut query, "packetEncoding", "none"),
    }
    let network = share_network(f);
    match network.as_str() {
        "" | "tcp" => {}
        "http" => {
            let opts = f.sub("http-opts");
            set(&mut query, "type", "tcp");
            set(&mut query, "headerType", "http");
            set_if(&mut query, "path", opts.first("path"));
            set_if(&mut query, "host", http_host(&opts));
            set_if(&mut query, "method", opts.str("method"));
        }
        "h2" => {
            let opts = f.sub("h2-opts");
            set(&mut query, "type", "http");
            set_if(&mut query, "path", opts.str("path"));
            set_if(&mut query, "host", opts.first("host"));
        }
        "ws" | "httpupgrade" => {
            let opts = f.sub("ws-opts");
            set(&mut query, "type", &network);
            set_if(&mut query, "path", opts.str("path"));
            set_if(&mut query, "host", opts.sub("headers").str("Host"));
            if network == "ws" {
                let early = opts.str("max-early-data");
                if !early.is_empty() && early != "0" {
                    set(&mut query, "ed", &early);
                }
                let header = opts.str("early-data-header-name");
                if !header.is_empty() && header != "Sec-WebSocket-Protocol" {
                    set(&mut query, "eh", &header);
                }
            } else if opts.flag("v2ray-http-upgrade-fast-open") {
                set(&mut query, "ed", "0");
            }
        }
        "grpc" => {
            set(&mut query, "type", "grpc");
            set_if(
                &mut query,
                "serviceName",
                f.sub("grpc-opts").str("grpc-service-name"),
            );
        }
        "xhttp" => {
            let opts = f.sub("xhttp-opts");
            set(&mut query, "type", "xhttp");
            set_if(&mut query, "path", opts.str("path"));
            set_if(&mut query, "host", opts.str("host"));
            set_if(&mut query, "mode", opts.str("mode"));
        }
        other => set(&mut query, "type", other),
    }
    query
}

fn trojan(f: &Fields<'_>) -> String {
    let network = share_network(f);
    // REALITY is not used over WebSocket.
    let reality = !matches!(network.as_str(), "ws" | "httpupgrade")
        && !f.sub("reality-opts").str("public-key").is_empty();
    if reality || f.sub("ss-opts").flag("enabled") {
        return String::new();
    }
    let mut query = Query::new();
    if f.flag("skip-cert-verify") {
        set(&mut query, "allowInsecure", "1");
    }
    set_if(&mut query, "sni", f.str("sni"));
    set_if(&mut query, "alpn", f.list("alpn").join(","));
    match network.as_str() {
        "ws" | "httpupgrade" => {
            let opts = f.sub("ws-opts");
            if !opts.sub("headers").str("Host").is_empty()
                || (network == "httpupgrade" && opts.flag("v2ray-http-upgrade-fast-open"))
            {
                return String::new();
            }
            set(&mut query, "type", &network);
            set_if(&mut query, "path", opts.str("path"));
        }
        "grpc" => {
            set(&mut query, "type", "grpc");
            set_if(
                &mut query,
                "serviceName",
                f.sub("grpc-opts").str("grpc-service-name"),
            );
        }
        _ => {}
    }
    set_if(&mut query, "fp", f.str("client-fingerprint"));
    set_if(&mut query, "pcs", f.str("fingerprint"));
    share_url(
        "trojan",
        Some(user_text(&f.str("password"), None)),
        &host_port(f),
        &query,
        &f.str("name"),
    )
}

fn hysteria(f: &Fields<'_>) -> String {
    let mut query = Query::new();
    set_if(&mut query, "peer", f.str("sni"));
    set_if(&mut query, "obfs", f.str("obfs"));
    set_if(&mut query, "alpn", f.list("alpn").join(","));
    set_if(&mut query, "auth", f.str("auth-str"));
    set_if(&mut query, "protocol", f.str("protocol"));
    set_if(&mut query, "up", f.str("up"));
    set_if(&mut query, "down", f.str("down"));
    if f.flag("skip-cert-verify") {
        set(&mut query, "insecure", "1");
    }
    share_url("hysteria", None, &host_port(f), &query, &f.str("name"))
}

fn hysteria2(f: &Fields<'_>) -> String {
    if f.sub("realm-opts").flag("enable") {
        return String::new();
    }
    let mut host = host_port(f);
    let ports = f.str("ports");
    if !ports.is_empty() {
        host = format!("{}:{ports}", bracketed(&f.str("server")));
    }
    let password = f.str("password");
    let user = (!password.is_empty()).then(|| user_text(&password, None));
    let mut query = Query::new();
    set_if(&mut query, "sni", f.str("sni"));
    set_if(&mut query, "obfs", f.str("obfs"));
    set_if(&mut query, "obfs-password", f.str("obfs-password"));
    if f.flag("skip-cert-verify") {
        set(&mut query, "insecure", "1");
    }
    set_if(&mut query, "alpn", f.list("alpn").join(","));
    set_if(&mut query, "pinSHA256", f.str("fingerprint"));
    set_if(&mut query, "up", f.str("up"));
    set_if(&mut query, "down", f.str("down"));
    share_url("hysteria2", user, &host, &query, &f.str("name"))
}

fn tuic(f: &Fields<'_>) -> String {
    let user = if f.str("uuid").is_empty() {
        user_text(&f.str("token"), None)
    } else {
        user_text(&f.str("uuid"), Some(&f.str("password")))
    };
    let mut query = Query::new();
    set_if(
        &mut query,
        "congestion_control",
        f.str("congestion-controller"),
    );
    set_if(&mut query, "alpn", f.list("alpn").join(","));
    set_if(&mut query, "sni", f.str("sni"));
    if f.flag("disable-sni") {
        set(&mut query, "disable_sni", "1");
    }
    set_if(&mut query, "udp_relay_mode", f.str("udp-relay-mode"));
    share_url("tuic", Some(user), &host_port(f), &query, &f.str("name"))
}

fn socks(f: &Fields<'_>, scheme: &str) -> String {
    let (username, password) = (f.str("username"), f.str("password"));
    let user = (!username.is_empty() || !password.is_empty())
        .then(|| user_text(&username, Some(&password)));
    share_url(scheme, user, &host_port(f), &Query::new(), &f.str("name"))
}

fn anytls(f: &Fields<'_>) -> String {
    let mut query = Query::new();
    set_if(&mut query, "sni", f.str("sni"));
    if f.flag("skip-cert-verify") {
        set(&mut query, "insecure", "1");
    }
    set_if(&mut query, "hpkp", f.str("fingerprint"));
    share_url(
        "anytls",
        Some(user_text(&f.str("password"), None)),
        &host_port(f),
        &query,
        &f.str("name"),
    )
}

fn naive(f: &Fields<'_>) -> String {
    let scheme = if f.flag("quic") {
        "naive+quic"
    } else {
        "naive+https"
    };
    let username = f.str("username");
    let user = (!username.is_empty()).then(|| user_text(&username, Some(&f.str("password"))));
    let lines: Vec<String> = f
        .map("headers")
        .into_iter()
        .flatten()
        .map(|(name, value)| format!("{name}: {}", scalar_text(value).unwrap_or_default()))
        .collect();
    let mut query = Query::new();
    set_if(&mut query, "extra-headers", lines.join("\r\n"));
    set_if(&mut query, "sni", f.str("sni"));
    let concurrency = f.str("insecure-concurrency");
    if concurrency.parse::<u32>().is_ok_and(|count| count > 1) {
        set(&mut query, "insecure-concurrency", &concurrency);
    }
    share_url(scheme, user, &host_port(f), &query, &f.str("name"))
}

fn mieru(f: &Fields<'_>) -> String {
    let mut port = f.str("port-range");
    if port.is_empty() {
        port = f.str("port");
    }
    let mut protocol = f.str("transport");
    if protocol.is_empty() {
        protocol = "TCP".to_string();
    }
    let mut query = Query::new();
    set(&mut query, "port", &port);
    set(&mut query, "protocol", &protocol);
    set_if(&mut query, "multiplexing", f.str("multiplexing"));
    set_if(&mut query, "handshake-mode", f.str("handshake-mode"));
    set_if(&mut query, "traffic-pattern", f.str("traffic-pattern"));
    let host = bracketed(&f.str("server"));
    let user = user_text(&f.str("username"), Some(&f.str("password")));
    share_url("mierus", Some(user), &host, &query, &f.str("name"))
}
