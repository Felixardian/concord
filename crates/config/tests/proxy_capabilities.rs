use concord_config::proxy::{ProxyKind, Transport};
use concord_config::{Capabilities, ProxyParse, parse_proxy};
use serde_json::json;

#[test]
fn an_unknown_network_is_tcp_and_an_unknown_plugin_drops_the_node() {
    let caps = Capabilities::full();
    let network =
        json!({"name":"v","type":"vless","server":"x","port":1,"uuid":"u","network":"unknown"});
    let result = parse_proxy(network.as_object().unwrap(), &caps).unwrap();
    assert!(
        matches!(result, ProxyParse::Ok(def) if matches!(&def.kind, ProxyKind::Vless(v) if matches!(v.transport, Transport::Tcp)))
    );
    let plugin = json!({"name":"s","type":"ss","server":"x","port":1,"cipher":"c","password":"p","plugin":"unknown"});
    let result = parse_proxy(plugin.as_object().unwrap(), &caps).unwrap();
    assert!(
        matches!(result, ProxyParse::Quarantined { reason, .. } if reason.contains("unknown shadowsocks plugin"))
    );
}
