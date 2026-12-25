//! What an app's VPN extension cannot carry out is emptied with a warning, and only there.

use concord_config::Platform::{Android, Ios, Linux, Macos, Ohos, Windows};
use concord_config::listener::ListenerKind;
use concord_config::{Capabilities, Level, LoadOptions, Platform, Profile, load_str};

const EVERY_SETTING: &str = "\
interface-name: en7
routing-mark: 1
redir-port: 7001
tproxy-port: 7002
mixed-port: 7003
dns: {enable: true, listen: '127.0.0.1:7004', listen-routing-mark: 2, nameserver: ['8.8.8.8#en7']}
mesh: {tailscale: {enable: true, interface-name: en7, routing-mark: 3}}
proxies:
  - {name: a, type: direct, interface-name: en7, routing-mark: 4}
  - {name: b, type: socks5, server: 127.0.0.1, port: 1080, interface-name: en7}
proxy-providers:
  p:
    type: inline
    override: {interface-name: en7, routing-mark: 5}
    payload:
      - {name: c, type: direct}
listeners:
  - {name: redirected, type: redir, port: 7005}
  - {name: transparent, type: tproxy, port: 7006}
  - {name: marked, type: mixed, port: 7007, routing-mark: 6}
rules:
  - MATCH,a
";

fn loaded(text: &str, platform: Platform) -> Profile {
    let options = LoadOptions {
        capabilities: Capabilities {
            platform,
            ..Capabilities::default()
        },
        ..LoadOptions::default()
    };
    load_str(text, &options).unwrap()
}

/// Every setting as the profile holds it: the interface names, the marks, the ports, the listeners.
fn held(profile: &Profile) -> (Vec<&str>, Vec<u32>, [u16; 3], Vec<&str>) {
    let (general, mesh) = (&profile.general, profile.mesh.tailscale.as_ref().unwrap());
    let mut interfaces = vec![
        general.interface_name.as_str(),
        mesh.interface_name.as_str(),
    ];
    let mut marks = vec![
        general.routing_mark,
        mesh.routing_mark,
        profile.dns.listen_routing_mark,
    ];
    for node in &profile.proxies {
        interfaces.push(&node.common.interface_name);
        marks.push(node.common.routing_mark);
    }
    let listeners = &profile.inbounds.listeners;
    marks.extend(listeners.iter().map(|listener| listener.routing_mark));
    (
        interfaces,
        marks,
        [
            general.listen.redir_port,
            general.listen.tproxy_port,
            general.listen.mixed_port,
        ],
        listeners.iter().map(|l| l.name.as_str()).collect(),
    )
}

fn warned(profile: &Profile) -> Vec<(&'static str, String, String)> {
    let mut warned: Vec<_> = profile
        .warnings()
        .iter()
        .filter(|warning| warning.level() == Level::Warning)
        .map(|w| {
            (
                w.code(),
                w.path().to_owned(),
                w.key().unwrap_or_default().to_owned(),
            )
        })
        .collect();
    warned.sort();
    warned
}

fn expected(entries: &[(&'static str, &str, &str)]) -> Vec<(&'static str, String, String)> {
    let mut entries: Vec<_> = entries
        .iter()
        .map(|(code, path, key)| (*code, path.to_string(), key.to_string()))
        .collect();
    entries.sort();
    entries
}

const MARKS_AND_PORTS: &[(&str, &str, &str)] = &[
    ("not_applied", "routing-mark", "routing-mark"),
    ("not_applied", "redir-port", "redir-port"),
    ("not_applied", "tproxy-port", "tproxy-port"),
    (
        "not_applied",
        "dns.listen-routing-mark",
        "dns.listen-routing-mark",
    ),
    (
        "not_applied",
        "mesh.tailscale.routing-mark",
        "mesh.tailscale.routing-mark",
    ),
    ("proxy_option", "proxies[0]", "routing-mark"),
    ("proxy_option", "proxy-providers.p[0]", "routing-mark"),
    ("listener_skipped", "listeners[0]", ""),
    ("listener_skipped", "listeners[1]", ""),
    ("listener_option", "listeners[2]", "routing-mark"),
];

const INTERFACES: &[(&str, &str, &str)] = &[
    ("not_applied", "interface-name", "interface-name"),
    (
        "not_applied",
        "mesh.tailscale.interface-name",
        "mesh.tailscale.interface-name",
    ),
    ("proxy_option", "proxies[0]", "interface-name"),
    ("proxy_option", "proxies[1]", "interface-name"),
    ("proxy_option", "proxy-providers.p[0]", "interface-name"),
];

#[test]
fn a_desktop_or_android_host_keeps_every_setting_without_a_warning() {
    for platform in [Linux, Macos, Windows, Android] {
        let profile = loaded(EVERY_SETTING, platform);
        let (interfaces, marks, ports, listeners) = held(&profile);
        assert_eq!(interfaces, ["en7"; 4], "{platform:?}");
        assert_eq!(marks, [1, 3, 2, 4, 0, 0, 0, 6], "{platform:?}");
        assert_eq!(ports, [7001, 7002, 7003], "{platform:?}");
        assert_eq!(listeners, ["redirected", "transparent", "marked"]);
        assert_eq!(profile.warnings(), [], "{platform:?}");
    }
}

#[test]
fn an_ios_extension_keeps_only_the_interface_names() {
    let profile = loaded(EVERY_SETTING, Ios);
    let (interfaces, marks, ports, listeners) = held(&profile);
    assert_eq!(interfaces, ["en7"; 4]);
    assert_eq!(marks, [0; 6]);
    assert_eq!(ports, [0, 0, 7003]);
    assert_eq!(listeners, ["marked"]);
    assert_eq!(warned(&profile), expected(MARKS_AND_PORTS));
}

#[test]
fn a_harmonyos_extension_keeps_none_of_them_and_the_rest_applies() {
    let profile = loaded(EVERY_SETTING, Ohos);
    let (interfaces, marks, ports, listeners) = held(&profile);
    assert_eq!(interfaces, [""; 4]);
    assert_eq!(marks, [0; 6]);
    assert_eq!(ports, [0, 0, 7003]);
    assert_eq!(listeners, ["marked"]);
    assert!(matches!(
        profile.inbounds.listeners[0].kind,
        ListenerKind::Mixed(_)
    ));
    assert_eq!(profile.dns.listen, "127.0.0.1:7004");
    assert_eq!(profile.proxies.len(), 2);
    assert_eq!(profile.proxy_providers.len(), 1);
    assert_eq!(
        warned(&profile),
        expected(&[MARKS_AND_PORTS, INTERFACES].concat())
    );
}

#[test]
fn a_setting_left_empty_or_zero_is_not_reported() {
    let text = "\
interface-name: ''
routing-mark: 0
redir-port: 0
tproxy-port: 0
dns: {listen-routing-mark: 0}
proxies:
  - {name: a, type: direct, interface-name: '', routing-mark: 0}
listeners:
  - {name: in, type: mixed, port: 7000, routing-mark: 0}
";
    for platform in [Ios, Ohos] {
        assert_eq!(loaded(text, platform).warnings(), [], "{platform:?}");
    }
}

/// A host groups the warnings that share a code, a key and the text after the node's name.
#[test]
fn nodes_with_the_same_setting_are_reported_in_the_same_words() {
    let profile = loaded(
        "proxies:\n  - {name: a, type: direct, interface-name: en0}\n  \
         - {name: b, type: direct, interface-name: wlan0}\n",
        Ohos,
    );
    let said: Vec<_> = profile
        .warnings()
        .iter()
        .map(|warning| {
            let name = &warning.subject().unwrap().name;
            let text = warning.message().strip_prefix(&format!("{name}: "));
            (warning.key().unwrap().to_owned(), text.unwrap().to_owned())
        })
        .collect();
    let words = "interface-name is ignored: this core does not bind to an interface on HarmonyOS, \
                 so connections leave through the system's default network";
    assert_eq!(said, vec![("interface-name".into(), words.into()); 2]);
}
