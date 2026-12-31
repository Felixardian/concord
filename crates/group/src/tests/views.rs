use concord_config::group::GroupKind;

use super::*;
use crate::ProxyView;

const CONFIG: &str = "proxies:
  - {name: a, type: direct}
  - {name: b, type: direct}
proxy-providers:
  p:
    type: inline
    payload:
      - {name: n1, type: direct}
      - {name: ts, type: zerotier}
      - {name: a, type: direct}
proxy-groups:
  - {name: sel, type: select, proxies: [a, b], use: [p]}
  - {name: ut, type: url-test, proxies: [a, b], url: 'http://probe.test/generate_204', expected-status: '204', icon: bolt}
  - {name: lb, type: load-balance, proxies: [a], hidden: true}
  - {name: fb, type: fallback, proxies: [b], url: 'http://probe.test/generate_204'}
";

fn group(rig: &Rig, name: &str) -> crate::GroupView {
    match rig
        .out
        .views(&Excerpt::default(), None)
        .proxies
        .into_iter()
        .find(|(key, _)| key.as_ref() == name)
    {
        Some((_, ProxyView::Group(view))) => view,
        other => panic!("{name} is not a group view: {}", other.is_some()),
    }
}

#[tokio::test]
async fn the_group_list_puts_global_first_and_keeps_config_order() {
    let rig = Rig::new(CONFIG);
    let all: Vec<String> = rig
        .out
        .views(&Excerpt::default(), None)
        .all
        .iter()
        .map(|name| name.to_string())
        .collect();
    assert_eq!(all, ["GLOBAL", "sel", "ut", "lb", "fb"]);
}

#[tokio::test]
async fn proxies_list_builtins_nodes_provider_nodes_and_groups() {
    let rig = Rig::new(CONFIG);
    let views = rig.out.views(&Excerpt::default(), None);
    let keys: Vec<&str> = views
        .proxies
        .iter()
        .map(|(name, _)| name.as_ref())
        .collect();
    for expected in [
        "DIRECT", "REJECT", "a", "b", "n1", "ts", "GLOBAL", "sel", "ut", "lb", "fb",
    ] {
        assert!(keys.contains(&expected), "{expected} missing from {keys:?}");
    }
    let unavailable = views.proxies.iter().filter_map(|(name, view)| match view {
        ProxyView::Node(node) => Some((name.as_ref(), &*node.kind, node.unavailable.as_deref()?)),
        ProxyView::Group(_) => None,
    });
    assert_eq!(
        unavailable.collect::<Vec<_>>(),
        [(
            "ts",
            "ZeroTier",
            "proxy type 'zerotier' is not supported by this core"
        )]
    );
    assert_eq!(keys.iter().filter(|name| **name == "a").count(), 1);
}

#[tokio::test]
async fn the_profiles_own_wins_a_name_it_shares_with_a_provider_node() {
    let rig = Rig::new(CONFIG);
    let views = rig.out.views(&Excerpt::default(), None);
    let named = views.proxies.iter().filter(|(name, _)| &**name == "a");
    let providers = named.map(|(_, view)| match view {
        ProxyView::Node(node) => node.provider.as_deref(),
        ProxyView::Group(_) => panic!("a node"),
    });
    assert_eq!(providers.collect::<Vec<_>>(), [None]);
}

#[tokio::test]
async fn a_selector_view_lists_members_and_hides_the_default_test_url() {
    let rig = Rig::new(CONFIG);
    let view = group(&rig, "sel");
    assert_eq!(view.kind, GroupKind::Select);
    assert_eq!(view.now.as_deref(), Some("a"));
    let all: Vec<&str> = view
        .all
        .as_ref()
        .unwrap()
        .iter()
        .map(|name| name.as_ref())
        .collect();
    assert_eq!(all, ["a", "b", "n1", "ts", "a"]);
    assert_eq!(view.test_url, "");
    assert_eq!(view.expected_status, None);
    assert_eq!(view.empty_fallback.as_ref(), "COMPATIBLE");
}

#[tokio::test]
async fn url_test_and_fallback_views_carry_the_url_the_fixed_pick_and_the_icon() {
    let rig = Rig::new(CONFIG);
    rig.out.select("ut", "b").await.unwrap();
    let ut = group(&rig, "ut");
    assert_eq!(ut.kind, GroupKind::UrlTest);
    assert_eq!(ut.test_url, TEST_URL);
    assert_eq!(ut.expected_status.as_deref(), Some("204"));
    assert_eq!(ut.fixed.as_deref(), Some("b"));
    assert_eq!(ut.now.as_deref(), Some("b"));
    assert_eq!(ut.icon, "bolt");
    let fb = group(&rig, "fb");
    assert_eq!(fb.kind, GroupKind::Fallback);
    assert_eq!(fb.fixed.as_deref(), Some(""));
}

#[tokio::test]
async fn a_load_balancer_has_no_now_and_the_hidden_flag_follows_the_config() {
    let rig = Rig::new(CONFIG);
    let lb = group(&rig, "lb");
    assert_eq!(lb.now, None);
    assert!(lb.hidden);
    assert!(group(&rig, "GLOBAL").hidden);
    assert!(!group(&rig, "sel").hidden);
}

#[tokio::test]
async fn an_emptied_group_lists_its_fallback_and_one_of_unavailable_nodes_lists_them() {
    let rig = Rig::new(
        "proxy-providers:
  p:
    type: inline
    payload:
      - {name: ts, type: zerotier}
      - {name: ok, type: direct}
proxy-groups:
  - {name: none, type: select, use: [p], filter: zzz}
  - {name: gone, type: select, use: [p], filter: ts}
",
    );
    let none = group(&rig, "none");
    assert_eq!(
        none.all
            .as_ref()
            .unwrap()
            .iter()
            .map(|name| name.to_string())
            .collect::<Vec<_>>(),
        ["COMPATIBLE"]
    );
    let gone = group(&rig, "gone");
    let listed = gone.all.iter().flatten().map(|name| name.as_ref());
    assert_eq!(listed.collect::<Vec<_>>(), ["ts"]);
    assert_eq!(gone.now.as_deref(), Some("ts"));
}

#[tokio::test]
async fn node_states_skips_group_listings_and_matches_views_order() {
    let rig = Rig::new(
        "proxies:
  - {name: a, type: direct}
  - {name: b, type: direct}
proxy-providers:
  first:
    type: inline
    payload:
      - {name: shadow_live, type: zerotier}
      - {name: shadow_group, type: zerotier}
      - {name: p_clash, type: direct}
  second:
    type: inline
    payload:
      - {name: shadow_live, type: direct}
      - {name: p_clash, type: direct}
      - {name: second_only, type: direct}
proxy-groups:
  - {name: p_clash, type: select, proxies: [a]}
  - {name: shadow_group, type: select, proxies: [a]}
  - {name: inner, type: select, proxies: [a, b]}
  - {name: nested, type: select, proxies: [inner]}
  - {name: gone, type: select, use: [first], filter: shadow_live}
  - {name: nested_gone, type: select, proxies: [gone]}
  - {name: empty_g, type: select, use: [second], filter: zzz}
  - {name: lb, type: load-balance, proxies: [a, b]}
",
    );

    let expected = [
        "DIRECT",
        "REJECT",
        "REJECT-DROP",
        "COMPATIBLE",
        "PASS",
        "PASS-RULE",
        "a",
        "b",
        "shadow_live",
        "second_only",
        "p_clash",
        "shadow_group",
        "inner",
        "nested",
        "gone",
        "nested_gone",
        "empty_g",
        "lb",
        "GLOBAL",
    ];

    let _ = crate::group::take_listing_calls();
    let views = rig.out.views(&Excerpt::default(), None);
    assert!(crate::group::take_listing_calls() > 0);
    let view_names: Vec<&str> = views
        .proxies
        .iter()
        .map(|(name, _)| name.as_ref())
        .collect();
    assert_eq!(view_names, expected);

    let _ = crate::group::take_listing_calls();
    let states = rig.out.node_states(None);
    assert_eq!(crate::group::take_listing_calls(), 0);
    let state_names: Vec<&str> = states.iter().map(|state| state.name.as_ref()).collect();
    assert_eq!(state_names, expected);

    let udp_of = |name: &str| {
        states
            .iter()
            .find(|state| state.name.as_ref() == name)
            .map(|state| state.udp)
    };
    assert_eq!(udp_of("nested"), Some(true));
    assert_eq!(udp_of("empty_g"), Some(true));
    assert_eq!(udp_of("gone"), Some(true));
    assert_eq!(udp_of("nested_gone"), Some(true));

    let targeted = rig.out.node_states(Some(&[
        "b".to_string(),
        "unknown".to_string(),
        "b".to_string(),
        "nested".to_string(),
    ]));
    let targeted_names: Vec<&str> = targeted.iter().map(|state| state.name.as_ref()).collect();
    assert_eq!(targeted_names, ["b", "b", "nested"]);
}

#[tokio::test]
async fn node_states_preserves_stale_pin_revocation_and_url_test_cache_switch() {
    let rig = Rig::new(
        "proxies:
  - {name: a, type: direct}
  - {name: b, type: direct}
proxy-providers:
  first:
    type: inline
    payload:
      - {name: shadow_fb, type: zerotier}
proxy-groups:
  - {name: fb, type: fallback, proxies: [a, b], url: 'http://probe.test/generate_204'}
  - {name: shadow_fb, type: fallback, proxies: [a, b], url: 'http://probe.test/generate_204'}
  - {name: ut, type: url-test, proxies: [a, b], url: 'http://probe.test/generate_204', tolerance: 0}
",
    );

    rig.book.get("a").set_delay(80);
    rig.book.get("b").set_delay(120);
    rig.test("a").await;
    rig.test("b").await;
    let flow = Rig::flow("example.com");
    assert_eq!(rig.out.group("ut").unwrap().now(&flow), "a");

    rig.out.select("fb", "a").await.unwrap();
    rig.store.set("shadow_fb", "a");
    rig.book.get("a").fail.store(true, Ordering::SeqCst);
    rig.book.get("b").set_delay(10);
    rig.test("a").await;
    rig.test("b").await;
    let moves_before = rig.moved.count();

    let _ = crate::group::take_listing_calls();
    let _ = crate::group::take_url_test_scans();
    let states = rig.out.node_states(None);
    assert_eq!(crate::group::take_listing_calls(), 0);
    assert_eq!(crate::group::take_url_test_scans(), 1);
    assert!(
        states
            .iter()
            .any(|state| state.name.as_ref() == "shadow_fb")
    );
    assert_eq!(rig.store.get("fb"), None);
    assert_eq!(rig.store.get("shadow_fb"), None);
    assert_eq!(rig.moved.count(), moves_before + 2);
    assert_eq!(rig.out.group("fb").unwrap().now(&flow), "b");
    assert_eq!(rig.out.group("ut").unwrap().now(&flow), "b");
    assert_eq!(crate::group::take_url_test_scans(), 0);
}

#[tokio::test]
async fn a_provider_name_belongs_to_its_first_node_after_renaming() {
    let rig = Rig::new(
        "proxy-providers:
  p:
    type: inline
    override: {proxy-name: [{pattern: '^n-.+$', target: same}]}
    payload:
      - {name: n-a, type: zerotier}
      - {name: between, type: direct}
      - {name: n-b, type: direct}
      - {name: n-c, type: direct}
proxy-groups: [{name: g, type: select, use: [p]}]",
    );
    let names: Vec<_> = rig
        .out
        .views(&Excerpt::default(), None)
        .proxies
        .into_iter()
        .filter(|(name, _)| matches!(&**name, "same" | "between"))
        .map(|(name, _)| name.to_string())
        .collect();
    assert_eq!(names, ["same", "between"]);
    assert!(rig.out.node("same").unwrap().is_unavailable());
}

#[tokio::test]
async fn an_unavailable_node_of_the_profile_hides_a_provider_node_of_its_name() {
    let rig = Rig::new(
        "proxies:
  - {name: E, type: zerotier}
proxy-providers:
  p:
    type: inline
    payload:
      - {name: first, type: direct}
      - {name: E, type: direct}
proxy-groups: [{name: g, type: select, use: [p]}]",
    );
    let views = rig.out.views(&Excerpt::default(), None);
    let named = views.proxies.iter().find(|(name, _)| &**name == "E");
    let Some((_, ProxyView::Node(node))) = named else {
        panic!("E is not listed");
    };
    assert!(node.provider.is_none() && node.unavailable.is_some());
    rig.out.select("g", "E").await.unwrap();
    assert_eq!(group(&rig, "g").now.as_deref(), Some("E"));
}

const LISTED: &str = "mesh:
  tailscale: {enable: true}
proxies:
  - {name: a, type: ss, server: 127.0.0.1, port: 1, cipher: aes-128-gcm, password: p}
  - {name: b, type: socks5, server: 127.0.0.1, port: 1}
  - {name: d, type: direct}
  - {name: gone, type: zerotier}
proxy-providers:
  p:
    type: file
    path: p.yaml
    filter: 'n|a|ts'
    exclude-filter: 'none'
    override: {additional-prefix: ''}
    health-check: {enable: true, url: 'http://probe.test/p', interval: 300}
  q:
    type: file
    path: q.yaml
    exclude-type: http
    override: {additional-suffix: ' q'}
  missing:
    type: http
    url: http://nowhere.test/
    path: missing.yaml
    payload:
      - {name: spare, type: direct}
  broken: {type: file, path: broken.yaml}
  inline:
    type: inline
    payload:
      - {name: i1, type: trojan, server: example.com, port: 443, password: p}
      - {name: ut, type: direct}
      - {name: fb, type: zerotier}
      - {name: gone, type: direct}
  emptied: {type: file, path: p.yaml, override: {override-expr: ['.udp = true']}}
proxy-groups:
  - {name: sel, type: select, proxies: [a, REJECT-IMG, b, ut], use: [p, q]}
  - {name: named, type: select, proxies: [a, b], default-selected: b, url: 'http://probe.test/named'}
  - {name: ut, type: url-test, use: [p], expected-status: '204', icon: bolt}
  - {name: smart, type: smart, proxies: [a, b], url: 'http://probe.test/s'}
  - {name: fb, type: fallback, proxies: [b], use: [missing]}
  - {name: lb, type: load-balance, proxies: [a], hidden: true}
  - {name: lb none, type: load-balance, use: [broken]}
  - {name: every, type: select, include-all: true, exclude-type: 'Socks5|URLTest'}
  - {name: picked, type: select, include-all: true, filter: 'q`n'}
  - {name: empty, type: select, use: [p], filter: nothing}
  - {name: empty named, type: select, use: [p], filter: nothing, empty-fallback: REJECT}
  - {name: unusable, type: select, use: [p], filter: ts}
  - {name: refused, type: select, proxies: [gone]}
  - {name: nested, type: select, proxies: [unusable, sel, refused]}
  - {name: stale pick, type: select, proxies: [a, b], default-selected: b}
  - {name: stale default, type: select, proxies: [a, b], default-selected: no such}
  - {name: dropped pick, type: select, use: [p], default-selected: ts2}
  - {name: dropped default, type: select, proxies: [a, b], default-selected: gone}
";

const FILES: [(&str, &str); 3] = [
    (
        "p.yaml",
        "proxies:
  - {name: n1, type: vmess, server: example.com, port: 1, uuid: 6d2b0c0e-0000-4000-8000-000000000000, alterId: 0, cipher: auto}
  - {name: ts, type: zerotier}
  - {name: n1, type: direct}
  - {name: ts, type: direct}
  - {name: a, type: direct}
  - {name: none, type: direct}
  - {name: ts2, type: zerotier}
",
    ),
    (
        "q.yaml",
        "proxies:
  - {name: h, type: http, server: 127.0.0.1, port: 1}
  - {name: n2, type: anytls, server: example.com, port: 1, password: p}
",
    ),
    ("broken.yaml", "not a list of nodes"),
];

/// What an app shows while no core runs is what the core then shows.
#[tokio::test]
async fn a_profile_lists_the_same_without_a_core() {
    use concord_config::listing::{Listing, ListingOptions};

    let picks = [
        ("sel", "n2 q"),
        ("ut", "ts"),
        ("smart", "no such"),
        ("fb", "spare"),
        ("empty", "COMPATIBLE"),
        ("every", "lb"),
        ("stale pick", "no such"),
        ("dropped pick", "ts2"),
    ];
    let picks: std::collections::BTreeMap<_, _> = picks
        .map(|(group, node)| (group.to_owned(), node.to_owned()))
        .into();
    let profile = profile(LISTED);
    let options = ListingOptions {
        capabilities: &Capabilities::full(),
        default_url: &Default::default(),
        picks: &picks,
    };
    let content = |def: &concord_config::provider::ProxyProviderDef| {
        let path = def.raw.get("path")?.as_str()?;
        let (_, text) = FILES.iter().find(|(name, _)| *name == path)?;
        Some(text.as_bytes().to_vec())
    };
    let listing = Listing::of(&profile, &options, content).unwrap();

    let rig = Rig::real(&profile, &FILES);
    rig.out.restore_selections(picks.clone());
    for (def, listed) in profile.proxy_providers.iter().zip(&listing.providers) {
        let provider = rig.out.provider(&def.name).unwrap();
        let _ = provider.initial().await;
        assert_eq!(listed.count, provider.count(), "{}", def.name);
        let is_inline = !provider.is_external();
        let loaded = provider.updated_at().is_some() && !is_inline;
        assert_eq!(listed.loaded, loaded, "{}", def.name);
    }
    let mut views = rig.out.views(&Excerpt::default(), None);
    for (_, view) in &mut views.proxies {
        if let ProxyView::Group(group) = view
            && group.kind != GroupKind::Select
        {
            group.now = None;
        }
    }
    let now = |name: &str| match &listing.views.proxies.iter().find(|(n, _)| **n == *name) {
        Some((_, ProxyView::Group(group))) => group.now.clone().unwrap(),
        other => panic!("{name}: {other:?}"),
    };
    assert_eq!(now("sel"), "n2 q");
    assert_eq!(now("stale pick"), "b");
    assert_eq!(now("stale default"), "a");
    assert_eq!(now("dropped pick"), "ts2");
    assert_eq!(now("dropped default"), "a");
    assert_eq!(listing.views.all, views.all);
    for (listed, shown) in listing.views.proxies.iter().zip(&views.proxies) {
        assert_eq!(listed, shown);
    }
    assert_eq!(listing.views.proxies.len(), views.proxies.len());
    let mut names = listing.views.proxies.iter().map(|(name, _)| &**name);
    assert!(names.any(|name| name == "gone"));
}

/// One of every kind a `proxies` entry can be.
const KINDS: [&str; 26] = [
    "direct",
    "reject",
    "dns",
    "rematch, target-rematch-name: next",
    "easytier, network-name: n, peers: ['tcp://192.0.2.1:11010']",
    "ss, cipher: aes-128-gcm, password: p",
    "vmess, uuid: 6d2b0c0e-0000-4000-8000-000000000000, alterId: 0, cipher: auto",
    "vless, uuid: 6d2b0c0e-0000-4000-8000-000000000000",
    "trojan, password: p",
    "hysteria2, password: p",
    "tuic, uuid: 6d2b0c0e-0000-4000-8000-000000000000, password: p",
    "anytls, password: p",
    "socks5",
    "gost-relay",
    "http",
    "wireguard, ip: 192.0.2.2, private-key: AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=, \
     public-key: AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
    "masque, ip: 192.0.2.2, private-key: MHcCAQEEIJvmSoIhlrpkMecfzJjNhndlGOby9WBa2s4c\
     ecKmKmQsoAoGCCqGSM49AwEHoUQDQgAE9cwRjWpdJrR7Yt54W562b0Xf6WChF+2ZzEMPWpw95IfTftqP\
     Mtxeu1KhbxEZjfOAQ86vYcZlG5WqgbsKHUYSTA==, \
     public-key: MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE9cwRjWpdJrR7Yt54W562b0Xf6WCh\
     F+2ZzEMPWpw95IfTftqPMtxeu1KhbxEZjfOAQ86vYcZlG5WqgbsKHUYSTA==",
    "openvpn, username: u, password: p, ca: \"-----BEGIN CERTIFICATE-----\\nMIIBTTCB9KADAgECAhQSlddpZU0dwRUfgaDkHxDG5Z9f3zAKBggqhkjOPQQDAjAM\\nMQowCAYDVQQDDAF0MCAXDTI2MTIyNzAwMzExOFoYDzIxMjYxMjAzMDAzMTE4WjAM\\nMQowCAYDVQQDDAF0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEXbVaL42QEYlk\\nyIpHxpra7xO3dbaRaX3TiARuwKQtlhEPqZSbXHC6r7MXQn12xRkArl8Ck3e51/d7\\npiSHM3/cjKMyMDAwHQYDVR0OBBYEFO6JVMyj1eCuB39FZekl5LeGpgcBMA8GA1Ud\\nEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIgYjl5xQ930XL9MqXCBLfbrr2L\\nig8MgkSQ7bm4dSBTELQCIQCJkfIddqgMj/6yQCyUeR8x/+r7l6c0eb90uX2be9jp\\nlg==\\n-----END CERTIFICATE-----\"",
    "hysteria, auth-str: p, up: 10, down: 10",
    "ssr, cipher: aes-128-ctr, password: p, obfs: plain, protocol: origin",
    "snell, psk: secret, version: 4",
    "mieru, transport: TCP, username: u, password: p",
    "ssh, username: u, password: p",
    "shadowquic, username: u, password: p",
    "naive, username: u, password: p",
    "trusttunnel, username: u, password: p",
];

#[tokio::test]
async fn every_kind_lists_its_dialer_the_same_without_a_core() {
    use concord_config::listing::{Listing, ListingOptions};

    let mut yaml = "proxy-providers:
  p:
    type: inline
    override: {dialer-proxy: over}
    payload:
      - {name: overridden, type: socks5, server: 127.0.0.1, port: 1, dialer-proxy: via}
proxies:
  - {name: via, type: socks5, server: 127.0.0.1, port: 1}
  - {name: over, type: socks5, server: 127.0.0.1, port: 1}
"
    .to_owned();
    for (index, kind) in KINDS.iter().enumerate() {
        yaml += &format!(
            "  - {{name: k{index}, type: {kind}, server: 127.0.0.1, port: 1, dialer-proxy: via}}\n"
        );
    }
    let profile = profile(&yaml);
    let options = ListingOptions {
        capabilities: &Capabilities::full(),
        default_url: &Default::default(),
        picks: &Default::default(),
    };
    let listing = Listing::of(&profile, &options, |_| None).unwrap();
    let rig = Rig::real(&profile, &[]);
    let _ = rig.out.provider("p").unwrap().initial().await;
    let running = rig.out.views(&Excerpt::default(), None);
    let dialers = |views: &concord_config::listing::ProxyViews| -> std::collections::BTreeMap<String, Option<String>> {
        let nodes = views.proxies.iter().filter_map(|(name, view)| match view {
            ProxyView::Node(node) => Some((name, node)),
            ProxyView::Group(_) => None,
        });
        nodes
            .map(|(name, node)| {
                (
                    name.to_string(),
                    node.dialer_proxy.as_deref().map(str::to_owned),
                )
            })
            .collect()
    };
    let listed = dialers(&listing.views);
    assert_eq!(listed, dialers(&running));
    assert_eq!(listed["via"], None);
    assert_eq!(listed["overridden"].as_deref(), Some("over"));
    for (index, kind) in KINDS.iter().enumerate() {
        let name = format!("k{index}");
        assert_eq!(
            listed[&name].as_deref(),
            (index >= 5).then_some("via"),
            "{kind}"
        );
        let def = profile.proxies.iter().find(|def| def.name == name).unwrap();
        assert_eq!(def.uses_dialer(), index >= 4, "{kind}");
    }
}
