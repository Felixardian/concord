use serde_json::{Value, json};

use super::{error, load, one, skipped};
use crate::congestion::{BbrProfile, Congestion};
use crate::listener::{ClientAuth, ListenerKind, Networks};

fn naive(extra: Value) -> Value {
    let mut map = json!({
        "name": "in", "type": "naive", "port": 443,
        "users": [{"username": "alice", "password": "secret"}],
        "certificate": "c", "private-key": "k",
    });
    let (map_mut, extra) = (map.as_object_mut().unwrap(), extra.as_object().unwrap());
    for (key, value) in extra {
        map_mut.insert(key.clone(), value.clone());
    }
    map
}

#[test]
fn a_naive_listener_reads_its_users_and_tls() {
    for network in [json!([]), json!(["tcp"]), json!(["TCP"])] {
        let extra = json!({"network": network, "client-auth-cert": "ca", "ech-key": "e"});
        let ListenerKind::Naive(server) = one(naive(extra)).kind else {
            panic!("naive")
        };
        assert_eq!(server.users, [("alice".to_owned(), "secret".to_owned())]);
        let tls = server.tls.unwrap();
        assert_eq!(tls.tls.client_auth, ClientAuth::RequireAndVerify);
        assert_eq!(tls.ech_key, "e");
        assert!(server.networks.tcp && !server.networks.udp);
    }
}

#[test]
fn a_naive_listener_names_its_networks_and_congestion() {
    let extra = json!({"network": ["UDP", "tcp"], "congestion-controller": "bbr", "cwnd": 64,
        "bbr-profile": "aggressive"});
    let ListenerKind::Naive(server) = one(naive(extra)).kind else {
        panic!("naive")
    };
    let both = Networks {
        tcp: true,
        udp: true,
    };
    assert_eq!(server.networks, both);
    assert_eq!((server.congestion, server.cwnd), (Congestion::Bbr, 64));
    assert_eq!(server.bbr_profile, BbrProfile::Aggressive);

    let (defs, report) = load(json!([naive(json!({"congestion-controller": "vegas"}))]));
    assert_eq!(defs.listeners.len(), 1);
    assert!(
        format!("{report:?}").contains("congestion-controller"),
        "{report:?}"
    );
}

#[test]
fn a_naive_listener_without_a_certificate_warns_unless_only_this_machine_reaches_it() {
    for (listen, warned) in [
        ("127.0.0.1", false),
        ("::1", false),
        ("::ffff:127.0.0.1", false),
        ("", true),
        ("::", true),
        ("192.0.2.1", true),
    ] {
        let extra = json!({"certificate": "", "private-key": "", "listen": listen});
        let (defs, report) = load(json!([naive(extra)]));
        let ListenerKind::Naive(server) = &defs.listeners[0].kind else {
            panic!("naive")
        };
        assert_eq!(server.tls, None);
        let told = report
            .read(crate::Platform::TARGET)
            .iter()
            .any(|w| w.code() == "listener_option" && w.message().contains("unencrypted"));
        assert_eq!(told, warned, "{listen:?}");
    }
    let secure = load(json!([naive(json!({}))])).1;
    assert!(secure.read(crate::Platform::TARGET).is_empty());
}

#[test]
fn a_naive_listener_refuses_what_mihomo_refuses() {
    let named = |name: &str| json!({"users": [{"username": name, "password": "p"}]});
    for (extra, reason) in [
        (json!({"users": []}), "at least one user"),
        (named(""), "nonempty"),
        (named("a:b"), "colon"),
        (json!({"certificate": ""}), "set together"),
        (json!({"private-key": ""}), "set together"),
        (
            json!({"certificate": "", "private-key": "", "network": ["tcp", "udp"]}),
            "QUIC requires a certificate",
        ),
        (
            json!({"certificate": "", "private-key": "", "ech-key": "e"}),
            "ech-key requires certificate",
        ),
        (
            json!({"certificate": "", "private-key": "", "client-auth-cert": "ca"}),
            "client-auth requires certificate",
        ),
        (json!({"client-auth-type": "none"}), "client-auth-type"),
        (json!({"client-auth-type": "Request"}), "client-auth-type"),
        (
            json!({"client-auth-type": "verify-if-given"}),
            "client-auth-cert is required",
        ),
        (
            json!({"client-auth-type": "require-and-verify"}),
            "client-auth-cert is required",
        ),
        (json!({"network": ["quic"]}), "unsupported network"),
        (json!({"network": ["udp"], "ech-key": "e"}), "ech-key"),
    ] {
        let message = skipped(naive(extra.clone()));
        assert!(message.contains(reason), "{extra}: {message}");
    }
}

#[test]
fn duplicate_or_missing_naive_users_reject_the_profile() {
    let user = json!({"username": "alice", "password": "p"});
    let twice = naive(json!({"users": [user, user]}));
    assert!(error(json!([twice])).contains("duplicate username"));
    let unset = json!([{"name": "in", "type": "naive"}]);
    assert!(error(unset).contains("users"));
    let no_password = naive(json!({"users": [{"username": "alice"}]}));
    assert!(error(json!([no_password])).contains("password"));
}
