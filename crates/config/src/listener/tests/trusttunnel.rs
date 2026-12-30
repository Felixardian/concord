use serde_json::{Value, json};

use super::{error, load, one, skipped};
use crate::congestion::{BbrProfile, Congestion};
use crate::listener::{ClientAuth, ListenerKind, Networks, ServerTls, TcpTls, TrustTunnelServer};

fn listener(extra: Value) -> Value {
    let mut map = json!({
        "name": "tt-in",
        "type": "trusttunnel",
        "port": 443,
        "users": [{"username": "alice", "password": "secret"}],
        "certificate": "cert",
        "private-key": "key",
    });
    if let (Some(dst), Some(src)) = (map.as_object_mut(), extra.as_object()) {
        for (key, value) in src {
            dst.insert(key.clone(), value.clone());
        }
    }
    map
}

fn read(extra: Value) -> TrustTunnelServer {
    match one(listener(extra)).kind {
        ListenerKind::TrustTunnel(server) => server,
        other => panic!("expected trusttunnel, got {other:?}"),
    }
}

#[test]
fn the_defaults_and_every_option_are_read() {
    let mut expected = TrustTunnelServer {
        users: [("alice".to_owned(), "secret".to_owned())].into(),
        tls: TcpTls {
            tls: ServerTls {
                certificate: "cert".into(),
                private_key: "key".into(),
                client_auth: ClientAuth::None,
                client_auth_cert: String::new(),
            },
            ech_key: String::new(),
        },
        networks: Networks {
            tcp: true,
            udp: false,
        },
        congestion: Congestion::default(),
        cwnd: 0,
        bbr_profile: BbrProfile::default(),
    };
    assert_eq!(read(json!({})), expected);

    expected.tls.tls.client_auth = ClientAuth::RequireAndVerify;
    expected.tls.tls.client_auth_cert = "ca".into();
    expected.networks.udp = true;
    expected.congestion = Congestion::Bbr;
    expected.cwnd = 64;
    expected.bbr_profile = BbrProfile::Aggressive;
    let every = read(json!({
        "client-auth-cert": "ca",
        "network": ["TCP", "udp4"],
        "congestion-controller": "bbr",
        "cwnd": 64,
        "bbr-profile": "aggressive",
    }));
    assert_eq!(every, expected);

    assert_eq!(read(json!({"ech-key": "ech"})).tls.ech_key, "ech");
    assert!(read(json!({"users": null})).users.is_empty());
}

#[test]
fn the_network_names_choose_the_ports() {
    for (named, tcp, udp) in [
        (json!([]), true, false),
        (json!(["udp"]), false, true),
        (json!(["quic", "Udp"]), false, true),
        (json!(["tcp", "udp"]), true, true),
    ] {
        let read = read(json!({"network": named}));
        assert_eq!(read.networks, Networks { tcp, udp }, "{named}");
    }
}

#[test]
fn a_listener_that_could_not_serve_stays_closed() {
    for (extra, reason) in [
        (json!({"certificate": ""}), "without certificates"),
        (json!({"private-key": ""}), "without certificates"),
        (json!({"network": ["quic"]}), "neither tcp nor udp"),
        (
            json!({"network": ["tcp", "udp"], "ech-key": "ech"}),
            "ech-key",
        ),
    ] {
        let said = skipped(listener(extra));
        assert!(said.contains(reason), "{said}");
    }
    assert!(error(json!([listener(json!({"users": [{"username": "a"}]}))])).contains("password"));
}

#[test]
fn a_username_basic_cannot_carry_is_left_out_with_a_note() {
    let users = json!([
        {"username": "a:b", "password": "c"},
        {"username": "alice", "password": "old"},
        {"username": "alice", "password": "new"},
    ]);
    let (defs, report) = load(json!([listener(json!({"users": users}))]));
    let Some(ListenerKind::TrustTunnel(server)) = defs.listeners.first().map(|def| &def.kind)
    else {
        panic!("expected trusttunnel");
    };
    assert_eq!(server.users.len(), 1);
    assert_eq!(server.users["alice"], "new");
    let notes = report.read(crate::Platform::TARGET);
    assert!(
        notes.iter().any(|note| note.message().contains("a:b")),
        "{notes:?}"
    );
}
