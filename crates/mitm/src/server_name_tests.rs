//! Connections matched by the server name in their ClientHello.

use std::time::Duration;

use concord_common::intercept::{FlowName, InterceptFlow, Offer};
use concord_common::sync::lock;
use concord_common::{Address, BoxStream, InboundKind};
use concord_test_support::eventually;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

use crate::engine_tests::{api_or_echo, declined, hello, offer_watched, waiting_after};
use crate::testing::{
    Client, Diagnostics, Rig, TestServer, decrypting, flow, flow_of, offer_on, rig_for,
    rig_without_ca, start_server,
};

async fn rig(section: serde_json::Value) -> (TestServer, Rig) {
    let server = start_server(true, &["http/1.1"], api_or_echo()).await;
    let rig = rig_for(&server, None);
    let errors = rig.config(section).await;
    assert!(errors.is_empty(), "{errors:?}");
    (server, rig)
}

fn sniffed(dialed: &str, name: &str) -> InterceptFlow {
    let mut flow = flow(dialed, 443);
    flow.name.sniff(name);
    flow
}

/// How long the engine keeps a connection whose client sends nothing.
async fn held(rig: &Rig, flow: InterceptFlow) -> Duration {
    tokio::time::pause();
    let started = Instant::now();
    let (mut near, offer) = offer_on(rig.mitm.interceptor(), flow);
    let (mut stream, silent) = match offer.await.unwrap() {
        Offer::Silent { stream } => (stream, true),
        Offer::Declined { stream, head, .. } if head.is_empty() => (stream, false),
        _ => panic!("taken or read"),
    };
    let held = started.elapsed();
    tokio::time::resume();
    assert_eq!(
        silent,
        !held.is_zero(),
        "only a wait can find a client silent"
    );
    stream.write_all(b"220 ready\r\n").await.unwrap();
    let mut greeting = [0u8; 11];
    near.read_exact(&mut greeting).await.unwrap();
    assert_eq!(&greeting, b"220 ready\r\n");
    held
}

#[tokio::test]
async fn an_alias_is_decrypted_as_the_listed_server_its_client_asks_for() {
    let section = |verified_as: &str| {
        json!({
            "enable": true,
            "hostname": ["example.test"],
            "skip-server-cert-verify-hostname": [verified_as],
        })
    };
    let (_server, by_server_name) = rig(section("example.test")).await;
    let alias = flow("alias.test", 443);
    let mut client = Client::tls_flow(&by_server_name, alias, "example.test", &["http/1.1"])
        .await
        .unwrap();
    assert_eq!(client.get("/p").await.text(), "example.test|/p||");
    let dialed = lock(&by_server_name.dialer.flows)[0].0.name.clone();
    let expected = FlowName::Sniffed {
        name: "example.test".into(),
        dialed: Some("alias.test".into()),
    };
    assert_eq!(dialed, expected);

    let (_server, by_alias) = rig(section("alias.test")).await;
    let wire = hello("example.test", &["http/1.1"]);
    let relayed = declined(&by_alias, flow("alias.test", 443), &wire).await;
    assert_eq!(relayed, wire, "the certificate was checked for the alias");
}

#[tokio::test]
async fn a_server_name_split_over_two_segments_is_read_whole() {
    let (_server, rig) = rig(decrypting(json!({}))).await;
    let wire = hello("example.test", &["http/1.1"]);
    let (first, rest) = wire.split_at(20);
    let (mut near, mut waits, _offer) = offer_watched(&rig, flow("alias.test", 443));
    near.write_all(first).await.unwrap();
    waiting_after(&mut waits, first.len()).await;
    assert!(rig.dialer.dialed().is_empty());
    near.write_all(rest).await.unwrap();
    assert!(eventually(|| rig.dialer.dialed() == [("example.test".to_string(), 443)]).await);
}

#[tokio::test]
async fn an_alias_with_no_listed_server_name_is_relayed_as_it_came() {
    let (_server, rig) = rig(decrypting(json!({}))).await;
    let protocols: Vec<String> = (0..400).map(|n| format!("protocol-{n}")).collect();
    let mut protocols: Vec<&str> = protocols.iter().map(String::as_str).collect();
    protocols.push("http/1.1");
    let long = hello("other.test", &protocols);
    assert!(long.len() > 4096);
    let wires = [
        hello("other.test", &["http/1.1"]),
        long,
        hello("203.0.113.9", &["http/1.1"]),
        b"SSH-2.0-OpenSSH_9.9\r\n".to_vec(),
        b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n".to_vec(),
        vec![0x16, 3, 1, 0, 4, 9, 9, 9, 9],
    ];
    for wire in wires {
        let relayed = declined(&rig, flow("alias.test", 443), &wire).await;
        assert_eq!(relayed, wire);
    }
    assert!(rig.dialer.dialed().is_empty());
}

#[tokio::test]
async fn a_name_left_out_is_not_decrypted_whichever_of_the_two_it_is() {
    let hostname = ["-alias.test", "-skip.example.test", "*example.test"];
    let (_server, rig) = rig(decrypting(json!({"hostname": hostname}))).await;
    let (listed, left_out) = ("example.test", "skip.example.test");
    for (flow, server_name) in [
        (flow("alias.test", 443), listed),
        (sniffed("alias.test", listed), listed),
        (flow("other.test", 443), left_out),
        (sniffed("other.test", left_out), left_out),
        (flow(listed, 443), left_out),
    ] {
        let name = flow.name.clone();
        let wire = hello(server_name, &["http/1.1"]);
        assert_eq!(declined(&rig, flow, &wire).await, wire, "{name:?}");
    }
    assert!(rig.dialer.dialed().is_empty());
    let other = sniffed("other.test", listed);
    Client::tls_flow(&rig, other, listed, &["http/1.1"])
        .await
        .unwrap();
}

#[tokio::test]
async fn a_silent_client_is_handed_back_after_300_ms_and_its_server_may_speak_first() {
    let (_server, rig) = rig(decrypting(json!({}))).await;
    let cap = Duration::from_millis(300);
    for name in ["alias.test", "example.test"] {
        let held = held(&rig, flow(name, 443)).await;
        assert!(
            held >= cap && held <= cap + Duration::from_millis(5),
            "{name}: {held:?}"
        );
    }
}

/// The client's end and the engine's of a connection to `dialed` that was found silent.
async fn found_silent(rig: &Rig, dialed: &str) -> (tokio::io::DuplexStream, BoxStream) {
    let (near, offer) = offer_on(rig.mitm.interceptor(), flow(dialed, 443));
    match offer.await.unwrap() {
        Offer::Silent { stream } => (near, stream),
        _ => panic!("{dialed} was not found silent"),
    }
}

#[tokio::test]
async fn a_silent_client_offered_again_with_its_first_bytes_is_judged_by_its_hello() {
    let (_server, rig) = rig(decrypting(json!({}))).await;
    let interceptor = rig.mitm.interceptor();
    for (dialed, split) in [
        ("example.test", false),
        ("example.test", true),
        ("alias.test", false),
        ("alias.test", true),
    ] {
        let before = rig.dialer.dialed().len();
        let (mut near, stream) = found_silent(&rig, dialed).await;
        let wire = hello("example.test", &["http/1.1"]);
        let (first, rest) = wire.split_at(if split { 20 } else { wire.len() });
        near.write_all(rest).await.unwrap();
        let _offer = tokio::spawn({
            let (interceptor, first) = (interceptor.clone(), first.to_vec());
            async move { interceptor.offer(&flow(dialed, 443), stream, first).await }
        });
        let mut answer = [0u8; 1];
        tokio::time::timeout(Duration::from_secs(10), near.read_exact(&mut answer))
            .await
            .expect("no handshake answered")
            .unwrap();
        assert_eq!(answer, [0x16], "{dialed}, split: {split}");
        assert_eq!(rig.dialer.dialed().len(), before + 1);
    }

    let (_near, stream) = found_silent(&rig, "alias.test").await;
    let wire = hello("other.test", &["http/1.1"]);
    let alias = flow("alias.test", 443);
    let Offer::Declined { head, .. } = interceptor.offer(&alias, stream, wire.clone()).await else {
        panic!("an unlisted name was taken");
    };
    assert_eq!(head, wire);
}

#[tokio::test]
async fn a_server_that_speaks_first_is_logged_once_for_its_host() {
    let said = Diagnostics::installed();
    let (_server, rig) = rig(decrypting(json!({}))).await;
    for _ in 0..2 {
        rig.mitm
            .interceptor()
            .server_spoke_first(&flow("greets.test", 443));
    }
    let line = "greets.test is not decrypted: its server spoke before its client";
    assert_eq!(said.text().matches(line).count(), 1);
}

#[tokio::test]
async fn a_connection_no_server_name_could_list_is_not_held() {
    let (server, rig) = rig(decrypting(json!({}))).await;
    assert_eq!(held(&rig, flow("alias.test", 8443)).await, Duration::ZERO);
    for section in [
        decrypting(json!({"hostname": ["example.test:8443"]})),
        decrypting(json!({"hostname": ["-alias.test", "example.test"]})),
        decrypting(json!({"decrypt-tls": false})),
    ] {
        rig.config(section.clone()).await;
        let held = held(&rig, flow("alias.test", 443)).await;
        assert_eq!(held, Duration::ZERO, "{section}");
    }
    let without_ca = rig_without_ca(&server, None);
    without_ca.config(decrypting(json!({}))).await;
    let held = held(&without_ca, flow("alias.test", 443)).await;
    assert_eq!(held, Duration::ZERO, "no CA to decrypt with");
}

#[tokio::test]
async fn only_a_listed_name_with_an_unlisted_server_name_is_logged_as_such() {
    let said = Diagnostics::installed();
    let hostname = ["sn1.test", "sn2.test", "sn4.test"];
    let (_server, rig) = rig(decrypting(json!({"hostname": hostname}))).await;
    for (flow, server_name) in [
        (flow("sn1.test", 443), "sn1-other.test"),
        (sniffed("sn2.test", "sn2-other.test"), "sn2-other.test"),
        (flow("sn3.test", 443), "sn3-other.test"),
        (sniffed("sn3.test", "sn3-other.test"), "sn3-other.test"),
    ] {
        let wire = hello(server_name, &["http/1.1"]);
        assert_eq!(declined(&rig, flow, &wire).await, wire);
    }
    let alias = flow("sn4-alias.test", 443);
    Client::tls_flow(&rig, alias, "sn4.test", &["http/1.1"])
        .await
        .unwrap();
    let said = said.text();
    for name in ["sn1", "sn2"] {
        let line = format!(
            "{name}.test is not decrypted: the server name its client sent is not listed: {name}-other.test"
        );
        assert_eq!(said.matches(&line).count(), 1, "{line}");
    }
    assert!(!said.contains("sn3"));
    assert!(said.contains("sn4-alias.test is listed as sn4.test"));
}

#[tokio::test]
async fn quic_is_dropped_by_either_name_unless_one_is_left_out() {
    let hostname = ["-alias.test", "-203.0.113.9", "example.test"];
    let section = |block: bool| decrypting(json!({"hostname": hostname, "auto-quic-block": block}));
    let (_server, rig) = rig(section(true)).await;
    let quic = rig.mitm.interceptor();
    let by_address = flow_of(InboundKind::Tun, Address::new("203.0.113.9", 443));
    let mut address_sniffed = by_address.clone();
    address_sniffed.name.sniff("example.test");
    for (flow, reads, drops) in [
        (flow("other.test", 443), true, false),
        (sniffed("other.test", "example.test"), false, true),
        (sniffed("other.test", "unlisted.test"), false, false),
        (flow("alias.test", 443), false, false),
        (sniffed("alias.test", "example.test"), false, false),
        (by_address, true, false),
        (address_sniffed, false, true),
        (flow("other.test", 8443), false, false),
    ] {
        let decided = (quic.reads_quic_name(&flow), quic.drop_quic(&flow));
        assert_eq!(decided, (reads, drops), "{:?}:{}", flow.name, flow.port);
    }
    rig.config(section(false)).await;
    assert!(!quic.reads_quic_name(&flow("other.test", 443)));
}
