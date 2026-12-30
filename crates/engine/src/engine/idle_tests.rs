use std::net::SocketAddr;

use concord_common::TunnelMode;
use concord_common::mesh::TAILSCALE;
use concord_group::{DelayTarget, DelayTest, Node};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::mesh_tests::until;
use super::tests::{quiet_config, running, running_as, setup_request, socks};
use super::*;

/// An engine that serves Hysteria 2 on the port returned.
async fn hysteria2() -> (Arc<Engine>, u16, tempfile::TempDir) {
    let port = concord_test_support::port_to_bind_later();
    let (engine, _, home) = running(&format!(
        "listeners:\n  - {{name: hy, type: hysteria2, listen: 127.0.0.1, port: {port}, \
         users: {{u: pw}}}}\nrules:\n  - MATCH,DIRECT\n"
    ))
    .await;
    (engine, port, home)
}

fn node(name: &str, port: u16) -> String {
    format!(
        "  - {{name: {name}, type: hysteria2, server: 127.0.0.1, port: {port}, password: pw, \
         sni: localhost, skip-cert-verify: true}}\n"
    )
}

fn is_open(outbounds: &Outbounds, name: &str) -> bool {
    let Some(Node::Leaf(leaf)) = outbounds.node(name) else {
        panic!("{name} is no node");
    };
    leaf.outbound().idle().unwrap().hold().is_some()
}

async fn exchange(client: &mut TcpStream) {
    client.write_all(b"ping").await.unwrap();
    let mut echoed = [0; 4];
    client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"ping");
}

async fn carried(port: u16, target: SocketAddr) -> TcpStream {
    let (mut client, _) = socks(port, 1, target).await;
    exchange(&mut client).await;
    client
}

async fn tested(outbounds: &Arc<Outbounds>, target: SocketAddr, name: &str) {
    let url = concord_common::TestUrl::new(&format!("http://{target}/")).unwrap();
    let outbounds = Some(outbounds.clone());
    let test = DelayTest::new(outbounds, url, Default::default(), Duration::from_secs(5));
    let tested = test.run(&DelayTarget::Named, name).await;
    assert!(tested.value > 0, "{name}");
}

pub(super) async fn web() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut request = [0; 1024];
                while !matches!(stream.read(&mut request).await, Ok(0) | Err(_)) {
                    let reply = b"HTTP/1.1 204 No Content\r\n\r\n";
                    if stream.write_all(reply).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_switched_away_from_closes_after_its_flows_and_is_dialed_again_when_taken_back() {
    let (server, hy, _served) = hysteria2().await;
    let target = concord_test_support::tcp_echo().await;
    let (engine, port, _home) = running(&format!(
        "proxies:\n{}{}proxy-groups:\n  - {{name: G, type: select, proxies: [a, b]}}\n\
         rules:\n  - MATCH,G\n",
        node("a", hy),
        node("b", hy)
    ))
    .await;
    let outbounds = engine.outbounds().unwrap();
    let mut flow = carried(port, target).await;
    engine.select("G", "b").await.unwrap();
    drop(carried(port, target).await);
    exchange(&mut flow).await;
    assert!(is_open(&outbounds, "a"), "closed under a flow");
    drop(flow);
    until("the node left stayed open", || !is_open(&outbounds, "a")).await;
    assert!(is_open(&outbounds, "b"), "the node in use closed");
    engine.select("G", "a").await.unwrap();
    until("the node left stayed open", || !is_open(&outbounds, "b")).await;
    drop(carried(port, target).await);
    assert!(is_open(&outbounds, "a"));
    engine.shutdown().await;
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_config_a_reload_retires_lets_go_of_its_own_nodes_only() {
    let (server, hy, _served) = hysteria2().await;
    let target = concord_test_support::tcp_echo().await;
    let config = format!("proxies:\n{}rules:\n  - MATCH,a\n", node("a", hy));
    let (engine, port, home) = running(&config).await;
    let old = engine.outbounds().unwrap();
    let mut flow = carried(port, target).await;
    std::fs::write(
        home.path().join("config.yaml"),
        format!("mixed-port: {port}\n{config}"),
    )
    .unwrap();
    engine.host_setup(setup_request()).await.unwrap();
    let new = engine.outbounds().unwrap();
    assert!(!Arc::ptr_eq(&old, &new));
    drop(carried(port, target).await);
    exchange(&mut flow).await;
    drop(flow);
    until("the retired node stayed open", || !is_open(&old, "a")).await;
    assert!(is_open(&new, "a"), "the new config's node was let go of");
    engine.shutdown().await;
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_mode_moves_what_is_kept_but_not_what_the_mesh_is_carried_by() {
    let (server, hy, _served) = hysteria2().await;
    let web = web().await;
    let engine = Engine::with_mesh(quiet_config(), Arc::new(mesh_tests::Tailnet::default()));
    let (engine, _, _home) = running_as(
        engine,
        &format!(
            "proxies:\n{}{}{}{}  - {{name: {TAILSCALE}, type: socks5, server: 127.0.0.1, port: 1, \
             dialer-proxy: hop}}\nproxy-groups:\n  - {{name: GLOBAL, type: select, \
             proxies: [chosen]}}\nrules:\n  - MATCH,ruled\n",
            node("ruled", hy),
            node("chosen", hy),
            node("hop", hy),
            node("unused", hy)
        ),
    )
    .await;
    let outbounds = engine.outbounds().unwrap();
    for (mode, kept, let_go) in [
        (TunnelMode::Rule, Some("ruled"), "chosen"),
        (TunnelMode::Global, Some("chosen"), "ruled"),
        (TunnelMode::Direct, None, "chosen"),
    ] {
        let patch = GeneralPatch {
            mode: Some(mode),
            ..GeneralPatch::default()
        };
        engine.update(patch.into()).await.unwrap();
        outbounds.reset_sessions();
        for name in ["hop", "ruled", "chosen", "unused"] {
            tested(&outbounds, web, name).await;
        }
        until("a node nothing refers to stayed open", || {
            !is_open(&outbounds, "unused") && !is_open(&outbounds, let_go)
        })
        .await;
        assert!(is_open(&outbounds, "hop"), "{mode:?}");
        assert!(
            kept.is_none_or(|name| is_open(&outbounds, name)),
            "{mode:?}"
        );
    }
    engine.shutdown().await;
    server.shutdown().await;
}
