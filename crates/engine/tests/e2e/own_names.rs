use super::*;

/// Whether anything reaches `site` while `flow` runs.
async fn untouched(site: &TcpListener, flow: impl Future<Output = bool>) -> bool {
    let refused = flow.await;
    let reached = timeout(Duration::from_millis(300), site.accept()).await;
    refused && reached.is_err()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_provider_node_stands_for_what_the_profile_names() {
    let echo = tcp_echo().await;
    let site = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let refused_site = site.local_addr().unwrap();
    let (front, by_front) = upstream_socks().await;
    let (exit, by_exit) = upstream_socks().await;
    let rig = Rig::new();
    rig.apply(&format!(
        "proxies:
  - {{name: front, type: socks5, server: 127.0.0.1, port: {front}}}
  - {{name: exit, type: socks5, server: 127.0.0.1, port: {exit}, dialer-proxy: G}}
  - {{name: cut, type: socks5, server: 127.0.0.1, port: {exit}, dialer-proxy: REJECT}}
proxy-providers:
  sub:
    type: inline
    payload:
      - {{name: REJECT, type: direct}}
      - {{name: front, type: direct}}
      - {{name: exit, type: direct}}
      - {{name: cut, type: direct}}
      - {{name: G, type: direct}}
proxy-groups:
  - {{name: G, type: select, proxies: [front]}}
  - {{name: holds, type: select, use: [sub]}}
rules:
  - DST-PORT,{},exit
  - SRC-IP-CIDR,127.0.0.1/32,REJECT
",
        echo.port()
    ))
    .await
    .unwrap();
    rig.engine.start_listeners().await;

    let mut stream = socks_connect(rig.mixed, echo).await.unwrap();
    round_trip(&mut stream).await;
    assert_eq!(*lock(&by_front), vec![format!("127.0.0.1:{exit}")]);
    assert_eq!(*lock(&by_exit), vec![echo.to_string()]);
    assert!(untouched(&site, refused(rig.mixed, refused_site)).await);

    for name in ["front", "exit", "cut"] {
        assert_eq!(rig.kind(name), "Socks5", "{name}");
    }
    assert_eq!(rig.kind("REJECT"), "Reject");
    assert_eq!(rig.selected("G").as_deref(), Some("front"));
    rig.engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dialer_of_reject_is_never_a_provider_node() {
    let (exit, by_exit) = upstream_socks().await;
    let site = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = site.local_addr().unwrap();
    let rig = Rig::new();
    rig.apply(&format!(
        "proxies:
  - {{name: cut, type: socks5, server: 127.0.0.1, port: {exit}, dialer-proxy: REJECT}}
proxy-providers:
  sub: {{type: inline, payload: [{{name: REJECT, type: direct}}]}}
proxy-groups:
  - {{name: holds, type: select, use: [sub]}}
rules:
  - MATCH,cut
"
    ))
    .await
    .unwrap();
    rig.engine.start_listeners().await;
    assert!(untouched(&site, refused(rig.mixed, addr)).await);
    assert_eq!(*lock(&by_exit), Vec::<String>::new());
    rig.engine.shutdown().await;
}

/// `H` holds nothing this core runs, so it refuses, and a standalone node its filter would take
/// leaves that as it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_standalone_node_does_not_open_a_group_that_refuses() {
    let (exit, by_exit) = upstream_socks().await;
    let site = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = site.local_addr().unwrap();
    let rig = Rig::new();
    rig.apply(&format!(
        "proxies:
  - {{name: set aside, type: zerotier}}
  - {{name: 'G → E', type: socks5, server: 127.0.0.1, port: {exit}, standalone: true}}
proxy-groups:
  - {{name: H, type: select, proxies: [set aside], include-all-proxies: true, filter: →}}
rules:
  - MATCH,H
"
    ))
    .await
    .unwrap();
    rig.engine.start_listeners().await;
    assert!(untouched(&site, refused(rig.mixed, addr)).await);
    assert_eq!(*lock(&by_exit), Vec::<String>::new());
    rig.engine.shutdown().await;
}
