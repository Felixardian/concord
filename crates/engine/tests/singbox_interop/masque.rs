use std::net::Ipv6Addr;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::net::TcpListener;
use tokio::time::Instant;

use super::*;

const VERSIONS: [(&str, u8); 3] = [("h3", 3), ("h2", 2), ("h1", 1)];
/// Nodes with a wrong password.
const REFUSED: [(&str, u8); 3] = [("h3-refused", 3), ("h2-refused", 2), ("h1-refused", 1)];
/// Longer than the 30 s after which a QUIC client gives up on a server that was killed.
const SETTLES: Duration = Duration::from_secs(40);
const ADDRESS: [&str; 2] = ["172.19.0.1/24", "fd19::1/112"];

/// Echo servers on the loopback, by the addresses the tunnel's server takes for itself.
struct Echoes {
    tcp: [SocketAddr; 2],
    udp: [SocketAddr; 2],
}

impl Echoes {
    async fn start() -> Self {
        let tcp6 = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).await.unwrap();
        let udp6 = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).await.unwrap();
        let ports6 = [tcp6.local_addr(), udp6.local_addr()].map(|addr| addr.unwrap().port());
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = tcp6.accept().await {
                tokio::spawn(async move {
                    let (mut read, mut write) = stream.split();
                    let _ = tokio::io::copy(&mut read, &mut write).await;
                });
            }
        });
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_536];
            while let Ok((len, peer)) = udp6.recv_from(&mut buf).await {
                let _ = udp6.send_to(&buf[..len], peer).await;
            }
        });
        let own = ADDRESS.map(|prefix| prefix.split_once('/').unwrap().0.parse().unwrap());
        let inside = |v4: SocketAddr, port6: u16| {
            [
                SocketAddr::new(own[0], v4.port()),
                SocketAddr::new(own[1], port6),
            ]
        };
        Echoes {
            tcp: inside(tcp_echo().await, ports6[0]),
            udp: inside(udp_echo().await, ports6[1]),
        }
    }

    async fn through(&self, name: &str, socks: u16, failures: &mut Vec<String>) {
        for target in self.tcp {
            if let Err(err) = settles(async || socks_tcp(socks, target).await.map(drop)).await {
                failures.push(format!("{name} tcp {target}: {err}"));
            }
        }
        for target in self.udp {
            if let Err(err) = settles(async || socks_udp(socks, target).await).await {
                failures.push(format!("{name} udp {target}: {err}"));
            }
        }
    }

    async fn refused(&self, socks: &BTreeMap<&str, u16>, failures: &mut Vec<String>) {
        for (name, _) in REFUSED {
            if let Ok(Ok(_)) = timeout(PATIENCE, socks_tcp(socks[name], self.tcp[0])).await {
                failures.push(format!("{name} got through"));
            }
        }
    }
}

async fn settles(attempt: impl AsyncFn() -> std::io::Result<()>) -> std::io::Result<()> {
    let until = Instant::now() + SETTLES;
    loop {
        let err = match timeout(PATIENCE, attempt()).await {
            Ok(Ok(())) => return Ok(()),
            Ok(Err(err)) => err,
            Err(_) => std::io::ErrorKind::TimedOut.into(),
        };
        if Instant::now() > until {
            return Err(err);
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

fn ports() -> BTreeMap<&'static str, u16> {
    let names = VERSIONS.into_iter().chain(REFUSED);
    let names = names.map(|(name, _)| (name, port_to_bind_later()));
    names.collect()
}

fn version(name: &str) -> u8 {
    let mut all = VERSIONS.into_iter().chain(REFUSED);
    all.find(|(of, _)| *of == name).unwrap().1
}

fn password(name: &str) -> &'static str {
    let refused = REFUSED.iter().any(|(of, _)| *of == name);
    if refused { "wrong" } else { "pw" }
}

fn concord_nodes(server: u16, socks: &BTreeMap<&str, u16>) -> String {
    let mut config = format!("mixed-port: {}\nproxies:\n", port_to_bind_later());
    for name in socks.keys() {
        let _ = writeln!(
            config,
            "  - {{name: {name}, type: masque, protocol: connect-ip, server: 127.0.0.1, \
             port: {server}, username: alice, password: {}, sni: localhost, \
             skip-cert-verify: true, network: h{}, udp: true}}",
            password(name),
            version(name)
        );
    }
    config.push_str("listeners:\n");
    for (name, port) in socks {
        let _ = writeln!(
            config,
            "  - {{name: in-{name}, type: mixed, listen: 127.0.0.1, port: {port}, proxy: {name}}}"
        );
    }
    config.push_str("rules:\n  - MATCH,DIRECT\n");
    config
}

fn concord_listener(port: u16) -> String {
    let [v4, v6] = ADDRESS;
    format!(
        "mixed-port: {}\nlisteners:\n  - {{name: masque, type: masque, listen: 127.0.0.1, \
         port: {port}, users: [{{username: alice, password: pw}}], certificate: server.crt, \
         private-key: server.key, address: ['{v4}', '{v6}']}}\nrules:\n  - MATCH,DIRECT\n",
        port_to_bind_later()
    )
}

fn sing_box_server(home: &Path, port: u16) -> Value {
    json!({
        "log": {"level": "info"},
        "endpoints": [{
            "type": "masque-server", "tag": "masque", "listen": "127.0.0.1", "listen_port": port,
            "users": [{"username": "alice", "password": "pw"}],
            "tls": {
                "enabled": true,
                "certificate_path": home.join("server.crt"),
                "key_path": home.join("server.key"),
            },
            "address": ADDRESS,
        }],
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {"final": "direct"},
    })
}

fn sing_box_clients(server: u16, socks: &BTreeMap<&str, u16>) -> Value {
    let (mut endpoints, mut inbounds, mut rules) = (Vec::new(), Vec::new(), Vec::new());
    for (name, port) in socks {
        endpoints.push(json!({
            "type": "masque-client", "tag": name, "server": "127.0.0.1", "server_port": server,
            "username": "alice", "password": password(name),
            "version": version(name),
            "disable_version_fallback": true,
            "tls": {"enabled": true, "server_name": "localhost", "insecure": true},
        }));
        let inbound = format!("in-{name}");
        inbounds.push(json!({
            "type": "mixed", "tag": inbound, "listen": "127.0.0.1", "listen_port": port,
        }));
        rules.push(json!({"inbound": [inbound], "outbound": name}));
    }
    json!({
        "log": {"level": "info"},
        "endpoints": endpoints,
        "inbounds": inbounds,
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {"rules": rules, "final": "direct"},
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs CONCORD_SINGBOX"]
async fn masque_nodes_reach_a_sing_box_server_and_come_back_after_it_restarts() {
    let binary = concord_test_support::peer("CONCORD_SINGBOX");
    let (home, peer_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    write_certificates(home.path());
    let (server, socks, echoes) = (port_to_bind_later(), ports(), Echoes::start().await);
    let config = sing_box_server(home.path(), server);
    let mut singbox = run_singbox(&binary, peer_dir.path(), &config);
    wait_listening(&mut singbox, &[server]).await;
    let engine = run_concord(home.path(), &concord_nodes(server, &socks)).await;
    assert_eq!(engine.faults(), []);

    let mut failures = Vec::new();
    for (name, _) in VERSIONS {
        echoes.through(name, socks[name], &mut failures).await;
    }
    echoes.refused(&socks, &mut failures).await;
    let first = singbox.log();
    drop(singbox);
    let mut singbox = run_singbox(&binary, peer_dir.path(), &config);
    wait_listening(&mut singbox, &[server]).await;
    for (name, _) in VERSIONS {
        let again = format!("{name} again");
        echoes.through(&again, socks[name], &mut failures).await;
    }
    engine.shutdown().await;
    let second = singbox.log();
    assert!(failures.is_empty(), "{failures:#?}\n{first}\n{second}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs CONCORD_SINGBOX"]
async fn sing_box_clients_reach_a_masque_listener_and_come_back_after_it_restarts() {
    let binary = concord_test_support::peer("CONCORD_SINGBOX");
    let (home, peer_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    write_certificates(home.path());
    let (server, socks, echoes) = (port_to_bind_later(), ports(), Echoes::start().await);
    let config = concord_listener(server);
    let engine = run_concord(home.path(), &config).await;
    assert_eq!(engine.faults(), []);
    let clients = sing_box_clients(server, &socks);
    let mut singbox = run_singbox(&binary, peer_dir.path(), &clients);
    let listening: Vec<u16> = socks.values().copied().collect();
    wait_listening(&mut singbox, &listening).await;

    let mut failures = Vec::new();
    for (name, _) in VERSIONS {
        echoes.through(name, socks[name], &mut failures).await;
    }
    echoes.refused(&socks, &mut failures).await;
    let held = timeout(PATIENCE, socks_connect(socks["h2"], echoes.tcp[0])).await;
    let records = engine.connections();
    let by_alice = |inbound: &concord_common::InboundInfo| {
        &*inbound.name == "masque" && inbound.user.as_deref() == Some("alice")
    };
    if !records.iter().any(|record| by_alice(&record.meta.inbound)) {
        failures.push("no connection came in under the user's name".to_owned());
    }
    drop(held);
    engine.shutdown().await;
    let engine = run_concord(home.path(), &config).await;
    for (name, _) in VERSIONS {
        let again = format!("{name} again");
        echoes.through(&again, socks[name], &mut failures).await;
    }
    engine.shutdown().await;
    assert!(failures.is_empty(), "{failures:#?}\n{}", singbox.log());
}

/// Stands before `server` for TCP. What comes over UDP, where HTTP/3 would be, goes to the socket.
async fn front(server: u16) -> (u16, std::net::UdpSocket) {
    let port = port_to_bind_later();
    let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = tcp.accept().await {
            tokio::spawn(async move {
                let server = TcpStream::connect((Ipv4Addr::LOCALHOST, server)).await;
                tokio::io::copy_bidirectional(&mut client, &mut server.unwrap()).await
            });
        }
    });
    let udp = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).unwrap();
    udp.set_nonblocking(true).unwrap();
    (port, udp)
}

/// An HTTP/3 server whose SETTINGS allow no extended CONNECT. Counts the connections made to it.
fn without_extended_connect(udp: std::net::UdpSocket) -> Arc<AtomicUsize> {
    let made = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let key = rustls_pki_types::PrivateKeyDer::try_from(made.signing_key.serialize_der()).unwrap();
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![made.cert.der().clone()], key)
    .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let tls = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(quinn::ServerConfig::with_crypto(Arc::new(tls))),
        udp,
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();
    let connections = Arc::new(AtomicUsize::new(0));
    let count = connections.clone();
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let count = count.clone();
            tokio::spawn(async move {
                let conn = incoming.await.unwrap();
                count.fetch_add(1, Ordering::Relaxed);
                let mut control = conn.open_uni().await.unwrap();
                control.write_all(&[0x00, 0x04, 0x00]).await.unwrap();
                conn.closed().await;
            });
        }
    });
    connections
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs CONCORD_SINGBOX"]
async fn a_masque_node_goes_over_http2_where_http3_does_not_reach_the_server() {
    let binary = concord_test_support::peer("CONCORD_SINGBOX");
    let (home, peer_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    write_certificates(home.path());
    let server = port_to_bind_later();
    let mut config = sing_box_server(home.path(), server);
    config["endpoints"][0]["version"] = json!([2]);
    let mut singbox = run_singbox(&binary, peer_dir.path(), &config);
    wait_listening(&mut singbox, &[server]).await;
    let echoes = Echoes::start().await;

    let (dropping, silent) = front(server).await;
    let (refusing, udp) = front(server).await;
    let connections = without_extended_connect(udp);
    let [through_dropping, through_refusing] = [(); 2].map(|()| port_to_bind_later());
    let mut nodes = format!("mixed-port: {}\nproxies:\n", port_to_bind_later());
    let mut listeners = "listeners:\n".to_owned();
    for (server, socks) in [(dropping, through_dropping), (refusing, through_refusing)] {
        let _ = writeln!(
            nodes,
            "  - {{name: n{server}, type: masque, protocol: connect-ip, server: 127.0.0.1, \
             port: {server}, username: alice, password: pw, sni: localhost, \
             skip-cert-verify: true, udp: true}}"
        );
        let _ = writeln!(
            listeners,
            "  - {{name: in{server}, type: mixed, listen: 127.0.0.1, port: {socks}, \
             proxy: n{server}}}"
        );
    }
    let config = format!("{nodes}{listeners}rules:\n  - MATCH,DIRECT\n");
    let engine = run_concord(home.path(), &config).await;
    assert_eq!(engine.faults(), []);

    let attempt = async |socks: u16| {
        let start = Instant::now();
        let through = timeout(PATIENCE, socks_tcp(socks, echoes.tcp[0])).await;
        (matches!(through, Ok(Ok(_))), start.elapsed())
    };
    let gives_up = Duration::from_secs(5);
    let start = Instant::now();
    let mut attempts = Vec::new();
    while !attempts.last().is_some_and(|(through, _)| *through) {
        assert!(start.elapsed() < SETTLES, "{attempts:?}\n{}", singbox.log());
        attempts.push(attempt(through_dropping).await);
    }
    println!("while UDP is dropped, each attempt and how long it took: {attempts:?}");
    let first = start.elapsed();
    assert!(first >= gives_up, "HTTP/3 was given {first:?}");
    assert!(silent.recv(&mut [0; 2048]).is_ok(), "HTTP/3 was not tried");
    let (through, first) = attempt(through_refusing).await;
    assert!(through && first < gives_up, "{first:?}\n{}", singbox.log());
    assert_eq!(connections.load(Ordering::Relaxed), 1);
    engine.shutdown().await;
}
