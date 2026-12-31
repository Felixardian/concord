#![allow(
    clippy::disallowed_methods,
    reason = "the node and the origins behind it are outside the core"
)]

//! Clients of port 443 that say nothing at first, while MITM decrypts.

use std::sync::Mutex;
use std::time::Duration;

use concord_common::sync::lock;
use concord_common::{
    Address, ConnRecord, CoreEvent, Decryption, EventSink, FlowHandler as _, FlowMeta, InboundInfo,
    InboundKind, Network, Undecrypted,
};
use concord_test_support::eventually;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, copy_bidirectional, duplex};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{sleep, timeout};
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use super::tests::{quiet_config, running_as, setup_request};
use super::*;

const PATIENCE: Duration = Duration::from_secs(10);
const LISTED: &str = "listed.test";
const ALIAS: &str = "alias.test";
const ADDRESS: &str = "192.0.2.1";
const GREETING: &[u8] = b"SSH-2.0-origin\r\n";

#[derive(Default)]
struct Opened(
    Mutex<Vec<(String, bool, String)>>,
    Mutex<Vec<Arc<ConnRecord>>>,
);

impl EventSink for Opened {
    fn enabled(&self) -> bool {
        true
    }

    fn publish(&self, event: CoreEvent) {
        if let CoreEvent::Request(record) = event {
            let mitm = record.is_decrypted();
            let by = format!("{} {}", record.rule_payload, record.chains[0]);
            let meta = &record.meta;
            let named = if meta.host.is_empty() {
                &meta.sniff_host
            } else {
                &meta.host
            };
            lock(&self.0).push((named.to_string(), mitm, by));
            lock(&self.1).push(record);
        }
    }
}

struct Rig {
    engine: Arc<Engine>,
    opened: Arc<Opened>,
    dialed: Arc<Mutex<Vec<String>>>,
    /// The targets a client has sent anything to.
    heard: Arc<Mutex<Vec<String>>>,
    client: Arc<ClientConfig>,
    _home: tempfile::TempDir,
}

/// A TLS origin that says `ok` once a client has shaken hands with it.
async fn tls_origin() -> u16 {
    let certified = rcgen::generate_simple_self_signed(vec!["origin.test".to_string()]).unwrap();
    let key = PrivateKeyDer::try_from(certified.signing_key.serialize_der()).unwrap();
    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![certified.cert.der().clone()], key)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let mut stream = acceptor.accept(stream).await.ok()?;
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(stream.read_u8().await.ok()?);
                }
                let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
                stream.write_all(answer).await.ok()?;
                stream.read_u8().await.ok()
            });
        }
    });
    port
}

/// A SOCKS5 node that notes each target, greets the clients of `ssh.test` itself, takes those of
/// `silent.test` nowhere and any other to `origin`.
async fn node(origin: u16, heard: Arc<Mutex<Vec<String>>>) -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let dialed = Arc::new(Mutex::new(Vec::new()));
    let log = dialed.clone();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let (log, heard) = (log.clone(), heard.clone());
            tokio::spawn(async move {
                let mut greeting = [0; 3];
                client.read_exact(&mut greeting).await.ok()?;
                client.write_all(&[5, 0]).await.ok()?;
                let mut head = [0; 5];
                client.read_exact(&mut head).await.ok()?;
                let named = head[3] == 3;
                let mut name = vec![0; if named { usize::from(head[4]) + 2 } else { 5 }];
                client.read_exact(&mut name).await.ok()?;
                name.truncate(name.len() - 2);
                let name = if named {
                    String::from_utf8(name).ok()?
                } else {
                    std::net::Ipv4Addr::new(head[4], name[0], name[1], name[2]).to_string()
                };
                let reply = [5, 0, 0, 1, 0, 0, 0, 0, 0, 0];
                client.write_all(&reply).await.ok()?;
                lock(&log).push(name.clone());
                match name.as_str() {
                    "ssh.test" => client.write_all(GREETING).await.ok()?,
                    "silent.test" => {}
                    _ => {
                        let first = client.read_u8().await.ok()?;
                        lock(&heard).push(name);
                        let mut origin = TcpStream::connect(("127.0.0.1", origin)).await.ok()?;
                        origin.write_u8(first).await.ok()?;
                        copy_bidirectional(&mut client, &mut origin).await.ok()?;
                        return Some(());
                    }
                }
                copy_bidirectional(&mut client, &mut tokio::io::empty())
                    .await
                    .ok()?;
                Some(())
            });
        }
    });
    (port, dialed)
}

impl Rig {
    async fn start() -> Rig {
        Self::ruled("  - MATCH,up\n").await
    }

    async fn ruled(rules: &str) -> Rig {
        let opened = Arc::new(Opened::default());
        let engine = Engine::new(EngineConfig {
            sink: opened.clone(),
            ..quiet_config()
        });
        let (engine, port, home) = running_as(engine, "rules:\n  - MATCH,DIRECT\n").await;
        let ca = engine.mitm().generate_certificate().unwrap();
        let heard = Arc::default();
        let (up, dialed) = node(tls_origin().await, Arc::clone(&heard)).await;
        let config = format!(
            "mixed-port: {port}\n\
             proxies:\n  - {{name: up, type: socks5, server: 127.0.0.1, port: {up}}}\n\
             mitm:\n  enable: true\n  hostname: ['{LISTED}', 'ssh.test', 'silent.test']\n  \
             ca-fingerprint: {}\n  skip-server-cert-verify: true\n\
             rules:\n{rules}",
            ca.fingerprint
        );
        std::fs::write(home.path().join("config.yaml"), config).unwrap();
        engine.host_setup(setup_request()).await.unwrap();
        let mut roots = RootCertStore::empty();
        for certificate in CertificateDer::pem_slice_iter(ca.pem.as_bytes()) {
            roots.add(certificate.unwrap()).unwrap();
        }
        let client = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        Rig {
            engine,
            opened,
            dialed,
            heard,
            client: Arc::new(client),
            _home: home,
        }
    }

    fn open(&self, host: &str) -> DuplexStream {
        let (near, far) = duplex(64 << 10);
        let meta = FlowMeta {
            dscp: 0,
            network: Network::Tcp,
            inbound: InboundInfo::new(InboundKind::Tun),
            src: "10.0.0.1:40000".parse().unwrap(),
            dst: Address::new(host, 443),
        };
        self.engine.env.tunnel.handle_tcp(meta, Box::new(far));
        near
    }

    /// A client of `host` that has said nothing, once its server was dialed.
    async fn silent(&self, host: &str) -> DuplexStream {
        let before = lock(&self.dialed).len();
        let near = self.open(host);
        assert!(
            eventually(|| lock(&self.dialed).len() > before).await,
            "{host} was not dialed for a silent client"
        );
        near
    }

    /// A handshake that asks for `name`, `None` unless it is answered under the CA.
    async fn shake(
        &self,
        client: DuplexStream,
        name: &'static str,
    ) -> Option<TlsStream<DuplexStream>> {
        let name = ServerName::try_from(name).unwrap();
        let shaken = TlsConnector::from(self.client.clone()).connect(name, client);
        timeout(PATIENCE, shaken).await.expect("no handshake").ok()
    }

    async fn is_decrypted(&self, client: DuplexStream) -> bool {
        let Some(mut tls) = self.shake(client, LISTED).await else {
            return false;
        };
        assert_eq!(status(&mut tls, "/").await, "200");
        true
    }
}

/// The status of the answer to one request, empty when the connection ends without any.
async fn status(tls: &mut TlsStream<DuplexStream>, path: &str) -> String {
    let request = format!("GET {path} HTTP/1.1\r\nHost: {LISTED}\r\n\r\n");
    tls.write_all(request.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    while !answer.windows(4).any(|end| end == b"\r\n\r\n") {
        let read = timeout(PATIENCE, tls.read_buf(&mut answer)).await;
        if !matches!(read.expect("no answer"), Ok(1..)) {
            return String::new();
        }
    }
    let answer = String::from_utf8(answer).unwrap();
    answer.split(' ').nth(1).unwrap().to_string()
}

/// Moves the clock on without the time passing.
async fn later(by: Duration) {
    tokio::time::pause();
    sleep(by).await;
    tokio::time::resume();
}

#[tokio::test]
async fn a_client_that_begins_late_is_decrypted_by_either_name_and_listed_once() {
    let rig = Rig::start().await;
    let mut left = Vec::new();
    for late in [500, 2000, 5000, 10_000] {
        for host in [LISTED, ALIAS] {
            lock(&rig.opened.0).clear();
            let client = rig.silent(host).await;
            later(Duration::from_millis(late - 300)).await;
            let decrypted = rig.is_decrypted(client).await;
            let opened = lock(&rig.opened.0).clone();
            if !decrypted || opened != [(host.to_string(), true, " up".to_string())] {
                left.push((late, host, decrypted, opened));
            }
        }
    }
    assert!(left.is_empty(), "{left:#?}");
    rig.engine.shutdown().await;
}

#[tokio::test]
async fn a_server_that_speaks_first_is_relayed_to_a_client_that_waits_for_it() {
    let rig = Rig::start().await;
    let mut greeting = vec![0; GREETING.len()];
    let greeted = async {
        let mut client = rig.silent("ssh.test").await;
        client.read_exact(&mut greeting).await.unwrap();
        client
    };
    let _client = timeout(Duration::from_secs(3), greeted)
        .await
        .expect("the greeting was held back");
    assert_eq!(greeting, GREETING);
    assert_eq!(
        *lock(&rig.opened.0),
        [("ssh.test".to_string(), false, " up".to_string())]
    );
    rig.engine.shutdown().await;
}

#[tokio::test]
async fn a_late_client_of_a_host_rejected_until_its_requests_are_read_has_each_judged() {
    let mut left = Vec::new();
    for (reject, refused) in [("REJECT", "404"), ("REJECT-DROP", "")] {
        let rig = Rig::ruled(&format!(
            "  - 'URL-REGEX,^https://listed\\.test/ok,up'\n  - DOMAIN,{LISTED},{reject}\n"
        ))
        .await;
        let client = rig.open(LISTED);
        later(Duration::from_millis(500)).await;
        let Some(mut tls) = rig.shake(client, LISTED).await else {
            left.push(reject);
            continue;
        };
        for (path, expected) in [("/ok", "200"), ("/no", refused)] {
            assert_eq!(status(&mut tls, path).await, expected, "{reject} {path}");
        }
        assert_eq!(*lock(&rig.dialed), [LISTED], "{reject}");
        rig.engine.shutdown().await;
    }
    assert!(left.is_empty(), "not decrypted: {left:?}");
}

#[tokio::test]
async fn a_late_client_of_an_address_is_routed_by_its_server_name_before_it_is_rejected() {
    let mut left = Vec::new();
    for reject in ["REJECT", "block"] {
        let rig = Rig::ruled(&format!(
            "  - DOMAIN,{LISTED},up\n  - MATCH,{reject}\n\
             proxy-groups:\n  - {{name: block, type: select, proxies: [REJECT]}}\n"
        ))
        .await;
        for refused in [ALIAS, "silent.test"] {
            let client = rig.open(ADDRESS);
            later(Duration::from_millis(500)).await;
            assert!(rig.shake(client, refused).await.is_none(), "{refused}");
        }
        assert!(lock(&rig.dialed).is_empty(), "{reject}");
        let client = rig.open(ADDRESS);
        later(Duration::from_millis(500)).await;
        if !rig.is_decrypted(client).await || *lock(&rig.dialed) != [ADDRESS] {
            left.push(reject);
        }
        rig.engine.shutdown().await;
    }
    assert!(left.is_empty(), "not let through: {left:?}");
}

#[tokio::test]
async fn a_client_whose_server_name_the_rules_reject_is_not_relayed_by_its_address() {
    let mut left = Vec::new();
    for reject in ["REJECT", "REJECT-DROP"] {
        for late in [false, true] {
            let rig = Rig::ruled(&format!("  - DOMAIN,{LISTED},{reject}\n  - MATCH,up\n")).await;
            let client = if late {
                let client = rig.silent(ADDRESS).await;
                later(Duration::from_millis(200)).await;
                client
            } else {
                rig.open(ADDRESS)
            };
            assert!(rig.shake(client, LISTED).await.is_none());
            let heard = lock(&rig.heard).clone();
            let opened = lock(&rig.opened.0).clone();
            let by = format!("{LISTED} {reject}");
            if !heard.is_empty() || opened != [(LISTED.to_string(), false, by)] {
                left.push((reject, late, heard, opened));
            }
            rig.engine.shutdown().await;
        }
    }
    assert!(left.is_empty(), "{left:#?}");
}

#[tokio::test]
async fn a_connection_tells_what_decryption_came_to_past_a_reload_and_its_end() {
    let rig = Rig::start().await;
    let mut decrypted = rig.shake(rig.open(LISTED), LISTED).await.unwrap();
    assert_eq!(status(&mut decrypted, "/").await, "200");
    let mut relayed = rig.silent("ssh.test").await;
    relayed.read_exact(&mut [0; GREETING.len()]).await.unwrap();
    let distrusting = ClientConfig::builder()
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
    let refusing = TlsConnector::from(Arc::new(distrusting))
        .connect(ServerName::try_from(LISTED).unwrap(), rig.open(LISTED));
    let refused = timeout(PATIENCE, refusing).await.expect("no handshake");
    assert!(refused.is_err());
    let mut outside = rig.open("outside.test");
    outside.write_all(b"x").await.unwrap();

    let expected = [
        (LISTED, Some(Decryption::Decrypted)),
        (
            "ssh.test",
            Some(Decryption::Relayed(Undecrypted::ServerFirst)),
        ),
        (LISTED, Some(Decryption::Failed(Undecrypted::Refused))),
        ("outside.test", None),
    ];
    let told = || -> Vec<_> {
        let records = lock(&rig.opened.1);
        let result = |record: &Arc<ConnRecord>| record.decryption.get().copied();
        records
            .iter()
            .map(|record| (record.meta.host.to_string(), result(record)))
            .collect()
    };
    let is_told = || {
        let told = told();
        expected
            .iter()
            .all(|(host, result)| told.contains(&((*host).to_string(), *result)))
    };
    assert!(eventually(is_told).await, "{:?}", told());
    rig.engine.host_setup(setup_request()).await.unwrap();
    assert!(is_told(), "{:?}", told());
    drop((decrypted, relayed, outside));
    let ended = || {
        lock(&rig.opened.1)
            .iter()
            .all(|record| record.end().is_some())
    };
    assert!(eventually(ended).await);
    assert!(is_told(), "{:?}", told());

    let _idle = rig.shake(rig.open(LISTED), LISTED).await.unwrap();
    rig.engine.shutdown().await;
    assert!(eventually(ended).await);
    let last = lock(&rig.opened.1).last().unwrap().clone();
    assert!(last.is_decrypted());
    assert!(!last.end().unwrap().no_request);
}

#[tokio::test]
async fn the_connection_relayed_after_its_server_was_tried_tells_why() {
    let rig = Rig::start().await;
    let shaken = rig.shake(rig.open("ssh.test"), "ssh.test").await;
    assert!(shaken.is_none());
    assert_eq!(*lock(&rig.dialed), ["ssh.test", "ssh.test"]);
    let told = || {
        let records = lock(&rig.opened.1);
        let relayed = records.last().and_then(|record| record.decryption.get());
        relayed == Some(&Decryption::Relayed(Undecrypted::Unaccepted))
    };
    assert!(
        eventually(told).await,
        "the relayed connection has no reason"
    );
    rig.engine.shutdown().await;
}

#[tokio::test]
async fn a_connection_left_undecrypted_and_rejected_by_the_rules_tells_no_result() {
    for (exit, result) in [
        ("up", Some(Decryption::Relayed(Undecrypted::Foreign))),
        ("REJECT", None),
        ("REJECT-DROP", None),
    ] {
        let rig = Rig::ruled(&format!("  - MATCH,{exit}\n")).await;
        let mut client = rig.open(LISTED);
        client.write_all(b"neither TLS nor HTTP\r\n").await.unwrap();
        let opened = || !lock(&rig.opened.1).is_empty();
        assert!(eventually(opened).await, "{exit}: nothing was listed");
        let record = lock(&rig.opened.1)[0].clone();
        assert_eq!(&*record.chains[0], exit);
        assert_eq!(record.decryption.get().copied(), result, "{exit}");
        rig.engine.shutdown().await;
    }
}
