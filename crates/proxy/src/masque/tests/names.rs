use std::net::IpAddr;
use std::sync::Mutex;
use std::sync::atomic::Ordering;

use concord_common::sync::lock;
use concord_common::{DialEnv, HostResolver, IpVersion, LookupIps};

use super::*;

const NAME: &str = "inside-tunnel.invalid";
const INSIDE: &str = "10.8.0.1";

/// Knows every name, and keeps the ones it was asked for.
#[derive(Default)]
struct Host(Mutex<Vec<String>>);

#[async_trait]
impl HostResolver for Host {
    async fn lookup(&self, host: &str, _: IpVersion, _: Initiator) -> io::Result<LookupIps> {
        let ip = host.parse::<IpAddr>().unwrap_or_else(|_| {
            lock(&self.0).push(host.to_string());
            INSIDE.parse().unwrap()
        });
        Ok(LookupIps {
            v4: vec![ip],
            v6: Vec::new(),
        })
    }
}

fn host() -> (Arc<Host>, DialEnv) {
    let host = Arc::new(Host::default());
    let mut env = test_env();
    env.resolver = host.clone();
    (host, env)
}

#[tokio::test]
async fn a_masque_node_answers_for_its_udp_targets_when_it_has_dns_of_its_own() {
    let server = fixture::h3_server(false, 200).await;
    let (host, env) = host();
    let cx = DialCx::new(&env, Initiator::Direct, None);
    let dns = json!({"remote-dns-resolve":true,"dns":[INSIDE]});

    let without = client(&server, "h3", json!({}));
    assert!(without.resolve_udp(&cx, NAME).await.is_none());

    let l4 = json!({"remote-dns-resolve":true,"dns":["tcp://10.8.0.1"]});
    let off = json!({"remote-dns-resolve":true,"dns":[INSIDE],"udp":false});
    for (network, extra) in [("h3", off), ("h3-l4proxy", l4)] {
        let node = client(&server, network, extra);
        let err = node.resolve_udp(&cx, NAME).await.unwrap().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported, "{network}: {err}");
    }
    assert_eq!(server.connections.load(Ordering::Relaxed), 0);

    let node = client(&server, "h3", dns);
    let answer = node.resolve_udp(&cx, NAME).await.unwrap().unwrap();
    assert_eq!(answer.addr, INSIDE.parse::<IpAddr>().unwrap());
    assert!(lock(&host.0).is_empty());
}

#[tokio::test]
async fn a_name_the_tunnels_dns_cannot_resolve_is_not_asked_of_the_host() {
    let refuse_dns = fixture::H3Options {
        reject_port: Some(53),
        ..Default::default()
    };
    let l4 = fixture::h3_server_options(true, 200, refuse_dns).await;
    let ip = fixture::h3_server(false, 200).await;
    let (host, env) = host();
    let cx = DialCx::new(
        &env,
        Initiator::Direct,
        Some(tokio::time::Instant::now() + Duration::from_secs(10)),
    );
    let target = Address::new(NAME, 7);

    let dns = json!({"remote-dns-resolve":true,"dns":["tcp://10.8.0.1"]});
    let node = client(&l4, "h3-l4proxy", dns);
    assert!(node.connect(&cx, &target).await.is_err());

    let refused = json!({"remote-dns-resolve":true,"dns":["tcp://10.8.0.1:54"]});
    let node = client(&ip, "h3", refused);
    assert!(node.connect(&cx, &target).await.is_err());
    assert!(node.associate(&cx, &target).await.is_err());
    assert!(node.resolve_udp(&cx, NAME).await.unwrap().is_err());

    assert_eq!(*lock(&host.0), Vec::<String>::new());
}
