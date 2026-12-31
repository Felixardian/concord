use concord_config::proxy::{Capabilities, ProxyKind, ProxyParse, parse_proxy};
use serde_json::{Value, json};

use super::config::{DEFAULT_MTU, mtu, render, static_ipv4};

fn opts(node: Value) -> concord_config::proxy::EasyTierOpts {
    let Ok(ProxyParse::Ok(def)) = parse_proxy(node.as_object().unwrap(), &Capabilities::full())
    else {
        panic!("the node does not parse");
    };
    let ProxyKind::EasyTier(opts) = def.kind else {
        panic!("not an easytier node");
    };
    *opts
}

#[test]
fn render_matches_mihomo_but_runs_in_tun_mode() {
    let opts = opts(json!({
        "name": "et", "type": "easytier", "network-name": "net", "network-secret": "s\"x",
        "hostname": "me", "peers": ["tcp://192.0.2.1:11010?peer-public-key=pk"],
        "exit-nodes": ["10.144.0.1"], "proxy-networks": ["192.168.1.0/24"],
        "enable-encryption": true, "encryption-algorithm": "chacha20", "latency-first": false,
        "mtu": 1300, "tld-dns-zone": "lan."
    }));
    assert_eq!(
        render(&opts, "et"),
        concat!(
            "instance_name = \"et\"\n",
            "hostname = \"me\"\n",
            "dhcp = true\n",
            "listeners = []\n",
            "exit_nodes = [\"10.144.0.1\"]\n",
            "\n[network_identity]\n",
            "network_name = \"net\"\n",
            "network_secret = \"s\\\"x\"\n",
            "\n[secure_mode]\nenabled = true\n",
            "\n[[peer]]\n",
            "uri = \"tcp://192.0.2.1:11010\"\n",
            "peer_public_key = \"pk\"\n",
            "\n[[proxy_network]]\n",
            "cidr = \"192.168.1.0/24\"\n",
            "\n[flags]\nno_tun = false\nbind_device = false\n",
            "enable_encryption = true\n",
            "encryption_algorithm = \"chacha20\"\n",
            "latency_first = false\n",
            "mtu = 1300\n",
            "tld_dns_zone = \"lan.\"\n",
        )
    );
    assert_eq!(mtu(&opts), 1300);
    assert_eq!(static_ipv4(&opts), None);
}

#[test]
fn no_value_of_a_profile_opens_a_table_of_its_own() {
    use concord_config::proxy::EasyTierPeer;
    use easytier_core::config::toml::{ConfigLoader as _, TomlConfig};

    let hostile = "x\"\r\n[dns]\n\\\"\"\"\n[[dns]]\u{0}\u{1f}'";
    let text = || hostile.to_string();
    let mut opts = opts(json!({
        "name": "et", "type": "easytier", "network-name": "n", "peers": ["tcp://127.0.0.1:1"],
        "secure-mode": true,
    }));
    opts.hostname = text();
    opts.network_name = text();
    opts.network_secret = text();
    opts.local_private_key = text();
    opts.local_public_key = text();
    opts.exit_nodes = vec![text()];
    opts.mapped_listeners = vec![text()];
    opts.proxy_networks = vec![text()];
    opts.encryption_algorithm = text();
    opts.tld_dns_zone = text();
    opts.ipv4 = text();
    opts.peers = vec![EasyTierPeer {
        uri: text(),
        public_key: text(),
    }];
    let rendered = render(&opts, hostile);
    let table: toml_edit::DocumentMut = rendered.parse().unwrap();
    let tables: Vec<&str> = table
        .iter()
        .filter(|(_, item)| item.is_table() || item.is_array_of_tables())
        .map(|(name, _)| name)
        .collect();
    let known = [
        "network_identity",
        "secure_mode",
        "peer",
        "proxy_network",
        "flags",
    ];
    assert_eq!(tables, known);
    for value in [
        &table["hostname"],
        &table["ipv4"],
        &table["network_identity"]["network_secret"],
        &table["peer"][0]["uri"],
        &table["proxy_network"][0]["cidr"],
        &table["flags"]["tld_dns_zone"],
    ] {
        assert_eq!(value.as_str(), Some(hostile));
    }

    let mut valid = self::opts(json!({
        "name": "et", "type": "easytier", "network-name": "n", "peers": ["tcp://127.0.0.1:1"],
    }));
    valid.network_secret = text();
    let config = TomlConfig::new_from_str(&render(&valid, hostile)).unwrap();
    assert!(config.get_dns().is_none());
    assert_eq!(
        config.get_network_identity().network_secret.as_deref(),
        Some(hostile)
    );
}

#[test]
fn a_static_address_skips_dhcp() {
    let opts = opts(json!({
        "name": "et", "type": "easytier", "network-name": "net", "ipv4": "10.144.0.7/24",
        "no-listener": false
    }));
    let toml = render(&opts, "et");
    assert!(toml.contains("ipv4 = \"10.144.0.7/24\"\n"));
    assert!(!toml.contains("dhcp"));
    assert!(toml.contains("listeners = [\"tcp://0.0.0.0:11010\"]\n"));
    assert_eq!(static_ipv4(&opts), Some([10, 144, 0, 7].into()));
    assert_eq!(mtu(&opts), DEFAULT_MTU);
}

#[tokio::test(flavor = "multi_thread")]
async fn two_nodes_exchange_routes_and_packets() {
    use std::sync::Arc;
    use std::time::Duration;

    use concord_common::{Address, DialCx, Initiator, Outbound};
    use hickory_proto::op::{Message, Query};
    use hickory_proto::rr::{Name, RData, RecordType};
    use tokio::time::{Instant, sleep, timeout};

    let home = tempfile::tempdir().unwrap();
    let env = crate::testing::test_env();
    let tracked = crate::testing::Tracked::new();
    let ctx = tracked
        .ctx()
        .with_home(Arc::new(concord_platform::HomeDir::new(home.path())));
    ctx.underlay.bind(&env);
    let port = {
        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        free.local_addr().unwrap().port()
    };
    let node = |name: &str, ipv4: &str, extra: (&str, Value)| -> Arc<dyn Outbound> {
        let mut map = json!({
            "name": name, "type": "easytier", "network-name": "smoke", "network-secret": "s",
            "hostname": name, "ipv4": ipv4, "disable-p2p": true,
        });
        map[extra.0] = extra.1;
        let Ok(ProxyParse::Ok(def)) = parse_proxy(map.as_object().unwrap(), &Capabilities::full())
        else {
            panic!("{name} does not parse");
        };
        crate::build_outbound(&def, &ctx).unwrap()
    };
    let address = format!("tcp://127.0.0.1:{port}");
    let alpha = node("alpha", "10.144.144.1/24", ("listeners", json!([address])));
    let beta = node("beta", "10.144.144.2/24", ("peers", json!([address])));

    let mut query = Message::query();
    query.add_query(Query::query(
        Name::from_utf8("alpha.et.net.").unwrap(),
        RecordType::A,
    ));
    let query = query.to_vec().unwrap();
    let cx = DialCx::new(&env, Initiator::Proxy, None);
    let started = timeout(Duration::from_secs(20), alpha.exchange_dns(&cx, &query)).await;
    assert!(matches!(started, Ok(Some(Ok(_)))), "alpha: {started:?}");

    let give_up = Instant::now() + Duration::from_secs(60);
    loop {
        let reply = timeout(Duration::from_secs(20), beta.exchange_dns(&cx, &query))
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let reply = Message::from_vec(&reply).unwrap();
        if reply
            .answers
            .iter()
            .any(|record| matches!(&record.data, RData::A(a) if a.0.octets() == [10, 144, 144, 1]))
        {
            break;
        }
        assert!(Instant::now() < give_up, "beta never learned alpha's name");
        sleep(Duration::from_millis(500)).await;
    }

    let dialed = timeout(
        Duration::from_secs(20),
        beta.connect(&cx, &Address::new("10.144.144.1", 9)),
    )
    .await
    .expect("alpha's stack never answered the SYN");
    let err = dialed.err().expect("nothing listens on alpha's port 9");
    assert!(
        matches!(
            err.kind(),
            std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::ConnectionReset
        ),
        "{err:?}"
    );

    drop((alpha, beta));
    assert!(
        tracked.ended_within(Duration::from_secs(20)).await,
        "the nodes did not stop"
    );
}

fn node_def(extra: Value) -> concord_config::proxy::ProxyDef {
    let mut map = json!({
        "name": "solo", "type": "easytier", "network-name": "smoke", "network-secret": "s",
        "ipv4": "10.144.144.9/24", "peers": ["tcp://127.0.0.1:1"],
    });
    for (key, value) in extra.as_object().unwrap() {
        map[key] = value.clone();
    }
    let Ok(ProxyParse::Ok(def)) = parse_proxy(map.as_object().unwrap(), &Capabilities::full())
    else {
        panic!("the node does not parse");
    };
    *def
}

struct Holds(std::net::IpAddr);

#[async_trait::async_trait]
impl concord_common::mesh::MeshClaims for Holds {
    fn name(&self, _host: &str) -> concord_common::mesh::NameClaim {
        concord_common::mesh::NameClaim::No
    }

    fn addr(&self, ip: std::net::IpAddr) -> Option<std::sync::Arc<str>> {
        (ip == self.0).then(|| std::sync::Arc::from(concord_common::mesh::TAILSCALE))
    }

    fn subnet(&self, _ip: std::net::IpAddr) -> Option<std::sync::Arc<str>> {
        None
    }

    fn has_subnets(&self) -> bool {
        false
    }

    async fn answer(&self, _host: &str, _query: &[u8]) -> std::io::Result<Vec<u8>> {
        Err(std::io::ErrorKind::Unsupported.into())
    }

    async fn settled(&self) {}
}

fn reach(extra: Value) -> super::underlay::Reach {
    let env = concord_common::DialEnv {
        mesh: Some(std::sync::Arc::new(Holds([127, 0, 0, 2].into()))),
        ..crate::testing::test_env()
    };
    let def = node_def(extra);
    let egress = crate::node::Egress::new(&def.name, &def.common);
    super::underlay::Reach::new(egress, &env, None)
}

#[tokio::test]
async fn a_node_without_a_dialer_proxy_stays_off_the_joined_network() {
    let reach = reach(json!({}));
    let held: std::net::SocketAddr = "127.0.0.2:11010".parse().unwrap();
    let err = reach.connect(held).await.err().unwrap();
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    assert!(err.to_string().contains("dialer-proxy: TAILSCALE"), "{err}");
    assert!(reach.admits(held).is_err());
    assert_eq!(
        reach.local_addr_for(held).unwrap_err().kind(),
        std::io::ErrorKind::PermissionDenied
    );
    let free: std::net::SocketAddr = "127.0.0.1:11010".parse().unwrap();
    assert!(reach.admits(free).is_ok());
    assert_eq!(reach.local_addr_for(free).unwrap().ip(), free.ip());
}

#[tokio::test]
async fn an_ip4p_peer_is_admitted_as_the_address_it_dials() {
    use concord_common::SocketFactory as _;
    use std::time::Duration;
    use tokio::time::timeout;

    let sockets = std::sync::Arc::new(concord_net::Sockets::new(std::sync::Arc::new(
        concord_platform::NativePlatform::new(),
    )));
    sockets.set_ip4p(true);
    let listener = sockets
        .listen_tcp("127.0.0.1:0".parse().unwrap(), false, &Default::default())
        .unwrap();
    let [high, low] = listener.local_addr().unwrap().port().to_be_bytes();
    let encoded = [0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, high, low, 127, 0, 0, 1];
    let encoded = std::net::SocketAddr::new(std::net::Ipv6Addr::from(encoded).into(), 9);
    let claiming = |held: [u8; 4]| {
        let env = concord_common::DialEnv {
            sockets: sockets.clone(),
            mesh: Some(std::sync::Arc::new(Holds(held.into()))),
            ..crate::testing::test_env()
        };
        let def = node_def(json!({}));
        let egress = crate::node::Egress::new(&def.name, &def.common);
        super::underlay::Reach::new(egress, &env, None)
    };

    let err = claiming([127, 0, 0, 1])
        .connect(encoded)
        .await
        .err()
        .unwrap();
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    let none = timeout(Duration::from_millis(100), listener.accept()).await;
    assert!(none.is_err());

    let free = claiming([127, 0, 0, 2]);
    let (dialed, accepted) = tokio::join!(
        free.connect(encoded),
        timeout(Duration::from_secs(5), listener.accept())
    );
    dialed.unwrap();
    accepted.unwrap().unwrap();
}

struct TurnsIp4pOn(std::sync::Arc<concord_net::Sockets>);

#[async_trait::async_trait]
impl concord_common::mesh::MeshClaims for TurnsIp4pOn {
    fn name(&self, _host: &str) -> concord_common::mesh::NameClaim {
        concord_common::mesh::NameClaim::No
    }

    fn addr(&self, _ip: std::net::IpAddr) -> Option<std::sync::Arc<str>> {
        self.0.set_ip4p(true);
        None
    }

    fn subnet(&self, _ip: std::net::IpAddr) -> Option<std::sync::Arc<str>> {
        None
    }

    fn has_subnets(&self) -> bool {
        false
    }

    async fn answer(&self, _host: &str, _query: &[u8]) -> std::io::Result<Vec<u8>> {
        Err(std::io::ErrorKind::Unsupported.into())
    }

    async fn settled(&self) {}
}

#[tokio::test]
async fn ip4p_turned_on_after_admission_does_not_move_the_dial() {
    use concord_common::SocketFactory as _;
    use std::time::Duration;
    use tokio::time::timeout;

    let sockets = std::sync::Arc::new(concord_net::Sockets::new(std::sync::Arc::new(
        concord_platform::NativePlatform::new(),
    )));
    let listener = sockets
        .listen_tcp("127.0.0.1:0".parse().unwrap(), false, &Default::default())
        .unwrap();
    let [high, low] = listener.local_addr().unwrap().port().to_be_bytes();
    let encoded = [0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, high, low, 127, 0, 0, 1];
    let encoded = std::net::SocketAddr::new(std::net::Ipv6Addr::from(encoded).into(), 9);
    let env = concord_common::DialEnv {
        sockets: sockets.clone(),
        // Only a socket for a global address looks its interface up, so a dial to the admitted
        // address fails here without sending anything.
        sock_opts: concord_common::SockOpts {
            interface: Some("concord-test-none".into()),
            ..Default::default()
        },
        mesh: Some(std::sync::Arc::new(TurnsIp4pOn(sockets.clone()))),
        ..crate::testing::test_env()
    };
    let def = node_def(json!({}));
    let egress = crate::node::Egress::new(&def.name, &def.common);
    let reach = super::underlay::Reach::new(egress, &env, None);

    let err = reach.connect(encoded).await.err().unwrap();
    assert!(err.to_string().contains("concord-test-none"), "{err}");
    assert_ne!(sockets.ip4p(encoded), encoded);
    let none = timeout(Duration::from_millis(100), listener.accept()).await;
    assert!(none.is_err());
}

#[tokio::test]
async fn a_node_with_a_dialer_proxy_leaves_admission_to_the_proxy() {
    let reach = reach(json!({"dialer-proxy": "front"}));
    let held: std::net::SocketAddr = "127.0.0.2:11010".parse().unwrap();
    assert!(reach.via());
    assert!(reach.admits(held).is_ok());
    assert!(reach.local_addr_for(held).unwrap().ip().is_unspecified());
}

#[tokio::test]
async fn a_udp_socket_knows_its_port_before_it_sends() {
    for extra in [json!({}), json!({"dialer-proxy": "front"})] {
        let socket = reach(extra)
            .bind_udp("127.0.0.1:0".parse().unwrap())
            .unwrap();
        assert_ne!(socket.local_addr().unwrap().port(), 0);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_link_change_replaces_a_running_node_with_the_same_id() {
    use std::sync::Arc;
    use std::time::Duration;

    use concord_common::{DialCx, Initiator};
    use tokio::time::{Instant, sleep};

    let dir = tempfile::tempdir().unwrap();
    let home = Arc::new(concord_platform::HomeDir::new(dir.path()));
    let env = crate::testing::test_env();
    let tracked = crate::testing::Tracked::new();
    let ctx = tracked.ctx();
    ctx.underlay.bind(&env);
    let def = node_def(json!({}));
    let ProxyKind::EasyTier(opts) = &def.kind else {
        panic!("not an easytier node");
    };
    let state = home.confine_profile_subdir("et").unwrap();
    let runs = super::lifecycle::Runs::new(super::lifecycle::Spec {
        buffers: None,
        egress: crate::node::Egress::new(&def.name, &def.common),
        underlay: ctx.underlay.clone(),
        toml: render(opts, "solo"),
        mtu: mtu(opts),
        ipv4: static_ipv4(opts),
        state: Some((home, state)),
        tasks: tracked.tasks.clone(),
    });
    let cx = DialCx::new(&env, Initiator::Proxy, None);
    let first = runs.current(&cx).await.unwrap();
    let id_file = dir.path().join("et/instance_id");
    let give_up = Instant::now() + Duration::from_secs(20);
    while !id_file.exists() {
        assert!(Instant::now() < give_up, "the instance id was not kept");
        sleep(Duration::from_millis(50)).await;
    }
    let id = std::fs::read_to_string(&id_file).unwrap();

    runs.link_changed();
    let second = loop {
        if let Ok(node) = runs.current(&cx).await
            && !Arc::ptr_eq(&node, &first)
        {
            break node;
        }
        assert!(Instant::now() < give_up, "the node was not replaced");
        sleep(Duration::from_millis(50)).await;
    };
    assert!(
        !first.is_live(),
        "the next run started before the last one had stopped"
    );
    let running = second.instance().unwrap().instance_id();
    assert_eq!(running.to_string(), id.trim());

    drop(runs);
    assert!(
        tracked.ended_within(Duration::from_secs(20)).await,
        "the node did not stop"
    );
}

mod runs;

#[tokio::test]
async fn the_hosts_tcp_buffer_ceilings_reach_the_stack() {
    let ceilings = Some(crate::stack::TcpBufferCeilings {
        receive: std::num::NonZeroU32::new(300_000).unwrap(),
        send: std::num::NonZeroU32::new(200_000).unwrap(),
    });
    let def = node_def(json!({}));
    let ProxyKind::EasyTier(opts) = &def.kind else {
        panic!("not an easytier node");
    };
    let mut ctx = crate::ctx::BuildCtx::new(
        concord_tls::TrustStore::new(b"", vec![]),
        crate::testing::test_tasks(),
    );
    ctx.tcp_buffers = ceilings;
    let egress = crate::node::Egress::new(&def.name, &def.common);
    assert_eq!(
        super::spec(opts, "solo", egress, None, &ctx).buffers,
        ceilings
    );
}

struct ForSession(std::sync::Arc<dyn concord_common::HostResolver>);

#[async_trait::async_trait]
impl concord_common::HostResolver for ForSession {
    async fn lookup(
        &self,
        _: &str,
        _: concord_common::IpVersion,
        _: concord_common::Initiator,
    ) -> std::io::Result<concord_common::LookupIps> {
        Err(std::io::Error::other("the dial's resolver was replaced"))
    }

    fn for_session(&self) -> Option<&std::sync::Arc<dyn concord_common::HostResolver>> {
        Some(&self.0)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_udp_session_resolves_names_with_the_session_resolver() {
    use concord_common::{Address, DialCx, DialEnv, Initiator};
    use std::sync::Arc;
    use std::time::Duration;

    let env = DialEnv {
        resolver: Arc::new(ForSession(Arc::new(crate::testing::IpOnly))),
        ..crate::testing::test_env()
    };
    let home = tempfile::tempdir().unwrap();
    let tracked = crate::testing::Tracked::new();
    let ctx = tracked
        .ctx()
        .with_home(Arc::new(concord_platform::HomeDir::new(home.path())));
    ctx.underlay.bind(&env);
    let node = crate::build_outbound(&node_def(json!({})), &ctx).unwrap();
    let cx = DialCx::new(&env, Initiator::Proxy, None);
    let named = Address::new("localhost", 53);
    let session = tokio::time::timeout(Duration::from_secs(20), node.associate(&cx, &named))
        .await
        .expect("the node never came up");
    assert!(session.is_ok(), "{:?}", session.err());
    let unknown = Address::new("nowhere.invalid", 53);
    let failed = node.associate(&cx, &unknown).await.err().unwrap();
    let failed = failed.to_string();
    assert_eq!(failed.matches("can't resolve ip").count(), 1, "{failed}");
    drop((session, node));
    assert!(tracked.ended_within(Duration::from_secs(20)).await);
}
