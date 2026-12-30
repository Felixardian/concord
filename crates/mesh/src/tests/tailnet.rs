//! Meshes that run the node a build ships, against a control server and a relay on loopback.

use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use concord_common::mesh::{
    InboundPorts, MeshClaims, MeshControl, MeshLogin, MeshState, PEERAPI_PORT,
};
use concord_common::{
    Address, BoxStream, DialCx, DialEnv, FlowHandler, FlowMeta, Initiator, Outbound, SockOpts,
    UdpAssoc, UdpFlow, UdpPayload, UdpReply,
};
use concord_config::mesh::TailscaleMesh;
use concord_proxy::stack::dns;
use concord_tailscale::testing::{Device, FakeControl, FakeRelay};
use hickory_proto::rr::RecordType;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::time::{Instant, timeout};

use crate::slot::Inbound;
use crate::testing::{Tracked, host_at, test_env, test_platform};
use crate::{Candidate, CommitTarget, Mesh};

const KEY: &str = "tskey-auth-mesh";
const REGION: u16 = 1;
const CORP_DNS_PORT: u16 = 5300;
const CORP_ADDRESS: [u8; 4] = [10, 9, 9, 9];
const PATIENCE: Duration = Duration::from_secs(30);
const VISIT: Duration = Duration::from_secs(5);
const GREETING: &str = "This is a Tailscale node.";

/// A resolver on a device, which has one address for every name.
struct CorpDns;

impl FlowHandler for CorpDns {
    fn handle_tcp(&self, _: FlowMeta, _: BoxStream) {}

    fn handle_udp(&self, _: UdpFlow<'_>, _: UdpPayload<'_>, _: &Arc<dyn UdpReply>) {}

    fn open_udp_assoc_fixed(&self) -> Option<Arc<dyn UdpAssoc>> {
        Some(Arc::new(Self))
    }
}

impl UdpAssoc for CorpDns {
    fn handle(&self, flow: UdpFlow<'_>, query: UdpPayload<'_>, reply: &Arc<dyn UdpReply>) {
        let query = query.as_slice();
        let name = query[12..].iter().position(|byte| *byte == 0).unwrap();
        let mut answer = query[..12 + name + 5].to_vec();
        answer[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
        answer.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        answer.extend(CORP_ADDRESS);
        let (from, reply) = (flow.dst.clone(), reply.clone());
        tokio::spawn(async move { reply.write_back(&answer, &from).await });
    }

    fn close(&self) {}
}

/// A control server of its own, as a real one lists no device among its own peers.
struct Side {
    control: FakeControl,
    mesh: Arc<Mesh>,
    outbound: Arc<dyn Outbound>,
    claims: Arc<dyn MeshClaims>,
    env: DialEnv,
    tracked: Tracked,
    _home: tempfile::TempDir,
    /// The slot holds it weakly.
    _ports_to: Arc<dyn FlowHandler>,
}

impl Side {
    /// Every login here gets `address`, and an ID above `ids`.
    async fn join(relay: &FakeRelay, hostname: &str, ids: i64, address: &str) -> Self {
        let control = FakeControl::start(&[KEY]).await;
        control.set_derp_map(relay.derp_map(REGION));
        control.set_dns(json!({
            "Proxied": true,
            "Routes": { "corp.example.": [{ "Addr": format!("100.64.0.2:{CORP_DNS_PORT}") }] },
        }));
        control.add_device("", "", ids, "before");
        for field in ["Addresses", "AllowedIPs"] {
            control.set_own_field(field, json!([format!("{address}/32")]));
        }
        let home = tempfile::tempdir().unwrap();
        let tracked = Tracked::new();
        let mesh = Mesh::new(test_platform(), tracked.tasks.clone(), None);
        let config = TailscaleMesh {
            hostname: hostname.into(),
            auth_key: KEY.into(),
            control_url: control.url().into(),
            ephemeral: true,
            ..TailscaleMesh::default()
        };
        let state_dir = home.path().join("ts");
        let staged = mesh.stage(&config, &state_dir, &[], None).await.unwrap();
        let host = host_at(home.path());
        let env = DialEnv {
            sockets: host.sockets.clone(),
            ..test_env()
        };
        let (claims, outbound) = (staged.claims, staged.outbound);
        let spec = staged
            .token
            .into_spec(env.clone(), SockOpts::default(), host);
        let ports = InboundPorts {
            udp: [CORP_DNS_PORT].into(),
            ..InboundPorts::default()
        };
        let ports_to: Arc<dyn FlowHandler> = Arc::new(CorpDns);
        let candidate = Candidate {
            spec,
            target: CommitTarget::Running,
            inbound: Inbound {
                ports,
                handler: ports_to.clone(),
            },
        };
        let _ = mesh.prepare(candidate).await.unwrap().apply();
        let side = Self {
            control,
            mesh,
            outbound,
            claims,
            env,
            tracked,
            _home: home,
            _ports_to: ports_to,
        };
        side.until("the node to run", |state, _| state == MeshState::Running)
            .await;
        side
    }

    /// Waits for a state and login the host is shown.
    async fn until(&self, what: &str, done: impl Fn(MeshState, &MeshLogin) -> bool) {
        let mut changes = self.mesh.changes();
        let waiting = async {
            loop {
                let status = self.mesh.status().await;
                if done(status.state, &status.login) {
                    return;
                }
                changes.changed().await.unwrap();
            }
        };
        if timeout(PATIENCE, waiting).await.is_err() {
            panic!(
                "timed out waiting for {what}: {:?}",
                self.mesh.status().await
            );
        }
    }

    /// The device the server has now, once it reported how peers may find it.
    async fn device(&self) -> Device {
        let known = || {
            let mut devices = self.control.devices().into_iter();
            devices.find(|device| {
                let disco = device.disco_key.bytes().rev().take(64);
                !device.logged_out && disco.into_iter().any(|byte| byte != b'0')
            })
        };
        let reported = self.control.until(|| known().is_some());
        timeout(PATIENCE, reported).await.unwrap();
        known().unwrap()
    }

    async fn own_address(&self) -> IpAddr {
        self.mesh.status().await.own.unwrap().addrs[0]
    }

    async fn ping(&self, to: IpAddr) {
        let pinging = async {
            loop {
                let until = Instant::now() + Duration::from_secs(1);
                if self.mesh.ping(to, until).await.is_ok() {
                    return;
                }
            }
        };
        timeout(PATIENCE, pinging).await.expect("a pong");
    }

    async fn lookup(&self, host: &str) -> Vec<IpAddr> {
        let (id, query) = dns::query(host, RecordType::A).unwrap();
        let answer = self.claims.answer(host, &query).await.unwrap();
        dns::parse(&answer, id).unwrap().ips
    }

    /// What the peer at `to` answers on its `PeerAPI`.
    async fn visit(&self, to: IpAddr) -> io::Result<String> {
        let cx = DialCx::new(&self.env, Initiator::Direct, None);
        let dst = Address::new(&to.to_string(), PEERAPI_PORT);
        let request = format!("GET / HTTP/1.1\r\nHost: {to}:1\r\nConnection: close\r\n\r\n");
        let mut page = String::new();
        let visiting = async {
            let mut conn = self.outbound.connect(&cx, &dst).await?;
            conn.write_all(request.as_bytes()).await?;
            conn.flush().await?;
            conn.read_to_string(&mut page).await
        };
        timeout(VISIT, visiting).await??;
        Ok(page)
    }
}

fn peer(device: &Device, address: IpAddr) -> Value {
    json!({
        "ID": device.node_id,
        "StableID": device.stable_id,
        "Name": format!("{}.fake.test.", device.hostname),
        "User": 1,
        "Key": device.node_key,
        "Machine": device.machine_key,
        "DiscoKey": device.disco_key,
        "Addresses": [format!("{address}/32")],
        "AllowedIPs": [format!("{address}/32")],
        "HomeDERP": REGION,
        "Online": true,
        "MachineAuthorized": true,
    })
}

async fn introduce(a: &Side, b: &Side) {
    for (to, of) in [(a, b), (b, a)] {
        let shown = peer(&of.device().await, of.own_address().await);
        to.control.set_peers(json!([shown]));
        to.control.refresh();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_meshes_reach_each_other_and_again_as_other_nodes() {
    let relay = FakeRelay::start().await;
    let a = Side::join(&relay, "laptop", 100, "100.64.0.1").await;
    let b = Side::join(&relay, "phone", 200, "100.64.0.2").await;
    introduce(&a, &b).await;
    let (first, there) = (a.own_address().await, b.own_address().await);
    a.ping(there).await;
    assert!(a.visit(there).await.unwrap().contains(GREETING));

    assert_eq!(a.lookup("phone.fake.test").await, [there]);
    assert_eq!(
        a.lookup("db.corp.example").await,
        [IpAddr::from(CORP_ADDRESS)]
    );
    let counted = async {
        while a.mesh.status().await.peers[0].tx == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    timeout(PATIENCE, counted).await.expect("traffic counted");

    a.mesh.logout().await.unwrap();
    let is_link = |_, login: &MeshLogin| matches!(login, MeshLogin::Ready(_));
    a.until("a login link", is_link).await;
    a.control.approve();
    a.until("the new login", |state, _| state == MeshState::Running)
        .await;
    introduce(&a, &b).await;
    assert_eq!(a.own_address().await, first);
    a.ping(there).await;
    assert!(a.visit(there).await.unwrap().contains(GREETING));

    // Another user's at the same address, and never out of service on the way.
    a.control.set_field("Domain", json!("other.test"));
    a.control.set_user(2, "other@other.test");
    let again = async {
        while a.mesh.status().await.network != "other.test"
            || !a
                .visit(there)
                .await
                .is_ok_and(|page| page.contains(GREETING))
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    timeout(PATIENCE, again).await.expect("the new stack");

    for side in [&a, &b] {
        side.mesh.halt();
        side.tracked.tracker.close();
        let ended = timeout(PATIENCE, side.tracked.tracker.wait()).await;
        ended.expect("every task of the node to end");
    }
}
