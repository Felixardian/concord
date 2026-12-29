//! Our node and a real Go one, over loopback.
//!
//! The Go node is a program outside this repository, named by `TSNODE_GO_PEER`. It takes
//! `-control`, `-dir`, `-authkey`, `-udp on|off` and `-v`, prints `ready <node key> <address>`,
//! echoes UDP port 7, and answers each line on its stdin with one line, `ok ...` or `err ...`:
//! `udp on|off`, `send <ip:port> <hex> <ms>` (resent until answered), `stats <node key>`
//! (`rx tx direct-address|- relay|-`) and `relogin`.
//!
//! Each node has a control server of its own, as one that is a real server's lists no node among
//! its own peers, and the test passes each node's reports to the other's.

use std::collections::{HashSet, VecDeque};
use std::env;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use concord_common::Tasks;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader, Lines};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::time::{Instant, sleep, timeout};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::{KEY, Machine, PATIENCE, REGION, RESEND, Running, peer, udp, within};
use crate::testing::{Device, FakeControl, FakeRelay};
use crate::{Node, PingPath, Traffic};

const OURS_ID: i64 = 1;
const GO_ID: i64 = 2;
const OURS: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 1);
const GO: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 2);
const ECHO_PORT: u16 = 7;
const ASKING_PORT: u16 = 40000;
const ASKED_PORT: u16 = 7000;

const BACK_TO_RELAY: Duration = Duration::from_secs(10);
const AFTER_RESTART: Duration = Duration::from_secs(22);
const WINDOW: Duration = Duration::from_secs(8);
/// Past the passive keepalive, 10 s with up to 1 s of jitter: nothing is on its way after.
const AT_REST: Duration = Duration::from_secs(12);

struct GoNode {
    child: Child,
    input: ChildStdin,
    lines: Lines<BufReader<ChildStdout>>,
    key: String,
}

impl GoNode {
    async fn start(control: &FakeControl, home: &Path, udp: &str) -> Self {
        let program = env::var_os("TSNODE_GO_PEER").expect("TSNODE_GO_PEER names the Go node");
        let mut command = Command::new(program);
        command
            .args(["-control", control.url(), "-authkey", KEY, "-udp", udp])
            .arg("-dir")
            .arg(home)
            // Nothing of the caller's, so no proxy and no `TS_` setting.
            .env_clear()
            .env("HOME", home)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true);
        if env::var_os("TSNODE_GO_VERBOSE").is_some() {
            command.arg("-v");
        }
        let mut child = command.spawn().expect("the Go node starts");
        let input = child.stdin.take().expect("a piped stdin");
        let output = child.stdout.take().expect("a piped stdout");
        let mut go = Self {
            child,
            input,
            lines: BufReader::new(output).lines(),
            key: String::new(),
        };
        let ready = go.line().await;
        let words: Vec<&str> = ready.split_whitespace().collect();
        let ["ready", key, address] = words[..] else {
            panic!("the Go node is not ready: {ready}");
        };
        assert_eq!(address.parse::<Ipv4Addr>().ok(), Some(GO));
        go.key = key.to_owned();
        go
    }

    async fn line(&mut self) -> String {
        let line = timeout(PATIENCE + Duration::from_secs(10), self.lines.next_line()).await;
        let line = line.expect("the Go node answers").expect("its stdout");
        line.expect("the Go node still runs")
    }

    async fn ask(&mut self, command: &str) -> Vec<String> {
        let line = format!("{command}\n");
        let written = self.input.write_all(line.as_bytes()).await;
        written.expect("the Go node takes commands");
        let answer = self.line().await;
        let mut words = answer.split_whitespace().map(str::to_owned);
        assert_eq!(words.next().as_deref(), Some("ok"), "{command}: {answer}");
        words.collect()
    }
}

fn start_node(machine: &Machine) -> Running {
    let tracker = TaskTracker::new();
    let tasks = Tasks::current(tracker.clone(), CancellationToken::new());
    let stop = CancellationToken::new();
    let mut node = Node::start(machine.config(), machine.env.clone(), &tasks, stop.clone());
    let view = node.view();
    let inbound = node.take_inbound().unwrap();
    let epoch = view.borrow().epoch;
    Running {
        node,
        view,
        tracker,
        stop,
        inbound,
        epoch,
        waiting: VecDeque::new(),
        seen: HashSet::new(),
    }
}

fn reported(control: &FakeControl, id: i64) -> Option<(Device, Value)> {
    let mut devices = control.devices().into_iter();
    let device = devices.find(|device| device.node_id == id)?;
    let reports = control.reports().into_iter().rev();
    let request = reports
        .chain(control.polls().into_iter().rev())
        .find(|request| {
            request["NodeKey"] == device.node_key
                && request["DiscoKey"] == device.disco_key
                && request["Hostinfo"]["NetInfo"]["PreferredDERP"] == REGION
                && request["Endpoints"]
                    .as_array()
                    .is_some_and(|all| !all.is_empty())
        })?;
    Some((device, request))
}

async fn listed(control: &FakeControl, id: i64) -> Value {
    let said = control.until(|| reported(control, id).is_some());
    within("a node to say where it is", said).await;
    let (device, request) = reported(control, id).expect("just seen");
    let mut node = peer(&device);
    node["Endpoints"] = request["Endpoints"].clone();
    node["Cap"] = request["Version"].clone();
    node
}

fn device(control: &FakeControl, id: i64) -> Device {
    let mut devices = control.devices().into_iter();
    let found = devices.find(|device| device.node_id == id);
    found.expect("a device the server knows")
}

fn datagram(packet: &[u8]) -> Option<(SocketAddrV4, SocketAddrV4, &[u8])> {
    let first = *packet.first()?;
    if first >> 4 != 4 || *packet.get(9)? != 17 {
        return None;
    }
    let segment = packet.get(usize::from(first & 0x0f) * 4..)?;
    let ip = |at: usize| <[u8; 4]>::try_from(packet.get(at..at + 4)?).ok();
    let port = |at: usize| {
        Some(u16::from_be_bytes([
            *segment.get(at)?,
            *segment.get(at + 1)?,
        ]))
    };
    Some((
        SocketAddrV4::new(ip(12)?.into(), port(0)?),
        SocketAddrV4::new(ip(16)?.into(), port(2)?),
        segment.get(8..)?,
    ))
}

fn random(length: usize) -> Vec<u8> {
    (0..length).map(|_| rand::random()).collect()
}

struct Pair {
    ours: FakeControl,
    theirs: FakeControl,
    relay: FakeRelay,
    node: Running,
    go: GoNode,
    go_home: TempDir,
    _machine: Machine,
}

impl Pair {
    async fn start(udp: &str) -> Self {
        let relay = FakeRelay::start().await;
        let ours = FakeControl::start(&[KEY]).await;
        let theirs = FakeControl::start(&[KEY]).await;
        ours.set_derp_map(relay.derp_map(REGION));
        theirs.set_derp_map(relay.derp_map(REGION));
        // Takes the first ID, so that the two nodes differ in ID and address.
        theirs.add_device("mkey:taken", "nodekey:taken", OURS_ID, "n1");

        let machine = Machine::new(&ours, "ours").with_key(KEY);
        let mut node = start_node(&machine);
        node.running().await;
        let go_home = tempfile::tempdir().unwrap();
        let go = GoNode::start(&theirs, go_home.path(), udp).await;
        let mut pair = Self {
            ours,
            theirs,
            relay,
            node,
            go,
            go_home,
            _machine: machine,
        };
        pair.introduce().await;
        pair
    }

    async fn introduce(&mut self) {
        let ours = listed(&self.ours, OURS_ID).await;
        let go = listed(&self.theirs, GO_ID).await;
        self.ours.set_peers(json!([go]));
        self.theirs.set_peers(json!([ours]));
        self.ours.refresh();
        self.theirs.refresh();
        let id = device(&self.theirs, GO_ID).stable_id;
        let shown = |view: &crate::NodeView| view.digest.peers.iter().any(|peer| peer.id == id);
        self.node.until("the Go node", shown).await;
        self.node.attach();
    }

    async fn ours_asks(&mut self, body: &[u8]) -> Duration {
        let from = SocketAddrV4::new(OURS, ASKING_PORT);
        let to = SocketAddrV4::new(GO, ECHO_PORT);
        let request = udp(&from.to_string(), &to.to_string(), body);
        let started = Instant::now();
        let node = &mut self.node;
        let asking = async {
            loop {
                assert_eq!(node.send(&request), Some(1), "the queue takes it");
                let answered = async {
                    loop {
                        let packet = node.arrived().await;
                        if datagram(&packet) == Some((to, from, body)) {
                            return;
                        }
                    }
                };
                if timeout(RESEND, answered).await.is_ok() {
                    return;
                }
            }
        };
        within("the Go node to answer ours", asking).await;
        started.elapsed()
    }

    async fn go_asks(&mut self, body: &[u8]) -> Duration {
        let asked = SocketAddrV4::new(OURS, ASKED_PORT);
        let wait = PATIENCE.as_millis();
        let command = format!("send {asked} {} {wait}", hex::encode(body));
        let answer: Vec<u8> = body.iter().rev().copied().collect();
        let started = Instant::now();
        let node = &mut self.node;
        let answering = async {
            loop {
                let packet = node.arrived().await;
                if let Some((from, to, payload)) = datagram(&packet)
                    && *from.ip() == GO
                    && to == asked
                    && payload == body
                {
                    let reply = udp(&to.to_string(), &from.to_string(), &answer);
                    assert_eq!(node.send(&reply), Some(1), "the queue takes it");
                }
            }
        };
        let heard = tokio::select! {
            heard = self.go.ask(&command) => heard,
            () = answering => unreachable!("it answers for as long as it is polled"),
        };
        assert_eq!(heard, [hex::encode(&answer)]);
        started.elapsed()
    }

    async fn exchange(&mut self) {
        self.ours_asks(&random(32)).await;
        self.go_asks(&random(32)).await;
    }

    async fn path(&self) -> PingPath {
        let pong = within("a pong", self.node.node.ping(IpAddr::V4(GO))).await;
        pong.expect("the Go node answers disco").path
    }

    async fn go_stats(&mut self) -> (u64, u64, String) {
        let ours = device(&self.ours, OURS_ID).node_key;
        let words = self.go.ask(&format!("stats {ours}")).await;
        let [rx, tx, direct, _relay] = &words[..] else {
            panic!("not stats: {words:?}");
        };
        (rx.parse().unwrap(), tx.parse().unwrap(), direct.clone())
    }

    async fn our_counts(&self) -> Traffic {
        let id = device(&self.theirs, GO_ID).stable_id;
        let traffic = within("the counters", self.node.node.traffic()).await;
        let traffic = traffic.expect("a running node").into_iter();
        let mut of_go = traffic.filter(|peer| peer.id == id);
        of_go.next().expect("counters for the Go node")
    }

    /// Lets UDP through and returns once a window passes that the relay carries nothing of.
    async fn go_direct(&mut self) {
        self.go.ask("udp on").await;
        let deadline = Instant::now() + 2 * PATIENCE;
        loop {
            let before = self.relay.counters().relayed;
            let end = Instant::now() + WINDOW;
            while Instant::now() < end {
                self.exchange().await;
                sleep(RESEND).await;
            }
            if self.relay.counters().relayed == before {
                return;
            }
            assert!(Instant::now() < deadline, "the relay still carries packets");
        }
    }

    async fn stop(self) {
        self.node.stop().await;
    }
}

#[tokio::test]
#[ignore = "needs the Go node, named by TSNODE_GO_PEER"]
async fn a_go_node_is_reached_by_the_relay_alone() {
    let mut pair = Pair::start("off").await;
    let before = pair.relay.counters().relayed;

    pair.exchange().await;

    assert!(pair.relay.counters().relayed >= before + 4);
    assert!(matches!(pair.path().await, PingPath::Relay(_)));
    assert_eq!(pair.go_stats().await.2, "-");
    pair.stop().await;
}

#[tokio::test]
#[ignore = "needs the Go node, named by TSNODE_GO_PEER"]
async fn traffic_with_a_go_node_goes_direct_and_back_to_the_relay() {
    let mut pair = Pair::start("off").await;
    pair.exchange().await;

    pair.go_direct().await;
    assert!(matches!(pair.path().await, PingPath::Direct(_)));
    assert_ne!(pair.go_stats().await.2, "-");

    pair.go.ask("udp off").await;
    let before = pair.relay.counters().relayed;
    let ours = pair.ours_asks(&random(32)).await;
    let go = pair.go_asks(&random(32)).await;
    eprintln!("after the direct path broke: ours {ours:?}, then Go's {go:?}");
    assert!(ours < BACK_TO_RELAY && go < BACK_TO_RELAY);
    assert!(pair.relay.counters().relayed >= before + 4);
    pair.stop().await;
}

#[tokio::test]
#[ignore = "needs the Go node, named by TSNODE_GO_PEER"]
async fn data_passes_after_either_node_changes_its_key() {
    let mut pair = Pair::start("on").await;
    pair.exchange().await;

    let old = device(&pair.theirs, GO_ID).node_key;
    pair.go.ask("relogin").await;
    let changed = || device(&pair.theirs, GO_ID).node_key != old;
    within("the Go node's new key", pair.theirs.until(changed)).await;
    pair.introduce().await;
    pair.exchange().await;

    let old = device(&pair.ours, OURS_ID).node_key;
    let epoch = pair.node.epoch;
    pair.ours.expire_node_key();
    let changed = || device(&pair.ours, OURS_ID).node_key != old;
    within("our new key", pair.ours.until(changed)).await;
    pair.introduce().await;
    pair.exchange().await;

    assert_eq!(pair.node.epoch, epoch, "a new key is not a new identity");
    assert_eq!(pair.ours.devices().len(), 1, "no device was added");
    assert_eq!(pair.theirs.devices().len(), 2, "no device was added");
    pair.stop().await;
}

#[tokio::test]
#[ignore = "needs the Go node, named by TSNODE_GO_PEER"]
async fn a_restarted_go_node_is_reached_again() {
    let mut pair = Pair::start("on").await;
    pair.exchange().await;
    let key = pair.go.key.clone();

    pair.go.child.kill().await.expect("the Go node ends");
    pair.go = GoNode::start(&pair.theirs, pair.go_home.path(), "on").await;
    assert_eq!(pair.go.key, key);
    pair.introduce().await;

    // Ours first: it is the end that still holds the old session.
    let ours = pair.ours_asks(&random(32)).await;
    let go = pair.go_asks(&random(32)).await;
    eprintln!("after the Go node restarted: ours {ours:?}, then Go's {go:?}");
    assert!(ours < AFTER_RESTART && go < AFTER_RESTART);
    pair.stop().await;
}

/// No tolerance: by the relay alone nothing is lost or sent twice, both ends count whole
/// `WireGuard` messages, and the counters are read with nothing on its way. Go counts what it
/// sends with the room it leaves in front of each message for a `Geneve` header.
#[tokio::test]
#[ignore = "needs the Go node, named by TSNODE_GO_PEER"]
async fn both_ends_count_the_same_bytes() {
    const ROUNDS: u64 = 20;
    const BODY: usize = 1000;
    const GO_HEADROOM: u64 = 8;
    const KEEPALIVE: u64 = 32;
    /// A request and an answer per round, and the keepalive while at rest.
    const MESSAGES: u64 = 2 * ROUNDS + 1;
    let mut pair = Pair::start("off").await;
    pair.exchange().await;
    sleep(AT_REST).await;
    let (ours, go) = (pair.our_counts().await, pair.go_stats().await);

    for _ in 0..ROUNDS {
        pair.ours_asks(&random(BODY)).await;
        pair.go_asks(&random(BODY)).await;
    }
    sleep(AT_REST).await;
    let (ours_after, go_after) = (pair.our_counts().await, pair.go_stats().await);

    let (sent, received) = (ours_after.tx - ours.tx, ours_after.rx - ours.rx);
    let (go_received, go_sent) = (go_after.0 - go.0, go_after.1 - go.1);
    assert_eq!(sent, go_received);
    assert_eq!(received + MESSAGES * GO_HEADROOM, go_sent);
    // Both send the same payloads; only the keepalive is one side's alone.
    assert!(received.abs_diff(sent) <= KEEPALIVE, "{sent} {received}");
    let least = 2 * ROUNDS * BODY as u64;
    assert!(sent >= least && received >= least, "{sent} {received}");
    pair.stop().await;
}
