//! Two nodes passing packets to each other through the relay.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use concord_common::mesh::PEERAPI_PORT;
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RecordType};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;

use super::{KEY, Machine, Net, REGION, Running, deliver, peer, syn, udp, within};
use crate::dns::{Question, address};
use crate::{BackendState, NodeView, Traffic};

const ALICE: &str = "100.64.0.1:40000";
const BOB: &str = "100.64.0.2:40000";
const SUBNET: &str = "10.9.0.0/24";
/// By the design, a caller gives up on a stopping node after this long.
const STOP_BOUND: Duration = Duration::from_secs(10);
/// Less than an ephemeral node's goodbye may take: nothing of this node waits for the server.
const PROMPT: Duration = Duration::from_secs(4);
/// More than the queue holds.
const FLOOD: usize = 4096;

async fn both_ways(a: &mut Running, b: &mut Running, what: &str) {
    let out = udp(ALICE, BOB, format!("{what}, out").as_bytes());
    let back = udp(BOB, ALICE, format!("{what}, back").as_bytes());
    deliver(a, b, &out).await;
    deliver(b, a, &back).await;
}

#[tokio::test]
async fn packets_cross_by_the_relay_both_ways() {
    let net = Net::start().await;
    let (alice, bob) = (net.machine("alice"), net.machine("bob"));
    let (mut a, mut b) = net.connect(&alice, &bob).await;
    let before = net.relay.counters().relayed;

    both_ways(&mut a, &mut b, "datagram").await;
    deliver(&a, &mut b, &syn(ALICE, "100.64.0.2:443")).await;

    assert!(net.relay.counters().relayed >= before + 3);
    a.stop().await;
    b.stop().await;
}

#[tokio::test]
async fn a_node_the_go_version_logged_in_reaches_a_device_through_the_relay() {
    let net = Net::start().await;
    let alice = Machine::new(&net.control, "test");
    alice.seed_here(include_str!("../../testdata/state-logged-in.json"));
    let (machine_key, node_key) = (alice.machine_key(), alice.node_key());
    net.control.add_device(&machine_key, &node_key, 1, "n1");
    let bob = net.machine("bob");
    let before = net.relay.counters().relayed;

    let (mut a, mut b) = net.connect(&alice, &bob).await;
    both_ways(&mut a, &mut b, "after the upgrade").await;

    assert!(net.relay.counters().relayed >= before + 2);
    assert_eq!(a.id(), "n1");
    assert!(b.peer_ids().contains(&"n1".to_owned()));
    assert_eq!(net.control.devices().len(), 2, "no device was added for it");
    assert_eq!(net.device("n1").node_key, node_key);
    assert_eq!(net.device("n1").machine_key, machine_key);
    a.stop().await;
    b.stop().await;
}

#[tokio::test]
async fn a_restarted_node_is_reached_again() {
    let net = Net::start().await;
    let (alice, bob) = (net.machine("alice"), net.machine("bob"));
    let (mut a, mut b) = net.connect(&alice, &bob).await;
    both_ways(&mut a, &mut b, "first run").await;

    a.stop().await;
    let mut a = alice.start();
    a.running().await;
    net.introduce(&mut a, &mut b).await;

    both_ways(&mut a, &mut b, "second run").await;
    a.stop().await;
    b.stop().await;
}

#[tokio::test]
async fn nodes_without_a_udp_socket_meet_at_the_relay() {
    let net = Net::start().await;
    let (alice, bob) = (net.machine("alice"), net.machine("bob"));
    alice.env.refuse_udp();
    bob.env.refuse_udp();
    let (mut a, mut b) = net.connect(&alice, &bob).await;

    both_ways(&mut a, &mut b, "relayed").await;
    a.stop().await;
    b.stop().await;
}

#[tokio::test]
async fn the_relay_dropping_its_connections_heals() {
    let net = Net::start().await;
    let (alice, bob) = (net.machine("alice"), net.machine("bob"));
    let (mut a, mut b) = net.connect(&alice, &bob).await;
    both_ways(&mut a, &mut b, "before").await;
    let handshakes = net.relay.counters().handshakes;

    net.relay.drop_connections();
    let back = net
        .relay
        .until(|| net.relay.counters().handshakes >= handshakes + 2);
    within("both back at the relay", back).await;

    both_ways(&mut a, &mut b, "after").await;
    a.stop().await;
    b.stop().await;
}

#[tokio::test]
async fn the_access_rules_refuse_what_they_do_not_allow_and_let_an_answer_back() {
    let net = Net::start().await;
    net.control.set_packet_filter(json!([{
        "SrcIPs": ["100.64.0.1"],
        "DstPorts": [{ "IP": "100.64.0.2", "Ports": { "First": 80, "Last": 80 } }],
    }]));
    let (alice, bob) = (net.machine("alice"), net.machine("bob"));
    let (mut a, mut b) = net.connect(&alice, &bob).await;
    let taken = Some(1);

    // The session is up first, so that nothing is lost waiting for it. Then each refused packet
    // goes ahead of an allowed one on the same path, and `deliver` fails if it arrives.
    deliver(&a, &mut b, &udp(ALICE, "100.64.0.2:80", b"hello")).await;
    assert_eq!(a.send(&udp(ALICE, "100.64.0.2:53", b"no rule")), taken);
    assert_eq!(a.send(&syn(ALICE, "100.64.0.2:22")), taken);
    deliver(&a, &mut b, &syn(ALICE, "100.64.0.2:80")).await;
    deliver(&a, &mut b, &udp(ALICE, "100.64.0.2:80", b"ask")).await;
    deliver(&b, &mut a, &udp("100.64.0.2:80", ALICE, b"answer")).await;

    assert_eq!(b.send(&udp("100.64.0.2:9999", ALICE, b"unasked")), taken);
    assert_eq!(b.send(&syn(BOB, "100.64.0.1:80")), taken);
    deliver(&b, &mut a, &udp("100.64.0.2:80", ALICE, b"answer again")).await;
    a.stop().await;
    b.stop().await;
}

fn a_query(name: &str) -> Vec<u8> {
    let mut query = Message::new(7, MessageType::Query, OpCode::Query);
    let name = Name::from_ascii(name).unwrap();
    query.add_query(Query::query(name, RecordType::A));
    query.to_vec().unwrap()
}

/// The code and the data of an answer.
fn read(reply: &[u8]) -> (ResponseCode, Vec<String>) {
    let reply = Message::from_vec(reply).unwrap();
    let data = reply.answers.iter().map(|record| record.data.to_string());
    (reply.metadata.response_code, data.collect())
}

/// What `node` answers for the A records of `name`.
pub(super) async fn a_records(node: &Running, name: &str) -> (ResponseCode, Vec<String>) {
    let asked = node.node.query_dns(a_query(name));
    read(&within("an answer", asked).await.unwrap())
}

fn nxdomain() -> (ResponseCode, Vec<String>) {
    (ResponseCode::NXDomain, Vec::new())
}

pub(super) fn found(address: &str) -> (ResponseCode, Vec<String>) {
    (ResponseCode::NoError, vec![address.to_owned()])
}

#[tokio::test]
async fn a_peers_name_is_answered_from_the_tailnets_own_records() {
    let net = Net::start().await;
    net.control.set_dns(json!({ "Proxied": true }));
    let (alice, bob) = (net.machine("alice"), net.machine("bob"));
    let (a, b) = net.connect(&alice, &bob).await;

    let answer = a_records(&a, "bob.fake.test").await;

    assert_eq!(
        answer,
        (ResponseCode::NoError, vec!["100.64.0.2".to_owned()])
    );
    a.stop().await;
    b.stop().await;
}

#[tokio::test]
async fn a_name_no_route_covers_does_not_exist() {
    let net = Net::start().await;
    net.control.set_dns(json!({ "Proxied": true }));
    let machine = net.machine("alice");
    let mut node = machine.start();
    node.running().await;

    let answer = a_records(&node, "host.example.com").await;

    assert_eq!(answer, (ResponseCode::NXDomain, Vec::new()));
    node.stop().await;
}

#[tokio::test]
async fn a_withdrawn_route_stops_at_once() {
    let net = Net::start().await;
    let (mut alice, bob) = (net.machine("alice"), net.machine("bob"));
    alice.accept_routes = true;
    let (mut a, b) = net.connect(&alice, &bob).await;

    let devices = [net.device(&a.id()), net.device(&b.id())];
    let plain = peer(&devices[1]);
    let mut router = plain.clone();
    router["AllowedIPs"] = json!(["100.64.0.2/32", SUBNET]);
    router["PrimaryRoutes"] = json!([SUBNET]);
    net.control
        .set_peers(Value::Array(vec![peer(&devices[0]), router]));
    net.control.refresh();
    let routed = |view: &NodeView| view.digest.peers.iter().any(|p| p.routes == [SUBNET]);
    a.until("the route", routed).await;
    let from_subnet = |what: &[u8]| udp("10.9.0.7:80", ALICE, what);
    deliver(&b, &mut a, &from_subnet(b"routed")).await;

    net.control.push(json!({ "PeersChanged": [plain] }));
    let unrouted = |view: &NodeView| view.digest.peers.iter().all(|p| p.routes.is_empty());
    a.until("the route to go", unrouted).await;

    assert_eq!(b.send(&from_subnet(b"withdrawn")), Some(1));
    deliver(&b, &mut a, &udp(BOB, ALICE, b"its own address")).await;
    a.stop().await;
    b.stop().await;
}

#[tokio::test]
async fn a_withdrawn_peer_stops_at_once() {
    let net = Net::start().await;
    let (alice, bob) = (net.machine("alice"), net.machine("bob"));
    let (mut a, mut b) = net.connect(&alice, &bob).await;
    both_ways(&mut a, &mut b, "before").await;
    let gone = net.device(&b.id());

    net.control.push(json!({ "PeersRemoved": [gone.node_id] }));
    let alone = |view: &NodeView| view.digest.peers.iter().all(|p| p.id != gone.stable_id);
    a.until("the peer to go", alone).await;
    assert_eq!(a.send(&udp(ALICE, BOB, b"to a peer no more")), Some(1));
    assert_eq!(b.send(&udp(BOB, ALICE, b"from a peer no more")), Some(1));

    net.control.push(json!({ "PeersChanged": [peer(&gone)] }));
    let listed = |view: &NodeView| view.digest.peers.iter().any(|p| p.id == gone.stable_id);
    a.until("the peer to come back", listed).await;

    // Either withheld packet would arrive ahead of these.
    both_ways(&mut a, &mut b, "after").await;
    a.stop().await;
    b.stop().await;
}

#[tokio::test]
async fn an_identity_change_bumps_the_epoch_and_closes_the_old_queues() {
    let net = Net::start().await;
    let (alice, bob) = (net.machine("alice"), net.machine("bob"));
    let (mut a, mut b) = net.connect(&alice, &bob).await;
    both_ways(&mut a, &mut b, "the first identity").await;
    let (old_a, old_b) = (a.epoch, b.epoch);

    net.control.set_user(2, "other@fake.test");
    a.until("a new identity", |view| view.epoch > old_a).await;
    b.until("a new identity", |view| view.epoch > old_b).await;

    assert_eq!(a.send(&udp(ALICE, BOB, b"from the old identity")), None);
    assert!(!a.inbound.open(old_a));
    a.attach();
    b.attach();
    both_ways(&mut a, &mut b, "the second identity").await;
    a.stop().await;
    b.stop().await;
}

#[tokio::test]
async fn an_exchange_under_way_outlasts_new_node_keys() {
    let net = Net::start().await;
    net.control.set_packet_filter(json!([{
        "SrcIPs": ["100.64.0.1"],
        "DstPorts": [{ "IP": "100.64.0.2", "Ports": { "First": 80, "Last": 80 } }],
    }]));
    let (alice, bob) = (net.machine("alice"), net.machine("bob"));
    let (mut a, mut b) = net.connect(&alice, &bob).await;
    deliver(&a, &mut b, &udp(ALICE, "100.64.0.2:80", b"ask")).await;
    let ids = [a.id(), b.id()];
    let keys = || ids.each_ref().map(|id| net.device(id).node_key);
    let old = keys();

    net.control.expire_node_key();
    let renewed = net
        .control
        .until(|| keys().iter().zip(&old).all(|(now, old)| now != old));
    within("new node keys", renewed).await;
    let epochs = [a.running().await.epoch, b.running().await.epoch];
    net.introduce(&mut a, &mut b).await;

    // No rule lets this in but the question from before.
    deliver(&b, &mut a, &udp("100.64.0.2:80", ALICE, b"answer")).await;
    assert_eq!(epochs, [a.epoch, b.epoch]);
    a.stop().await;
    b.stop().await;
}

/// Sends until the queue takes no more. Nothing drains it meanwhile: the test does not yield.
fn fill(node: &Running) {
    let packet = udp(ALICE, BOB, &[0; 1200]);
    let full = (0..FLOOD).any(|_| node.send(&packet) == Some(0));
    assert!(full, "the queue took {FLOOD} packets");
}

#[tokio::test]
async fn a_node_with_a_full_queue_stops_without_waiting_for_anyone() {
    let net = Net::start().await;
    let (alice, bob) = (net.machine("alice"), net.machine("bob"));
    let (mut a, mut b) = net.connect(&alice, &bob).await;
    both_ways(&mut a, &mut b, "before").await;

    net.relay.pause();
    net.control.set_silent(true);
    fill(&a);
    a.stop.cancel();
    a.tracker.close();

    let stopped = timeout(PROMPT, a.tracker.wait()).await;
    assert!(stopped.is_ok(), "still running after {PROMPT:?}");
}

#[tokio::test]
async fn an_ephemeral_node_with_a_full_queue_and_a_silent_server_stops_in_time() {
    let net = Net::start().await;
    let mut alice = Machine::new(&net.control, "alice").with_key(KEY);
    alice.ephemeral = true;
    let bob = net.machine("bob");
    let (a, _b) = net.connect(&alice, &bob).await;
    assert_eq!(a.view.borrow().digest.state, BackendState::Running);

    net.relay.pause();
    net.control.set_silent(true);
    fill(&a);
    a.stop.cancel();
    a.tracker.close();

    let stopped = timeout(STOP_BOUND, a.tracker.wait()).await;
    assert!(stopped.is_ok(), "still running after {STOP_BOUND:?}");
}

#[tokio::test]
async fn a_stopping_node_carries_nothing_while_its_goodbye_waits() {
    let net = Net::start().await;
    let mut alice = Machine::new(&net.control, "alice").with_key(KEY);
    alice.ephemeral = true;
    let bob = net.machine("bob");
    let (mut a, mut b) = net.connect(&alice, &bob).await;
    both_ways(&mut a, &mut b, "before").await;

    net.control.set_silent(true);
    a.stop.cancel();
    a.tracker.close();
    tokio::time::sleep(Duration::from_millis(300)).await;
    b.send(&udp(BOB, ALICE, b"late"));

    let late = timeout(Duration::from_secs(1), a.arrived()).await;
    assert!(late.is_err(), "{late:?}");
    assert!(!a.tracker.is_empty(), "the goodbye still waits");
    b.stop().await;
}

#[tokio::test]
async fn a_stopped_node_answers_no_query() {
    let net = Net::start().await;
    let mut a = net.machine("alice").start();
    a.running().await;
    let asked = a.node.query_dns(vec![0; 12]);
    a.stop.cancel();
    let kind = asked.await.err().map(|err| err.kind());
    assert_eq!(kind, Some(std::io::ErrorKind::NotConnected));
    a.stop().await;
}

/// A split route's server that answers over TCP alone, and only once `release` holds. Each query
/// it reads is reported.
async fn held_resolver(
    release: watch::Receiver<bool>,
) -> (SocketAddr, mpsc::UnboundedReceiver<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap();
    let (asked, heard) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let (asked, mut release) = (asked.clone(), release.clone());
            tokio::spawn(async move {
                let Ok(length) = stream.read_u16().await else {
                    return;
                };
                let mut query = vec![0; usize::from(length)];
                if stream.read_exact(&mut query).await.is_err() {
                    return;
                }
                let _ = asked.send(());
                if release.wait_for(|&go| go).await.is_err() {
                    return;
                }
                let question = Question::read(&query).unwrap();
                let record = address("10.3.0.8".parse().unwrap());
                let reply = question
                    .reply(ResponseCode::NoError, [record], None)
                    .unwrap();
                let length = u16::try_from(reply.len()).unwrap();
                let framed = [&length.to_be_bytes()[..], &reply].concat();
                // The node may have stopped waiting.
                let _ = stream.write_all(&framed).await;
            });
        }
    });
    (at, heard)
}

/// A tailnet's DNS with one split route, for `corp.example`.
fn split_dns(server: SocketAddr) -> Value {
    let routes = json!({ "corp.example.": [{ "Addr": server.to_string() }] });
    json!({ "Proxied": true, "Routes": routes })
}

#[tokio::test]
async fn a_query_under_way_outlasts_the_route_it_took() {
    let net = Net::start().await;
    let (release, held) = watch::channel(false);
    let (server, mut asked) = held_resolver(held).await;
    net.control.set_dns(split_dns(server));
    let machine = net.machine("alice");
    let mut node = machine.start();
    node.running().await;
    assert_eq!(a_records(&node, "host.example.com").await, nxdomain());

    let in_flight = tokio::spawn(node.node.query_dns(a_query("db.corp.example")));
    within("the server to be asked", asked.recv())
        .await
        .unwrap();
    net.control.set_dns(json!({ "Proxied": true }));
    net.control.refresh();
    assert_eq!(a_records(&node, "host.example.com").await, nxdomain());
    let withdrawn = |view: &NodeView| view.digest.dns.forward.is_empty();
    node.until("the route to go", withdrawn).await;

    release.send_replace(true);
    let reply = within("the answer", in_flight).await.unwrap().unwrap();
    assert_eq!(read(&reply), found("10.3.0.8"));
    assert_eq!(a_records(&node, "db.corp.example").await, nxdomain());
    assert_eq!(a_records(&node, "host.example.com").await, nxdomain());
    assert!(asked.try_recv().is_err(), "a withdrawn server was asked");
    node.stop().await;
}

#[tokio::test]
async fn a_query_waiting_for_a_server_ends_with_the_node() {
    let net = Net::start().await;
    let (_release, held) = watch::channel(false);
    let (server, mut asked) = held_resolver(held).await;
    net.control.set_dns(split_dns(server));
    let machine = net.machine("alice");
    let mut node = machine.start();
    node.running().await;

    let in_flight = tokio::spawn(node.node.query_dns(a_query("db.corp.example")));
    within("the server to be asked", asked.recv())
        .await
        .unwrap();
    node.stop.cancel();

    let ended = within("the query to end", in_flight).await.unwrap();
    let kind = ended.err().map(|err| err.kind());
    assert_eq!(kind, Some(io::ErrorKind::NotConnected));
    node.stop().await;
}

#[tokio::test]
async fn a_change_of_network_replaces_the_relay_connection() {
    let net = Net::start().await;
    let (alice, bob) = (net.machine("alice"), net.machine("bob"));
    let (mut a, mut b) = net.connect(&alice, &bob).await;
    both_ways(&mut a, &mut b, "the old network").await;
    let handshakes = net.relay.counters().handshakes;

    a.node.link_changed();
    let again = net
        .relay
        .until(|| net.relay.counters().handshakes > handshakes);
    within("a new relay connection", again).await;

    both_ways(&mut a, &mut b, "the new network").await;
    a.stop().await;
    b.stop().await;
}

#[tokio::test]
async fn a_change_of_network_before_the_node_has_started_does_not_hold_it_up() {
    let net = Net::start().await;
    let (alice, bob) = (net.machine("alice"), net.machine("bob"));
    let mut a = alice.start();
    // No task of the node's has run yet.
    a.node.link_changed();
    a.node.link_changed();
    a.running().await;
    let mut b = bob.start();
    b.running().await;
    net.introduce(&mut a, &mut b).await;

    both_ways(&mut a, &mut b, "after the change").await;
    a.stop().await;
    b.stop().await;
}

#[tokio::test]
async fn a_change_of_network_around_a_stop_is_harmless() {
    let net = Net::start().await;
    let machine = net.machine("alice");
    for started in [false, true] {
        let mut a = machine.start();
        a.node.link_changed();
        if started {
            a.running().await;
            a.node.link_changed();
        }

        a.stop.cancel();
        a.node.link_changed();
        a.tracker.close();
        within("the node to stop", a.tracker.wait()).await;
        a.node.link_changed();
        assert!(
            a.ended.try_recv().is_err(),
            "a stopped node gives no reason"
        );
    }
}

#[tokio::test]
async fn a_node_stopped_while_starting_reports_nothing_more() {
    let net = Net::start().await;
    let control = &net.control;
    for stage in [
        "at once",
        "at a silent server",
        "as it registers",
        "as it polls",
    ] {
        let machine = net.machine("alice");
        let registrations = control.registrations().len();
        let polls = control.polls().len();
        control.set_silent(stage == "at a silent server");
        let mut a = machine.start();
        match stage {
            "at a silent server" => {
                let dialed = machine.env.until(|| !machine.env.dialed().is_empty());
                within(stage, dialed).await;
            }
            "as it registers" => {
                let asked = control.until(|| control.registrations().len() > registrations);
                within(stage, asked).await;
            }
            "as it polls" => {
                let asked = control.until(|| control.polls().len() > polls);
                within(stage, asked).await;
            }
            _ => {}
        }

        a.stop.cancel();
        a.tracker.close();
        within("the node to stop", a.tracker.wait()).await;
        assert!(
            a.view.has_changed().is_err(),
            "{stage}: it can still report"
        );
        assert!(a.ended.try_recv().is_err(), "{stage}: it gave a reason");
    }
}

const EXIT: &str = "100.64.0.50";

/// A peer that offers to be an exit node, with no node behind it.
fn exit_peer() -> Value {
    json!({
        "ID": 50,
        "StableID": "exit",
        "Name": "exit.fake.test.",
        "User": 1,
        "Key": format!("nodekey:{}", "5".repeat(64)),
        "Addresses": ["100.64.0.50/32"],
        "AllowedIPs": ["100.64.0.50/32", "0.0.0.0/0", "::/0"],
        "Online": true,
        "MachineAuthorized": true,
    })
}

#[tokio::test]
async fn the_first_running_digest_has_the_configured_exit_node() {
    let net = Net::start().await;
    net.control.set_peers(json!([exit_peer()]));
    let mut machine = net.machine("alice");
    EXIT.clone_into(&mut machine.exit_node);
    let mut node = machine.start();

    let running = |view: &NodeView| view.digest.state == BackendState::Running;
    let first = node.until("the node to run", running).await;

    assert_eq!(first.digest.exit_node, "exit");
    assert!(first.digest.exit_wanted);
    node.stop().await;
}

#[tokio::test]
async fn an_exit_node_left_to_the_node_is_chosen_once_a_relay_answers() {
    let net = Net::start().await;
    let mut peer = exit_peer();
    peer["CapMap"] = json!({ "suggest-exit-node": null });
    net.control.set_peers(json!([peer]));
    let mut machine = net.machine("alice");
    "auto:any".clone_into(&mut machine.exit_node);
    let mut node = machine.start();

    let running = |view: &NodeView| view.digest.state == BackendState::Running;
    let first = node.until("the node to run", running).await;
    assert!(first.digest.exit_wanted);
    assert_eq!(first.digest.exit_node, "");
    let chosen = |view: &NodeView| view.digest.exit_node == "exit";
    node.until("an exit node", chosen).await;
    node.stop().await;
}

/// Sends the packet and lets the node's clock jump by `seconds`.
async fn try_again(node: &Running, packet: &[u8], seconds: u64) {
    assert!(node.send(packet).is_some());
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(seconds)).await;
    tokio::time::resume();
    tokio::time::sleep(Duration::from_millis(50)).await;
}

#[tokio::test]
async fn an_exit_node_is_chosen_after_an_outage_while_an_application_goes_on_trying() {
    let net = Net::start().await;
    let mut peer = exit_peer();
    peer["CapMap"] = json!({ "suggest-exit-node": null });
    net.control.set_peers(json!([peer]));
    let mut machine = net.machine("alice");
    "auto:any".clone_into(&mut machine.exit_node);
    let mut relays = net.relay.derp_map(REGION);
    let relay = &mut relays["Regions"][REGION.to_string()]["Nodes"][0];
    relay["HostName"] = json!("relay.test");
    relay.as_object_mut().unwrap().remove("IPv4");
    net.control.set_derp_map(relays);
    let home = [Ipv4Addr::LOCALHOST.into()];
    machine.env.set_host("relay.test", &home);
    machine.env.refuse("relay.test");

    let mut node = machine.start();
    node.running().await;
    node.attach();
    let own = node.view.borrow().addrs[0];
    let packet = udp(&format!("{own}:5000"), "198.51.100.9:53", b"?");
    let chosen = |node: &Running| node.view.borrow().digest.exit_node == "exit";
    // Longer than a node without traffic goes on looking for relays.
    for _ in 0..12 {
        try_again(&node, &packet, 5).await;
    }
    machine.env.unblock("relay.test");
    // Each jump is past the wait before the next connection and past the end of a check, so the
    // relay is reached again and no check that its loss asked for has seen that.
    for _ in 0..2 {
        try_again(&node, &packet, 8).await;
    }
    assert!(!chosen(&node));
    // A check asks the relay between its third second and its fifth.
    for _ in 0..80 {
        if chosen(&node) {
            break;
        }
        try_again(&node, &packet, 1).await;
    }
    assert!(chosen(&node));
    node.stop().await;
}

#[tokio::test]
async fn the_configured_exit_node_comes_back_after_a_logout() {
    let net = Net::start().await;
    net.control.set_peers(json!([exit_peer()]));
    let mut machine = net.machine("alice");
    EXIT.clone_into(&mut machine.exit_node);
    let mut node = machine.start();
    assert_eq!(node.running().await.digest.exit_node, "exit");

    within("logout", node.node.logout()).await.unwrap();
    node.link().await;
    assert_eq!(node.view.borrow().digest.exit_node, "");
    net.control.approve();

    assert_eq!(node.running().await.digest.exit_node, "exit");
    node.stop().await;
}

async fn traffic_with(node: &Running, id: &str) -> Traffic {
    let all = within("the counts", node.node.traffic()).await.unwrap();
    let found = all.into_iter().find(|peer| peer.id == id);
    found.expect("a count for the peer")
}

#[tokio::test]
async fn traffic_is_counted_by_peer_and_leaves_the_digest_as_it_was() {
    let net = Net::start().await;
    let (alice, bob) = (net.machine("alice"), net.machine("bob"));
    let (mut a, mut b) = net.connect(&alice, &bob).await;
    both_ways(&mut a, &mut b, "the handshake").await;
    let bob_id = b.id();
    let digest = a.view.borrow().digest.clone();
    let before = traffic_with(&a, &bob_id).await;

    let payload = [0; 1000];
    deliver(&a, &mut b, &udp(ALICE, BOB, &payload)).await;
    deliver(&b, &mut a, &udp(BOB, ALICE, &payload)).await;

    let after = traffic_with(&a, &bob_id).await;
    assert!(after.tx >= before.tx + 1000, "{before:?}, {after:?}");
    assert!(after.rx >= before.rx + 1000, "{before:?}, {after:?}");
    assert_eq!(a.view.borrow().digest, digest);
    a.stop().await;
    b.stop().await;
}

#[tokio::test]
async fn a_peers_peerapi_request_is_served_on_the_connection_handed_in() {
    let net = Net::start().await;
    let (alice, bob) = (net.machine("alice"), net.machine("bob"));
    let (a, b) = net.connect(&alice, &bob).await;
    let services = net.control.polls()[0]["Hostinfo"]["Services"].clone();
    let listens = json!({ "Proto": "peerapi4", "Port": PEERAPI_PORT });
    assert!(
        services.as_array().unwrap().contains(&listens),
        "{services}"
    );

    let (mut near, far) = tokio::io::duplex(1 << 16);
    let from: IpAddr = "100.64.0.2".parse().unwrap();
    a.node.serve_peerapi(Box::new(far), from);
    let request = b"GET / HTTP/1.1\r\nHost: peer\r\nConnection: close\r\n\r\n";
    near.write_all(request).await.unwrap();
    let mut response = String::new();
    let read = near.read_to_string(&mut response);
    within("the response", read).await.unwrap();

    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
    assert!(response.contains("This is a Tailscale node."), "{response}");

    let (mut near, far) = tokio::io::duplex(64);
    let stranger: IpAddr = "100.64.0.99".parse().unwrap();
    a.node.serve_peerapi(Box::new(far), stranger);
    let mut nothing = Vec::new();
    let read = near.read_to_end(&mut nothing);
    assert_eq!(within("the refusal", read).await.unwrap(), 0);
    a.stop().await;
    b.stop().await;
}

#[tokio::test]
async fn a_hosted_service_is_reached_by_name_without_accept_routes() {
    const SERVICE: &str = "100.100.20.5";
    let net = Net::start().await;
    // What makes a node take packets for the service; the server has one such field for both.
    let hosted = json!({ "service-host": [{ "svc:web": [SERVICE] }] });
    net.control.set_own_field("CapMap", hosted);
    let record = json!({ "Name": "web.fake.test.", "Value": SERVICE });
    net.control
        .set_dns(json!({ "Proxied": true, "ExtraRecords": [record] }));
    let (alice, bob) = (net.machine("alice"), net.machine("bob"));
    let (mut a, mut b) = net.connect(&alice, &bob).await;

    let devices = [net.device(&a.id()), net.device(&b.id())];
    let mut hosting = peer(&devices[1]);
    let service = format!("{SERVICE}/32");
    hosting["AllowedIPs"] = json!(["100.64.0.2/32", service, SUBNET]);
    hosting["PrimaryRoutes"] = json!([service, SUBNET]);
    net.control
        .set_peers(Value::Array(vec![peer(&devices[0]), hosting]));
    net.control.refresh();
    let address: IpAddr = SERVICE.parse().unwrap();
    let hosts = |view: &NodeView| {
        let mut peers = view.digest.peers.iter();
        peers.any(|peer| peer.hosted_addrs == [address])
    };
    let view = a.until("the service", hosts).await;
    let bob_id = b.id();
    let listed = view.digest.peers.iter().find(|peer| peer.id == bob_id);
    let listed = listed.unwrap();
    assert_eq!(listed.addrs, ["100.64.0.2".parse::<IpAddr>().unwrap()]);
    assert!(listed.routes.is_empty(), "{listed:?}");

    assert_eq!(a_records(&a, "web.fake.test").await, found(SERVICE));
    let to = format!("{SERVICE}:80");
    deliver(&a, &mut b, &udp(ALICE, &to, b"to the service")).await;
    a.stop().await;
    b.stop().await;
}

/// The status and body of one request on a `PeerAPI` connection that stays open.
async fn request(stream: &mut (impl AsyncRead + AsyncWrite + Unpin), path: &str) -> (u16, Vec<u8>) {
    let request = format!("GET {path} HTTP/1.1\r\nHost: peer\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.unwrap());
    }
    let head = String::from_utf8(head).unwrap().to_ascii_lowercase();
    let (_, length) = head.split_once("content-length: ").unwrap();
    let length = length.split("\r\n").next().unwrap().parse().unwrap();
    let mut body = vec![0; length];
    stream.read_exact(&mut body).await.unwrap();
    (head.split(' ').nth(1).unwrap().parse().unwrap(), body)
}

#[tokio::test]
async fn a_peerapi_connection_goes_by_the_map_in_force_at_each_query() {
    let net = Net::start().await;
    let (alice, bob) = (net.machine("alice"), net.machine("bob"));
    let (a, b) = net.connect(&alice, &bob).await;
    let (mut near, far) = tokio::io::duplex(1 << 16);
    a.node
        .serve_peerapi(Box::new(far), "100.64.0.2".parse().unwrap());
    let mut query = Message::new(7, MessageType::Query, OpCode::Query);
    let name = Name::from_ascii("db.corp.example").unwrap();
    query.add_query(Query::query(name, RecordType::A));
    let query = URL_SAFE_NO_PAD.encode(query.to_vec().unwrap());
    let path = format!("/dns-query?dns={query}");

    // The device has no DNS server, so a name that may be asked for fails.
    assert_eq!(request(&mut near, &path).await.0, 500);
    net.control
        .set_dns(json!({ "ExitNodeFilteredSet": [".corp.example"] }));
    net.control.refresh();
    let refused = async {
        loop {
            let (status, body) = request(&mut near, &path).await;
            if status == 200 {
                return Message::from_vec(&body).unwrap();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let refused = within("the new map to count", refused).await;
    assert_eq!(refused.metadata.response_code, ResponseCode::Refused);
    a.stop().await;
    b.stop().await;
}
