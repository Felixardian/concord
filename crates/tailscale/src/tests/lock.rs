//! Tailnet Lock: the chain taken from the server or already on disk, and what may lift it.

use std::fs;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::prelude::BASE64_STANDARD;
use concord_common::mesh::MeshLoginBy;
use concord_platform::HomeDir;
use serde_json::{Value, json};

use super::{KEY, Machine, Running, within};
use crate::NodeError;
use crate::lock::{Authority, store};
use crate::testing::FakeControl;

/// Updates and signatures Go made.
const VECTORS: &str = include_str!("../../testdata/lock-vectors.json");
/// The directory a Go node kept under Tailnet Lock, and the state file of that run.
const STORES: &str = include_str!("../../testdata/lock-stores.json");
const GO_LOCK: &str = include_str!("../../testdata/state-lock.json");
const GO_PROFILE: &str = "893c";
const CAPABILITY: &str = "https://tailscale.com/cap/tailnet-lock";
const LOCKED_OUT: &str = "locked out by Tailnet Lock";
const UNCHECKED: &str = "peers are not checked yet";
const SIGNED: &str = "n-signed";
const UNSIGNED: &str = "n-unsigned";

fn json_of(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

fn bytes(value: &Value) -> Vec<u8> {
    BASE64_STANDARD.decode(value.as_str().unwrap()).unwrap()
}

fn entry(id: i64, stable_id: &str, key: &str, signature: Option<&Value>) -> Value {
    let address = format!("100.64.0.{id}/32");
    let mut peer = json!({
        "ID": id,
        "StableID": stable_id,
        "Name": format!("{stable_id}.fake.test."),
        "User": 1,
        "Key": key,
        "Addresses": [address],
        "AllowedIPs": [address],
        "MachineAuthorized": true,
    });
    if let Some(signature) = signature {
        peer["KeySignature"] = signature.clone();
    }
    peer
}

fn unsigned() -> Value {
    let key = format!("nodekey:{}", "11".repeat(32));
    entry(3, UNSIGNED, &key, None)
}

/// A server that knows Go's node and two peers, one signed by a key the vectors' chain trusts.
async fn server() -> (FakeControl, Machine) {
    let control = FakeControl::start(&[KEY]).await;
    let machine = Machine::new(&control, "test");
    machine.seed_here(GO_LOCK);
    control.add_device(&machine.machine_key(), &machine.node_key(), 1, "n1");
    let direct = &json_of(VECTORS)["signatures"][0];
    let node = direct["node"].as_str().unwrap();
    let signed = entry(2, SIGNED, node, Some(&direct["signature"]));
    control.set_peers_for(&machine.node_key(), json!([signed, unsigned()]));
    (control, machine)
}

/// Has the server hand out `genesis`, and then the rest of the vectors' chain.
fn serve_chain(control: &FakeControl, genesis: &Value) {
    let vectors = json_of(VECTORS);
    let head = &vectors["head"];
    let chain = vectors["chain"].as_array().unwrap();
    let rest: Vec<&Value> = chain[1..].iter().map(|item| &item["bytes"]).collect();
    control.answer_lock("bootstrap", json!({ "GenesisAUM": genesis }));
    let ancestors = [&chain[0]["hash"]];
    let offer = json!({ "Head": head, "Ancestors": ancestors, "MissingAUMs": rest });
    control.answer_lock("sync/offer", offer);
    control.answer_lock("sync/send", json!({ "Head": head }));
}

fn lock_calls(control: &FakeControl) -> Vec<String> {
    let requests = control.lock_requests();
    requests.into_iter().map(|(what, _)| what).collect()
}

fn announce(control: &FakeControl, head: &Value) {
    control.set_field("TKAInfo", json!({ "Head": head }));
}

fn lock_dir(machine: &Machine) -> PathBuf {
    machine
        .home
        .path()
        .join("tailscale/tka-profiles")
        .join(GO_PROFILE)
}

/// Puts the vectors' chain where the profile's authority is kept.
fn keep_chain(machine: &Machine) {
    let vectors = json_of(VECTORS);
    let chain = vectors["chain"].as_array().unwrap();
    let chain: Vec<Vec<u8>> = chain.iter().map(|item| bytes(&item["bytes"])).collect();
    let mut authority = Authority::bootstrap(&chain[0]).expect("a genesis");
    let mut added = vec![authority.head()];
    added.extend(authority.advance(&chain[1..]).expect("its updates"));
    let home = HomeDir::new(machine.home.path());
    let dir = store::directory(Path::new("tailscale"), GO_PROFILE);
    store::write(&home, &dir, &authority, &added, 0).expect("a lock directory");
}

/// Puts the directory Go wrote where it was.
fn keep_go_chain(machine: &Machine) {
    let stores = json_of(STORES);
    for (file, content) in stores["lock"].as_object().unwrap() {
        let path = lock_dir(machine).join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes(content)).unwrap();
    }
}

fn files(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in fs::read_dir(dir).into_iter().flatten() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(files(&path));
        } else {
            found.push(path);
        }
    }
    found.sort();
    found
}

/// Only the signed peer is there, and the node says that it is not signed itself.
async fn refuses_the_unsigned(node: &mut Running) {
    let view = node.running().await;
    assert_eq!(node.peer_ids(), [SIGNED]);
    let complaint = view.complaint.expect("this node is not signed");
    assert!(complaint.contains(LOCKED_OUT), "{complaint}");
}

#[tokio::test]
async fn a_peer_without_a_signature_is_refused() {
    let (control, machine) = server().await;
    keep_chain(&machine);
    announce(&control, &json_of(VECTORS)["head"]);
    let mut node = machine.start();

    refuses_the_unsigned(&mut node).await;
    node.stop().await;
}

#[tokio::test]
async fn lock_state_on_disk_holds_over_restarts_while_the_server_says_nothing() {
    let (_control, machine) = server().await;
    keep_chain(&machine);
    let kept = files(&lock_dir(&machine));
    let mut node = machine.start();
    refuses_the_unsigned(&mut node).await;
    node.stop().await;

    let mut node = machine.start();

    refuses_the_unsigned(&mut node).await;
    assert_eq!(files(&lock_dir(&machine)), kept);
    node.stop().await;
}

#[tokio::test]
async fn a_lock_directory_go_wrote_keeps_unsigned_peers_out() {
    let (control, machine) = server().await;
    keep_go_chain(&machine);
    announce(&control, &json_of(STORES)["head"]);
    let mut node = machine.start();

    let view = node.running().await;

    // Neither peer is signed by the key Go's run trusted.
    assert!(node.peer_ids().is_empty(), "{:?}", node.peer_ids());
    let complaint = view.complaint.expect("this node is not signed");
    assert!(complaint.contains(LOCKED_OUT), "{complaint}");
    node.stop().await;
}

#[tokio::test]
async fn an_announced_disablement_without_the_secret_keeps_the_lock() {
    let (control, machine) = server().await;
    keep_chain(&machine);
    control.set_field("TKAInfo", json!({ "Disabled": true }));
    let kept = files(&lock_dir(&machine));
    let mut node = machine.start();

    refuses_the_unsigned(&mut node).await;

    assert_eq!(files(&lock_dir(&machine)), kept);
    node.stop().await;
}

#[tokio::test]
async fn a_first_sync_that_fails_keeps_the_peers_and_says_why() {
    let control = FakeControl::start(&[KEY]).await;
    control.set_peers(json!([unsigned()]));
    control.set_own_field("CapMap", json!({ (CAPABILITY): null }));
    announce(&control, &json_of(VECTORS)["head"]);
    let machine = Machine::new(&control, "test").with_key(KEY);
    let mut node = machine.start();

    let view = node.running().await;

    assert_eq!(node.peer_ids(), [UNSIGNED]);
    let complaint = view.complaint.expect("the lock is on and unchecked");
    assert!(complaint.contains(UNCHECKED), "{complaint}");
    let kept = files(&machine.home.path().join("tailscale/tka-profiles"));
    assert!(kept.is_empty(), "{kept:?}");
    node.stop().await;
}

#[tokio::test]
async fn a_lock_directory_that_cannot_be_read_ends_the_node() {
    let (_control, machine) = server().await;
    keep_chain(&machine);
    for file in files(&lock_dir(&machine)) {
        fs::write(file, b"").unwrap();
    }
    let mut node = machine.start();

    let why = within("the node to end", &mut node.ended)
        .await
        .expect("a reason");

    assert!(
        matches!(&why, NodeError::Fatal(text) if text.contains("Tailnet Lock state")),
        "{why:?}"
    );
    assert!(node.peer_ids().is_empty());
    let login = within("a login", node.node.login(MeshLoginBy::Link)).await;
    assert!(login.is_err(), "{login:?}");
    let logout = within("a logout", node.node.logout()).await;
    assert!(logout.is_err(), "{logout:?}");
    let traffic = within("the traffic", node.node.traffic()).await;
    assert!(traffic.is_err(), "{traffic:?}");
    node.stop().await;
}

#[tokio::test]
async fn a_node_told_of_tailnet_lock_takes_the_servers_chain_and_keeps_it() {
    let (control, machine) = server().await;
    control.set_own_field("CapMap", json!({ (CAPABILITY): null }));
    let vectors = json_of(VECTORS);
    let (head, genesis) = (&vectors["head"], &vectors["chain"][0]);
    announce(&control, head);
    serve_chain(&control, &genesis["bytes"]);
    let mut node = machine.start();

    refuses_the_unsigned(&mut node).await;

    let calls = ["bootstrap", "sync/offer", "sync/send"];
    assert_eq!(lock_calls(&control), calls);
    let requests = control.lock_requests();
    let heads: Vec<&Value> = requests.iter().map(|(_, body)| &body["Head"]).collect();
    assert_eq!(heads, [&json!(""), &genesis["hash"], head]);
    let key = machine.node_key();
    assert!(requests.iter().all(|(_, body)| body["NodeKey"] == key));
    let told = control.until(|| {
        control
            .reports()
            .iter()
            .any(|said| said["TKAHead"] == *head)
    });
    within("the server to hear the head", told).await;
    node.stop().await;

    let mut node = machine.start();
    refuses_the_unsigned(&mut node).await;
    assert_eq!(lock_calls(&control), calls);
    node.stop().await;
}

#[tokio::test]
async fn a_genesis_that_does_not_verify_is_not_taken() {
    let vectors = json_of(VECTORS);
    let mut forged = bytes(&vectors["chain"][0]["bytes"]);
    // The signature ends the update.
    *forged.last_mut().unwrap() ^= 1;
    let forged = json!(BASE64_STANDARD.encode(forged));
    let no_checkpoint = vectors["chain"][1]["bytes"].clone();
    for genesis in [forged, no_checkpoint] {
        let (control, machine) = server().await;
        control.set_own_field("CapMap", json!({ (CAPABILITY): null }));
        announce(&control, &vectors["head"]);
        serve_chain(&control, &genesis);
        let mut node = machine.start();

        let view = node.running().await;

        assert_eq!(node.peer_ids(), [SIGNED, UNSIGNED]);
        let complaint = view.complaint.expect("the lock is on and unchecked");
        assert!(complaint.contains(UNCHECKED), "{complaint}");
        assert_eq!(lock_calls(&control), ["bootstrap"]);
        let kept = files(&lock_dir(&machine));
        assert!(kept.is_empty(), "{kept:?}");
        node.stop().await;
    }
}

#[tokio::test]
async fn the_disablement_secret_lifts_the_lock() {
    let (control, machine) = server().await;
    keep_chain(&machine);
    let vectors = json_of(VECTORS);
    control.set_field("TKAInfo", json!({ "Disabled": true }));
    let secret = &vectors["disablement_secret"];
    control.answer_lock("bootstrap", json!({ "DisablementSecret": secret }));
    let mut node = machine.start();

    let view = node.running().await;

    assert_eq!(node.peer_ids(), [SIGNED, UNSIGNED]);
    assert_eq!(view.complaint, None);
    assert!(!lock_dir(&machine).exists());
    assert_eq!(lock_calls(&control), ["bootstrap"]);
    assert_eq!(control.lock_requests()[0].1["Head"], vectors["head"]);
    node.stop().await;
}

#[tokio::test]
async fn a_wrong_disablement_secret_keeps_the_lock_and_the_sync_goes_on() {
    let (control, machine) = server().await;
    keep_chain(&machine);
    let kept = files(&lock_dir(&machine));
    let vectors = json_of(VECTORS);
    control.set_field("TKAInfo", json!({ "Disabled": true }));
    let secret = BASE64_STANDARD.encode([0; 32]);
    control.answer_lock("bootstrap", json!({ "DisablementSecret": secret }));
    let ancestors = [&vectors["chain"][0]["hash"]];
    let offer = json!({ "Head": vectors["head"], "Ancestors": ancestors });
    control.answer_lock("sync/offer", offer);
    let mut node = machine.start();

    refuses_the_unsigned(&mut node).await;

    assert_eq!(files(&lock_dir(&machine)), kept);
    assert_eq!(lock_calls(&control), ["bootstrap", "sync/offer"]);
    node.stop().await;
}
