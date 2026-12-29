//! Going back to the Go node: state directories written by this crate for a Go test to open, and
//! the reading of what that test then wrote.
//!
//! The Go half is kept outside the repository. Run the first test, the Go tests and the second in
//! that order, all with the same absolute `TSNODE_HANDOVER_DIR`, which must start out empty.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::prelude::BASE64_STANDARD;
use concord_common::Tasks;
use concord_platform::HomeDir;
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use time::OffsetDateTime;
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use ts_keys::NodeKeyPair;

use super::{Change, Profile, Store};
use crate::lock::{Authority, hash_text, store as chain_store};
use crate::testing::{FakeControl, TestEnv};
use crate::{BackendState, LoginPhase, Node, NodeConfig, NodeView, Secret};

const DIR: &str = "TSNODE_HANDOVER_DIR";
/// Made up; only the fake servers ever see it.
const AUTH_KEY: &str = "tskey-auth-kHandoverNotARealKey-0000000000";
const WAIT: Duration = Duration::from_secs(20);

fn shared() -> PathBuf {
    let dir = PathBuf::from(std::env::var_os(DIR).expect("TSNODE_HANDOVER_DIR is set"));
    assert!(dir.is_absolute(), "{DIR} must be absolute");
    dir
}

fn tasks() -> Tasks {
    Tasks::current(TaskTracker::new(), CancellationToken::new())
}

fn config(root: &Path, case: &str, control_url: &str, auth_key: &str) -> NodeConfig {
    NodeConfig {
        hostname: "handover".into(),
        auth_key: Secret::new(auth_key),
        control_url: control_url.to_owned(),
        home: Arc::new(HomeDir::new(root)),
        state_dir: case.into(),
        ephemeral: false,
        accept_routes: false,
        exit_node: String::new(),
        exit_node_allow_lan_access: false,
    }
}

async fn open(root: &Path, case: &str) -> Store {
    let config = Arc::new(config(root, case, "", ""));
    Store::open(config, &tasks()).await.unwrap()
}

async fn commit(store: &mut Store, profile: Profile) {
    let change = Change::LoggedIn {
        profile: Box::new(profile),
        network: json!({ "MagicDNSName": "fake.test", "DomainName": "fake.test", "DisplayName": "" }),
        retire: None,
    };
    assert_eq!(store.commit(change, &tasks()).await.unwrap(), None);
}

fn public(key: Option<&NodeKeyPair>) -> String {
    key.map_or_else(String::new, |key| key.public.to_string())
}

fn lock_public(key: Option<&Secret>) -> String {
    let text = key.expect("a Tailnet Lock key").expose();
    let mut bytes = [0; 64];
    hex::decode_to_slice(text.strip_prefix("nlpriv:").unwrap(), &mut bytes).unwrap();
    let key = SigningKey::from_keypair_bytes(&bytes).unwrap();
    format!("nlpub:{}", hex::encode(key.verifying_key()))
}

fn retired_digest(auth_key: &str) -> [u8; 32] {
    Sha256::digest(auth_key).into()
}

/// A node of this crate on the state directory of one case.
struct Running {
    node: Node,
    env: Arc<TestEnv>,
    tracker: TaskTracker,
}

impl Running {
    fn start(root: &Path, case: &str, control: &FakeControl) -> Self {
        assert!(!root.join(case).exists(), "{DIR} is not empty");
        let env = Arc::new(TestEnv::new());
        let tracker = TaskTracker::new();
        let tasks = Tasks::current(tracker.clone(), CancellationToken::new());
        let config = config(root, case, control.url(), AUTH_KEY);
        let node = Node::start(config, env.clone(), &tasks, CancellationToken::new());
        Self { node, env, tracker }
    }

    async fn until(&self, what: &str, met: impl FnMut(&NodeView) -> bool) {
        let mut view = self.node.view();
        let found = timeout(WAIT, view.wait_for(met))
            .await
            .is_ok_and(|found| found.is_ok());
        let last = self.node.view().borrow().clone();
        assert!(found, "no {what}: {last:?}");
    }

    async fn running(&self) {
        self.until("running node", |view| {
            view.digest.state == BackendState::Running
        })
        .await;
    }

    async fn stop(self) {
        drop(self.node);
        self.tracker.close();
        timeout(WAIT, self.tracker.wait())
            .await
            .expect("the node stops");
    }
}

/// What the Go node is to find in a logged-in `case`, as this crate reads it back.
async fn logged_in(root: &Path, case: &str, control_url: &str, auth_key: &str) -> Value {
    let store = open(root, case).await;
    let profile = store.current().expect("a profile");
    let retired = store.retired_auth_key();
    assert!(retired.is_none_or(|held| held == retired_digest(auth_key)));
    assert!(!profile.logged_out);
    json!({
        "name": case,
        "expect": "in",
        "control_url": control_url,
        "auth_key": auth_key,
        "auth_key_retired": retired.is_some(),
        "machine_key": store.machine_key().expect("a machine key").public.to_string(),
        "node_key": public(profile.node_key.as_ref()),
        "old_node_key": public(profile.old_node_key.as_ref()),
        "retired_node_keys": [],
        "lock_key": lock_public(profile.lock_key.as_ref()),
        "node_id": profile.node_id,
        "profile_id": profile.id,
        "profiles": 1,
        "user": profile.user,
    })
}

/// [`logged_in`], held against what the server saw the node send.
async fn joined(root: &Path, case: &str, control: &FakeControl) -> Value {
    let found = logged_in(root, case, control.url(), AUTH_KEY).await;
    let devices = control.devices();
    let [device] = devices.as_slice() else {
        panic!("the server knows {} devices", devices.len());
    };
    assert_eq!(found["machine_key"], device.machine_key.as_str());
    assert_eq!(found["node_key"], device.node_key.as_str());
    assert_eq!(found["node_id"], device.stable_id.as_str());
    let registrations = control.registrations();
    let last = registrations.last().expect("a registration");
    assert_eq!(found["lock_key"], last.body["NLKey"]);
    let stored = open(root, case).await.current().expect("a profile");
    assert_eq!(stored.control_url, control.url());
    found
}

async fn fresh(root: &Path) -> Value {
    let control = FakeControl::start(&[AUTH_KEY]).await;
    let running = Running::start(root, "fresh", &control);
    running.running().await;
    running.stop().await;
    joined(root, "fresh", &control).await
}

/// The node key expired and the node replaced it.
async fn renewed(root: &Path) -> Value {
    let case = "renewed";
    let control = FakeControl::start(&[AUTH_KEY]).await;
    let running = Running::start(root, case, &control);
    running.running().await;
    control.expire_node_key();
    timeout(
        WAIT,
        control.until(|| !control.devices()[0].old_node_keys.is_empty()),
    )
    .await
    .expect("a new node key is registered");
    let device = control.devices().remove(0);
    timeout(WAIT, async {
        loop {
            let held = open(root, case).await.current();
            if public(held.and_then(|held| held.node_key).as_ref()) == device.node_key {
                return;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the new node key is saved");
    running.stop().await;
    let mut found = joined(root, case, &control).await;
    assert_eq!(found["old_node_key"], device.old_node_keys[0].as_str());
    found["retired_node_keys"] = json!(device.old_node_keys);
    found
}

/// The auth key was refused and the user signed in by a link, which retires the key.
async fn by_link(root: &Path) -> Value {
    let control = FakeControl::start(&[]).await;
    let running = Running::start(root, "by-link", &control);
    running
        .until("refused auth key", |view| {
            matches!(view.login, LoginPhase::Failed(_))
        })
        .await;
    running.node.login().await.unwrap();
    running
        .until("login link", |view| {
            matches!(view.login, LoginPhase::Ready(_))
        })
        .await;
    control.approve();
    running.running().await;
    running.stop().await;
    let found = joined(root, "by-link", &control).await;
    assert_eq!(found["auth_key_retired"], true);
    found
}

/// A logout the server confirmed, or one that never reached it.
async fn logged_out(root: &Path, case: &str, reaches_server: bool) -> Value {
    let control = FakeControl::start(&[AUTH_KEY]).await;
    let running = Running::start(root, case, &control);
    running.running().await;
    let mut found = joined(root, case, &control).await;
    if reaches_server {
        running.node.logout().await.unwrap();
    } else {
        running.env.refuse("127.0.0.1");
        assert!(running.node.logout().await.is_err());
    }
    running.stop().await;

    let store = open(root, case).await;
    assert_eq!(store.retired_auth_key(), Some(retired_digest(AUTH_KEY)));
    match store.current() {
        None => assert!(reaches_server),
        Some(profile) => assert!(!reaches_server && profile.logged_out),
    }
    assert_eq!(control.devices()[0].logged_out, reaches_server);
    found["expect"] = json!("logged-out");
    found["auth_key_retired"] = json!(true);
    found["retired_node_keys"] = json!([found["node_key"]]);
    found["profiles"] = json!(i32::from(!reaches_server));
    found
}

/// A state the Go node recorded, given a new node key and a new name for its user.
async fn recorded(root: &Path, case: &str, state: &str) -> Value {
    let dir = root.join(case);
    assert!(!dir.exists(), "{DIR} is not empty");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("before.state"), state).unwrap();
    fs::write(dir.join("tailscaled.state"), state).unwrap();

    let mut store = open(root, case).await;
    let mut profile = store.current().expect("a recorded profile");
    let before = public(profile.node_key.as_ref());
    profile.node_key = Some(NodeKeyPair::random());
    profile.user = json!({
        "ID": profile.user["ID"],
        "LoginName": "renamed@fake.test",
        "DisplayName": "Renamed",
    });
    let control_url = profile.control_url.clone();
    commit(&mut store, profile).await;

    let mut found = logged_in(root, case, &control_url, AUTH_KEY).await;
    assert_eq!(found["old_node_key"], before.as_str());
    found["retired_node_keys"] = json!([before]);
    let listed: Value = serde_json::from_str(state).unwrap();
    let listed = BASE64_STANDARD
        .decode(listed["_profiles"].as_str().unwrap())
        .unwrap();
    let listed: Value = serde_json::from_slice(&listed).unwrap();
    found["profiles"] = json!(listed.as_object().unwrap().len());
    found
}

fn write_chain(config: &NodeConfig, profile: &str, updates: &[Vec<u8>]) -> String {
    let dir = chain_store::directory(&config.state_dir, profile);
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let (genesis, rest) = updates.split_first().expect("a genesis update");
    let mut authority = Authority::bootstrap(genesis).unwrap();
    chain_store::write(&config.home, &dir, &authority, &[authority.head()], now).unwrap();
    if !rest.is_empty() {
        let added = authority.advance(rest).unwrap();
        chain_store::write(&config.home, &dir, &authority, &added, now).unwrap();
    }
    hash_text(&authority.head())
}

/// A login with the first `length` updates of the recorded chain beside it. The chain adds a
/// third key and then removes the second.
async fn locked(root: &Path, case: &str, length: usize) -> Value {
    let control = FakeControl::start(&[AUTH_KEY]).await;
    let running = Running::start(root, case, &control);
    running.running().await;
    running.stop().await;
    let mut found = joined(root, case, &control).await;

    let vectors: Value =
        serde_json::from_str(include_str!("../../testdata/lock-vectors.json")).unwrap();
    let chain = &vectors["chain"].as_array().unwrap()[..length];
    let updates: Vec<Vec<u8>> = chain
        .iter()
        .map(|item| {
            BASE64_STANDARD
                .decode(item["bytes"].as_str().unwrap())
                .unwrap()
        })
        .collect();
    let profile = found["profile_id"].as_str().unwrap();
    let head = write_chain(&config(root, case, "", ""), profile, &updates);
    assert_eq!(head, chain[length - 1]["hash"].as_str().unwrap());

    let extended = length == vectors["chain"].as_array().unwrap().len();
    let signature = |name: &str, ok: bool| {
        let held = vectors["signatures"].as_array().unwrap();
        let held = held.iter().find(|held| held["name"] == name).unwrap();
        json!({
            "name": name,
            "node": held["node"],
            "signature": held["signature"],
            "ok": ok,
        })
    };
    found["tka"] = json!({
        "head": head,
        "updates": chain.iter().map(|item| item["bytes"].clone()).collect::<Vec<_>>(),
        "signatures": [
            signature("direct", true),
            signature("direct by a key added later", extended),
            signature("direct by a removed key", !extended),
        ],
    });
    found
}

#[tokio::test]
#[ignore = "writes into TSNODE_HANDOVER_DIR for the Go half of the handover check"]
async fn writes_for_go() {
    let root = shared();
    fs::create_dir_all(&root).unwrap();
    let cases = vec![
        fresh(&root).await,
        renewed(&root).await,
        by_link(&root).await,
        logged_out(&root, "logged-out", true).await,
        logged_out(&root, "logout-offline", false).await,
        recorded(
            &root,
            "recorded-login",
            include_str!("../../testdata/state-logged-in.json"),
        )
        .await,
        recorded(
            &root,
            "recorded-lock",
            include_str!("../../testdata/state-lock.json"),
        )
        .await,
        recorded(
            &root,
            "recorded-two-profiles",
            include_str!("../../testdata/state-two-profiles.json"),
        )
        .await,
        locked(&root, "lock-bootstrapped", 1).await,
        locked(&root, "lock-extended", 4).await,
    ];
    let manifest = serde_json::to_vec_pretty(&json!({ "cases": cases })).unwrap();
    fs::write(root.join("manifest.json"), manifest).unwrap();
}

#[tokio::test]
#[ignore = "reads what the Go half of the handover check wrote into TSNODE_HANDOVER_DIR"]
async fn reads_back_from_go() {
    let root = shared().join("from-go");
    let manifest = fs::read(root.join("manifest.json")).expect("the Go tests ran");
    let manifest: Value = serde_json::from_slice(&manifest).unwrap();
    let cases = manifest["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let auth_key = case["auth_key"].as_str().unwrap();
        let control_url = case["control_url"].as_str().unwrap();
        let found = logged_in(&root, name, control_url, auth_key).await;
        for field in [
            "auth_key_retired",
            "machine_key",
            "node_key",
            "old_node_key",
            "lock_key",
            "node_id",
            "profile_id",
        ] {
            assert_eq!(found[field], case[field], "{name}: {field}");
        }
        for field in ["ID", "LoginName", "DisplayName"] {
            assert_eq!(found["user"][field], case["user"][field], "{name}: {field}");
        }

        let mut store = open(&root, name).await;
        let mut profile = store.current().expect("a profile");
        assert_eq!(profile.control_url, control_url, "{name}");

        if let Some(head) = case["tka"]["head"].as_str() {
            let config = config(&root, name, "", "");
            let dir = chain_store::directory(&config.state_dir, &profile.id);
            let held = chain_store::read(&config.home, &dir)
                .unwrap()
                .expect("a chain");
            let authority = Authority::open(&held.updates, held.active).unwrap();
            assert_eq!(hash_text(&authority.head()), head, "{name}");
        }

        // The crate can still write what Go wrote.
        profile.node_key = Some(NodeKeyPair::random());
        commit(&mut store, profile).await;
        let next = logged_in(&root, name, control_url, auth_key).await;
        assert_eq!(next["old_node_key"], case["node_key"], "{name}");
        for field in [
            "auth_key_retired",
            "machine_key",
            "lock_key",
            "node_id",
            "profile_id",
        ] {
            assert_eq!(next[field], case[field], "{name}: {field}");
        }
    }
}
