//! Signing in and out, and what survives a restart.

use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, TcpListener};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use concord_common::mesh::{MeshLogin, MeshLoginBy};
use serde_json::{Value, json};
use tokio::time::timeout;

use super::{KEY, Machine, udp, within};
use crate::testing::{FakeControl, TestEnv};
use crate::{BackendState, NodeError};

const OTHER_KEY: &str = "tskey-b";
/// The product's bound on a request somebody waits for, a login link included.
const BOUND: Duration = Duration::from_secs(30);
const GO_LOGGED_IN: &str = include_str!("../../testdata/state-logged-in.json");
const GO_LOGGED_OUT: &str = include_str!("../../testdata/state-logged-out.json");
const GO_LOGOUT_OFFLINE: &str = include_str!("../../testdata/state-logout-offline.json");
const GO_TWO_PROFILES: &str = include_str!("../../testdata/state-two-profiles.json");
const GO_LOCK: &str = include_str!("../../testdata/state-lock.json");

async fn server() -> FakeControl {
    FakeControl::start(&[KEY, OTHER_KEY]).await
}

/// Registers the node of the current profile, as the server Go signed in to had.
fn know(control: &FakeControl, machine: &Machine, id: i64) {
    let stable_id = format!("n{id}");
    control.add_device(&machine.machine_key(), &machine.node_key(), id, &stable_id);
}

#[tokio::test]
async fn an_auth_key_logs_the_node_in() {
    let control = server().await;
    let machine = Machine::new(&control, "alice").with_key(KEY);
    let mut node = machine.start();

    let view = node.running().await;

    assert_eq!(view.addrs, ["100.64.0.1".parse::<IpAddr>().unwrap()]);
    let devices = control.devices();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].machine_key, machine.machine_key());
    assert_eq!(devices[0].node_key, machine.node_key());
    assert_eq!(control.registrations()[0].auth_key, KEY);
    node.stop().await;
}

#[tokio::test]
async fn a_restart_is_the_same_device_and_offers_the_auth_key_again() {
    let control = server().await;
    let machine = Machine::new(&control, "alice").with_key(KEY);
    let mut node = machine.start();
    node.running().await;
    let (id, key) = (node.id(), machine.node_key());
    node.stop().await;

    let mut node = machine.start();
    node.running().await;

    assert_eq!(node.id(), id);
    assert_eq!(machine.node_key(), key);
    assert_eq!(control.devices().len(), 1);
    let last = control.registrations().pop().unwrap();
    assert_eq!((last.node_key, last.old_node_key), (key, String::new()));
    // Go sends a key that no logout or sign-in by hand has taken over from at every start.
    assert_eq!(last.auth_key, KEY);
    node.stop().await;
}

#[tokio::test]
async fn an_interactive_link_is_shown_visited_and_joins() {
    let control = server().await;
    let machine = Machine::new(&control, "alice");
    let mut node = machine.start();

    let link = node.link().await;

    assert!(link.starts_with(control.url()), "{link}");
    assert_eq!(node.view.borrow().digest.state, BackendState::NeedsLogin);
    assert!(control.devices().is_empty());

    control.approve();
    node.running().await;

    assert_eq!(control.devices().len(), 1);
    node.stop().await;
}

#[tokio::test]
async fn login_after_a_refused_key_asks_for_a_link_without_it() {
    let control = server().await;
    let machine = Machine::new(&control, "alice").with_key("tskey-unknown");
    let mut node = machine.start();
    let why = node.failure().await;
    assert!(why.contains("invalid key"), "{why}");

    within("login", node.node.login(MeshLoginBy::Link))
        .await
        .unwrap();
    let link = node.link().await;

    assert!(link.starts_with(control.url()), "{link}");
    assert_eq!(control.registrations().pop().unwrap().auth_key, "");
    node.stop().await;
}

#[tokio::test]
async fn login_replaces_the_link_the_node_shows() {
    let control = server().await;
    let machine = Machine::new(&control, "alice");
    let mut node = machine.start();
    let first = node.link().await;

    within("login", node.node.login(MeshLoginBy::Link))
        .await
        .unwrap();
    let second = node.next_link(&first).await;

    assert_ne!(first, second);
    node.stop().await;
}

#[tokio::test]
async fn a_refusal_is_shown_in_the_servers_words_until_it_is_lifted() {
    let control = server().await;
    control.refuse_registration(Some("this tailnet takes no more devices"));
    let machine = Machine::new(&control, "alice");
    let mut node = machine.start();

    let why = node.failure().await;

    assert!(why.contains("this tailnet takes no more devices"), "{why}");
    assert_eq!(node.view.borrow().digest.state, BackendState::NeedsLogin);
    let asked = control.registrations().len();
    within("login", node.node.login(MeshLoginBy::Link))
        .await
        .unwrap();
    let again = control.until(|| control.registrations().len() > asked);
    within("another request", again).await;
    let why = node.failure().await;
    assert!(why.contains("this tailnet takes no more devices"), "{why}");

    control.refuse_registration(None);
    within("login", node.node.login(MeshLoginBy::Link))
        .await
        .unwrap();
    node.link().await;
    node.stop().await;
}

#[tokio::test]
async fn a_running_node_refuses_a_login() {
    let control = server().await;
    let machine = Machine::new(&control, "alice").with_key(KEY);
    let mut node = machine.start();
    node.running().await;

    let answer = within("login", node.node.login(MeshLoginBy::Link)).await;

    assert!(
        matches!(answer, Err(NodeError::NeedsLogin(_))),
        "{answer:?}"
    );
    node.stop().await;
}

#[tokio::test]
async fn the_servers_requests_to_the_node_are_answered_once_each() {
    let control = server().await;
    let machine = Machine::new(&control, "alice").with_key(KEY);
    let mut node = machine.start();
    node.running().await;

    let url = |name: &str| format!("https://unused.test/ping/{name}");
    let echo = "POST /echo HTTP/1.1\r\nHost: node\r\nContent-Length: 5\r\n\r\nhello";
    let echo = base64::engine::general_purpose::STANDARD.encode(echo);
    let ask = json!({ "URL": url("echo"), "Types": "c2n", "Payload": echo });
    control.push(json!({ "KeepAlive": true, "PingRequest": ask }));
    control.push(json!({ "KeepAlive": true, "PingRequest": ask }));
    let head = json!({ "URL": url("head"), "URLIsNoise": true });
    control.push(json!({ "PingRequest": head }));
    within("both answers", control.until(|| control.pongs().len() >= 2)).await;

    let mut pongs = control.pongs();
    pongs.sort();
    let [(head, _, _), (post, path, response)] = &pongs[..] else {
        panic!("{pongs:?}");
    };
    assert_eq!([head, post, path], ["HEAD", "POST", "/ping/echo"]);
    assert!(response.starts_with("HTTP/1.1 200 ") && response.ends_with("hello"));
    node.stop().await;
}

#[tokio::test]
async fn a_request_in_a_keep_alive_before_the_first_map_is_answered() {
    let control = server().await;
    control.set_map_held(true);
    let machine = Machine::new(&control, "alice").with_key(KEY);
    let node = machine.start();
    within("a poll", control.until(|| !control.polls().is_empty())).await;

    let head = json!({ "URL": "https://unused.test/ping/early", "URLIsNoise": true });
    control.push(json!({ "KeepAlive": true, "PingRequest": head }));
    within("the answer", control.until(|| !control.pongs().is_empty())).await;
    assert_eq!(
        node.node.view().borrow().digest.state,
        BackendState::Starting
    );
    node.stop().await;
}

#[tokio::test]
async fn logout_tells_the_server_and_forgets_the_profile() {
    let control = server().await;
    let machine = Machine::new(&control, "alice").with_key(KEY);
    let mut node = machine.start();
    node.running().await;
    node.attach();
    let (epoch, key) = (node.epoch, machine.node_key());

    within("logout", node.node.logout()).await.unwrap();

    let registrations = control.registrations();
    let logout = registrations.iter().find(|asked| asked.logout).unwrap();
    assert_eq!(logout.node_key, key);
    assert!(control.devices()[0].logged_out);
    assert_eq!(machine.current_profile(), None);
    assert_eq!(machine.state()["_profiles"], b"{}");
    node.link().await;
    assert!(node.view.borrow().epoch > epoch);
    let packet = udp("100.64.0.1:40000", "100.64.0.2:80", b"after logout");
    assert_eq!(node.send(&packet), None);
    node.stop().await;
}

#[tokio::test]
async fn an_auth_key_is_not_sent_again_after_a_logout() {
    let control = server().await;
    let mut machine = Machine::new(&control, "alice").with_key(KEY);
    let mut node = machine.start();
    node.running().await;
    within("logout", node.node.logout()).await.unwrap();
    node.stop().await;
    let before = control.registrations().len();

    let mut node = machine.start();
    node.link().await;

    let after = control.registrations();
    assert!(
        after[before..]
            .iter()
            .all(|asked| asked.auth_key.is_empty())
    );
    node.stop().await;

    OTHER_KEY.clone_into(&mut machine.auth_key);
    let mut node = machine.start();
    node.running().await;
    assert_eq!(control.registrations().pop().unwrap().auth_key, OTHER_KEY);
    node.stop().await;
}

#[tokio::test]
async fn login_by_key_sends_the_key_a_logout_set_aside_and_puts_it_back_in_use() {
    let control = server().await;
    let machine = Machine::new(&control, "alice").with_key(KEY);
    let mut node = machine.start();
    node.running().await;
    within("logout", node.node.logout()).await.unwrap();
    node.link().await;

    let by_key = node.node.login(MeshLoginBy::AuthKey);
    within("login", by_key).await.unwrap();
    node.running().await;

    assert_eq!(control.registrations().pop().unwrap().auth_key, KEY);
    let key = machine.node_key();
    control.expire_node_key();
    let renewed = control.until(|| {
        let last = control.registrations().pop().unwrap();
        last.old_node_key == key && last.auth_key == KEY
    });
    within("a login with the key by the node itself", renewed).await;
    node.running().await;

    within("logout", node.node.logout()).await.unwrap();
    node.link().await;
    node.stop().await;
    let before = control.registrations().len();
    let mut node = machine.start();
    node.link().await;
    let after = control.registrations();
    assert!(
        after[before..]
            .iter()
            .all(|asked| asked.auth_key.is_empty())
    );
    node.stop().await;
}

#[tokio::test]
async fn a_refused_login_by_key_says_why_and_neither_repeats_nor_turns_into_a_link() {
    let control = server().await;
    let machine = Machine::new(&control, "alice").with_key(KEY);
    let mut node = machine.start();
    node.running().await;
    within("logout", node.node.logout()).await.unwrap();
    node.link().await;
    control.refuse_registration(Some("this key was used before"));

    for _ in 0..2 {
        let before = control.registrations().len();
        let by_key = node.node.login(MeshLoginBy::AuthKey);
        within("login", by_key).await.unwrap();
        let why = node.failure().await;
        assert_eq!(why, "this key was used before");
        // A login the node begins by itself is tried again after 10 ms, 40 ms and 90 ms.
        tokio::time::sleep(Duration::from_millis(500)).await;
        let asked = control.registrations().split_off(before);
        let keys = asked.iter().map(|asked| &*asked.auth_key);
        // The wait for the link given up may still have reached the server first.
        let keys: Vec<_> = keys.skip_while(|key| key.is_empty()).collect();
        assert_eq!(keys, [KEY]);
        assert_eq!(node.view.borrow().login, MeshLogin::Failed(why));
    }

    control.refuse_registration(None);
    let by_link = node.node.login(MeshLoginBy::Link);
    within("login", by_link).await.unwrap();
    node.link().await;
    assert_eq!(control.registrations().pop().unwrap().auth_key, "");
    node.stop().await;
}

#[tokio::test]
async fn a_link_for_an_answer_ends_a_login_by_key() {
    let control = server().await;
    let machine = Machine::new(&control, "alice").with_key(KEY);
    let mut node = machine.start();
    node.running().await;
    within("logout", node.node.logout()).await.unwrap();
    node.link().await;
    control.answer_keys_with_links();
    let before = control.registrations().len();

    let by_key = node.node.login(MeshLoginBy::AuthKey);
    within("login", by_key).await.unwrap();
    let why = node.failure().await;

    assert!(why.contains("asks for a browser login"), "{why}");
    tokio::time::sleep(Duration::from_millis(500)).await;
    let asked = control.registrations().split_off(before);
    let with_key = asked.iter().filter(|asked| !asked.auth_key.is_empty());
    assert_eq!(with_key.count(), 1);
    assert_eq!(node.view.borrow().login, MeshLogin::Failed(why));
    node.stop().await;
}

#[tokio::test]
async fn a_link_asked_for_during_a_login_by_key_takes_its_place() {
    let control = server().await;
    let machine = Machine::new(&control, "alice").with_key(KEY);
    machine.env.refuse("127.0.0.1");
    let mut node = machine.start();

    for by in [MeshLoginBy::AuthKey, MeshLoginBy::Link] {
        within("login", node.node.login(by)).await.unwrap();
        assert_eq!(node.view.borrow().login, MeshLogin::Fetching);
    }
    machine.env.unblock("127.0.0.1");
    node.link().await;

    let asked = control.registrations();
    assert!(asked.iter().all(|asked| asked.auth_key.is_empty()));
    node.stop().await;
}

#[tokio::test]
async fn login_by_a_damaged_key_says_so_while_the_node_still_asks_for_a_link() {
    let control = server().await;
    let machine = Machine::new(&control, "alice").with_key("tskey-a--TLdamaged");
    machine.env.refuse("127.0.0.1");
    let mut node = machine.start();
    let fetching = node.until("the wait", |view| view.login == MeshLogin::Fetching);
    fetching.await;

    let by_key = node.node.login(MeshLoginBy::AuthKey);
    within("login", by_key).await.unwrap();

    assert_eq!(
        node.failure().await,
        "the auth key's Tailnet Lock part is damaged"
    );
    node.stop().await;
}

#[tokio::test]
async fn login_by_key_without_a_key_is_an_error_and_leaves_the_link() {
    let control = server().await;
    let machine = Machine::new(&control, "alice");
    let mut node = machine.start();
    let link = node.link().await;

    let by_key = node.node.login(MeshLoginBy::AuthKey);
    let answer = within("login", by_key).await;

    assert!(
        matches!(&answer, Err(NodeError::NeedsLogin(why)) if why == "no auth key is set"),
        "{answer:?}"
    );
    assert_eq!(node.view.borrow().login, MeshLogin::Ready(link));
    node.stop().await;
}

#[tokio::test]
async fn a_logout_the_server_never_heard_of_holds_over_a_restart() {
    let control = server().await;
    let machine = Machine::new(&control, "alice").with_key(KEY);
    let mut node = machine.start();
    node.running().await;
    let key = machine.node_key();
    let lock_key = control.registrations().pop().unwrap().body["NLKey"].clone();

    machine.env.refuse("127.0.0.1");
    let answer = within("logout", node.node.logout()).await;

    assert!(answer.is_err(), "the server could not be told");
    let left = machine.current_profile().unwrap();
    assert_eq!(left["LoggedOut"], true);
    let node_key = left["Config"]["PrivateNodeKey"].as_str().unwrap();
    assert!(node_key.ends_with(&"0".repeat(64)), "a node key is left");
    node.stop().await;
    machine.env.unblock("127.0.0.1");
    let before = control.registrations().len();

    let mut node = machine.start();
    node.link().await;

    for asked in &control.registrations()[before..] {
        assert_eq!(asked.auth_key, "");
        assert_ne!(asked.node_key, key);
        assert_eq!(asked.body["NLKey"], lock_key);
    }
    assert_eq!(control.devices().len(), 1);
    control.approve();
    node.running().await;
    assert_ne!(machine.node_key(), key);
    node.stop().await;
}

#[tokio::test]
async fn an_expired_node_key_is_replaced_and_the_node_stays_itself() {
    let control = server().await;
    let machine = Machine::new(&control, "alice").with_key(KEY);
    let mut node = machine.start();
    let epoch = node.running().await.epoch;
    let (id, first) = (node.id(), machine.node_key());

    control.expire_node_key();
    let rotated = control.until(|| control.devices()[0].node_key != first);
    within("a new node key", rotated).await;
    let view = node.running().await;

    let devices = control.devices();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].old_node_keys, [first]);
    assert_eq!(devices[0].node_key, machine.node_key());
    assert_eq!((node.id(), view.epoch), (id, epoch));
    node.stop().await;
}

#[tokio::test]
async fn an_expired_key_without_an_auth_key_asks_for_a_new_link() {
    let control = server().await;
    let machine = Machine::new(&control, "alice");
    let mut node = machine.start();
    let first_link = node.link().await;
    control.approve();
    node.running().await;
    let first = machine.node_key();

    control.expire_node_key();
    let second_link = node.link().await;

    assert_ne!(first_link, second_link);
    control.approve();
    node.running().await;
    let devices = control.devices();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].old_node_keys, [first]);
    node.stop().await;
}

#[tokio::test]
async fn a_login_the_server_gives_to_another_node_ends_the_node() {
    let control = server().await;
    let machine = Machine::new(&control, "alice").with_key(KEY);
    let mut node = machine.start();
    node.running().await;
    let before = machine.state();

    control.set_node_id(1, 7);

    let why = within("the end of the node", &mut node.ended)
        .await
        .unwrap();
    assert!(matches!(&why, NodeError::Fatal(why) if why.contains("n7")));
    assert_eq!(machine.state(), before);
    node.stop().await;
}

#[tokio::test]
async fn a_server_that_speaks_before_it_is_asked_is_understood() {
    let control = server().await;
    control.set_early_payload(true);
    let machine = Machine::new(&control, "alice").with_key(KEY);
    let mut node = machine.start();

    node.running().await;

    node.stop().await;
}

#[tokio::test]
async fn a_node_the_server_no_longer_knows_signs_in_again() {
    let control = server().await;
    let machine = Machine::new(&control, "alice").with_key(KEY);
    let mut node = machine.start();
    node.running().await;
    let first = machine.node_key();

    control.set_map_missing(true);
    control.drop_connections();
    let asked_again = control.until(|| {
        let registrations = control.registrations();
        registrations
            .iter()
            .any(|asked| asked.old_node_key == first)
    });
    within("a registration anew", asked_again).await;
    control.set_map_missing(false);
    node.running().await;

    assert_ne!(machine.node_key(), first);
    assert!(control.devices()[0].old_node_keys.contains(&first));
    node.stop().await;
}

#[tokio::test]
async fn a_server_that_takes_logins_and_has_no_map_is_not_asked_without_pause() {
    let control = server().await;
    control.set_map_missing(true);
    let machine = Machine::new(&control, "alice").with_key(KEY);
    let node = machine.start();
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    // Waits of 10 ms times the square of the tries, halved at least: 12 of them take 3.25 s.
    let tries = control.registrations().len();
    assert!((2..12).contains(&tries), "{tries} logins in a second");
    node.stop().await;
}

#[tokio::test]
async fn an_ephemeral_node_logs_out_when_stopped_and_writes_nothing() {
    let control = server().await;
    let mut machine = Machine::new(&control, "alice").with_key(KEY);
    machine.ephemeral = true;
    let mut node = machine.start();
    node.running().await;
    assert!(control.registrations()[0].ephemeral);

    node.stop().await;

    assert!(control.registrations().pop().unwrap().logout);
    assert!(control.devices()[0].logged_out);
    assert!(!machine.state_path().exists());
}

#[tokio::test]
async fn a_profile_of_another_control_server_lends_this_one_no_keys() {
    let control = server().await;
    let machine = Machine::new(&control, "test").with_key(KEY);
    machine.seed(GO_LOGGED_IN.as_bytes());
    let (machine_key, node_key) = (machine.machine_key(), machine.node_key());
    let lock_key = machine.current_profile().unwrap()["Config"]["NetworkLockKey"].clone();
    let mut node = machine.start();

    node.running().await;

    let first = control.registrations().remove(0);
    assert_eq!(first.machine_key, machine_key);
    assert_ne!(first.node_key, node_key);
    assert_eq!(first.old_node_key, "");
    let profile = machine.current_profile().unwrap();
    assert_eq!(profile["ControlURL"], control.url());
    assert_ne!(profile["Config"]["NetworkLockKey"], lock_key);
    node.stop().await;
}

/// A node Go left signed in comes back as the node it was, with no auth key to help.
async fn resumes(control: &FakeControl, go: &str, id: i64) -> Machine {
    let machine = Machine::new(control, "test");
    machine.seed_here(go);
    know(control, &machine, id);
    let (machine_key, node_key) = (machine.machine_key(), machine.node_key());
    let mut node = machine.start();

    node.running().await;

    assert_eq!(node.id(), format!("n{id}"));
    assert_eq!(machine.machine_key(), machine_key);
    assert_eq!(machine.node_key(), node_key);
    assert_eq!(
        machine.current_profile().unwrap()["Config"]["NodeID"],
        node.id()
    );
    assert_eq!(control.devices().len(), 1);
    let registrations = control.registrations();
    assert!(
        registrations
            .iter()
            .all(|asked| asked.machine_key == machine_key && asked.node_key == node_key)
    );
    node.stop().await;
    machine
}

#[tokio::test]
async fn a_go_login_resumes_as_the_same_node() {
    let control = server().await;
    resumes(&control, GO_LOGGED_IN, 1).await;
}

#[tokio::test]
async fn a_go_login_under_tailnet_lock_resumes_with_its_lock_key() {
    let control = server().await;
    let seeded = Machine::new(&control, "test");
    seeded.seed_here(GO_LOCK);
    let lock_key = seeded.current_profile().unwrap()["Config"]["NetworkLockKey"].clone();

    let machine = resumes(&control, GO_LOCK, 1).await;

    let profile = machine.current_profile().unwrap();
    assert_eq!(profile["Config"]["NetworkLockKey"], lock_key);
}

#[tokio::test]
async fn the_current_of_two_go_profiles_resumes_and_the_other_is_left_alone() {
    let control = server().await;
    control.set_user(2, "two@fake.test");
    let seeded = Machine::new(&control, "test");
    seeded.seed_here(GO_TWO_PROFILES);
    let other = seeded.state()["profile-7942"].clone();

    let machine = resumes(&control, GO_TWO_PROFILES, 2).await;

    assert_eq!(machine.state()["profile-7942"], other);
}

/// The server registers the node for one user and describes another in the map.
#[tokio::test]
async fn a_login_goes_by_the_maps_user_and_leaves_the_other_account() {
    let control = server().await;
    control.set_own_field("User", json!(2));
    let user = json!({ "ID": 2, "LoginName": "two@fake.test" });
    control.set_field("UserProfiles", json!([user]));

    let machine = resumes(&control, GO_TWO_PROFILES, 2).await;

    let profiles = serde_json::from_slice::<Value>(&machine.state()["_profiles"]).unwrap();
    let ids: Vec<_> = profiles.as_object().unwrap().keys().collect();
    assert_eq!(ids, ["7942", "c0be"]);
    assert_eq!(profiles["c0be"]["UserProfile"]["ID"], 2);
}

#[tokio::test]
async fn a_go_logout_stays_logged_out_and_keeps_the_machine_key() {
    let control = server().await;
    let machine = Machine::new(&control, "test").with_key(KEY);
    machine.seed_here(GO_LOGGED_OUT);
    let machine_key = machine.machine_key();
    let retired = machine.state()["_concord/retired-auth-key"].clone();
    let mut node = machine.start();

    node.link().await;

    let registrations = control.registrations();
    assert!(registrations.iter().all(|asked| asked.auth_key.is_empty()));
    control.approve();
    node.running().await;
    assert_eq!(machine.machine_key(), machine_key);
    assert_eq!(control.devices()[0].machine_key, machine_key);
    assert_eq!(machine.state()["_concord/retired-auth-key"], retired);
    node.stop().await;
}

#[tokio::test]
async fn a_go_logout_cut_off_from_the_server_does_not_come_back() {
    let control = server().await;
    let machine = Machine::new(&control, "test").with_key(KEY);
    machine.seed_here(GO_LOGOUT_OFFLINE);
    know(&control, &machine, 1);
    let (machine_key, old_key) = (machine.machine_key(), machine.node_key());
    let mut node = machine.start();

    node.link().await;

    for asked in control.registrations() {
        assert_eq!(asked.auth_key, "");
        assert_ne!(asked.node_key, old_key);
        assert_ne!(asked.old_node_key, old_key);
    }
    control.approve();
    node.running().await;
    assert_eq!(machine.machine_key(), machine_key);
    assert_eq!(node.id(), "n2");
    node.stop().await;
}

/// Writes of the state file fail from now on: no file takes the place of a directory that is not
/// empty.
fn block_state(machine: &Machine) {
    fs::remove_file(machine.state_path()).unwrap();
    fs::create_dir_all(machine.state_path().join("in the way")).unwrap();
}

/// Starts the node again, which resumes, and not with the auth key it is configured with.
async fn resumes_without_its_key(control: &FakeControl, machine: &Machine) {
    let before = control.registrations().len();
    let mut node = machine.start();
    node.running().await;
    let after = control.registrations();
    assert!(
        after[before..]
            .iter()
            .all(|asked| asked.auth_key.is_empty())
    );
    node.stop().await;
}

#[tokio::test]
async fn a_login_that_cannot_be_saved_says_why_and_is_saved_with_the_next_map() {
    let control = server().await;
    let machine = Machine::new(&control, "alice").with_key("tskey-spent");
    let mut node = machine.start();
    node.failure().await;
    block_state(&machine);
    within("login", node.node.login(MeshLoginBy::Link))
        .await
        .unwrap();
    node.link().await;
    control.approve();

    let why = node.failure().await;

    assert!(why.contains("saving the login"), "{why}");
    assert_eq!(node.view.borrow().digest.state, BackendState::NeedsLogin);

    fs::remove_dir_all(machine.state_path()).unwrap();
    // A map that says nothing new is not looked at again.
    control.set_field("Domain", json!("changed.test"));
    control.refresh();
    node.running().await;
    node.stop().await;
    resumes_without_its_key(&control, &machine).await;
}

#[tokio::test]
async fn a_refused_key_is_not_sent_again_after_a_sign_in_by_link() {
    let control = server().await;
    let machine = Machine::new(&control, "alice").with_key("tskey-spent");
    let mut node = machine.start();
    node.failure().await;
    within("login", node.node.login(MeshLoginBy::Link))
        .await
        .unwrap();
    node.link().await;
    control.approve();
    node.running().await;
    node.stop().await;

    resumes_without_its_key(&control, &machine).await;
}

#[tokio::test]
async fn an_ephemeral_node_forgets_a_logout_with_its_identity() {
    let control = server().await;
    let mut machine = Machine::new(&control, "alice").with_key(KEY);
    machine.ephemeral = true;
    let mut node = machine.start();
    node.running().await;
    within("logout", node.node.logout()).await.unwrap();
    node.link().await;
    node.stop().await;

    let mut node = machine.start();
    node.running().await;

    assert_eq!(control.registrations().pop().unwrap().auth_key, KEY);
    node.stop().await;
}

/// The variables are set for a run of this test alone, in a process of its own.
#[tokio::test]
async fn control_requests_do_not_go_to_the_environments_proxy() {
    const CHILD: &str = "CONCORD_TEST_ENV_PROXY";
    const HOST: &str = "control.fake.test";
    if std::env::var_os(CHILD).is_none() {
        let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        proxy.set_nonblocking(true).unwrap();
        let url = format!("http://{}", proxy.local_addr().unwrap());
        let this = concat!(
            module_path!(),
            "::control_requests_do_not_go_to_the_environments_proxy"
        );
        let (_, name) = this.split_once("::").unwrap();
        let mut child = Command::new(std::env::current_exe().unwrap());
        child.args(["--exact", name, "--nocapture"]).env(CHILD, "1");
        for variable in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"] {
            child.env(variable, &url);
            child.env(variable.to_lowercase(), &url);
        }
        child.env_remove("NO_PROXY").env_remove("no_proxy");

        let run = child.output().unwrap();

        let said = String::from_utf8_lossy(&run.stdout);
        let failed = String::from_utf8_lossy(&run.stderr);
        assert!(
            run.status.success() && said.contains("1 passed"),
            "with a proxy in the environment: {said}{failed}"
        );
        let asked = proxy.accept().map(|(_, from)| from);
        assert!(
            asked.is_err(),
            "the environment's proxy was asked: {asked:?}"
        );
        return;
    }
    let control = server().await;
    let mut machine = Machine::new(&control, "alice").with_key(KEY);
    // A name, because a proxy is never asked for a loopback address.
    machine.control_url = control.url().replace("127.0.0.1", HOST);
    machine.env.set_host(HOST, &[Ipv4Addr::LOCALHOST.into()]);
    let mut node = machine.start();

    node.running().await;

    let dialed = machine.env.dialed();
    assert!(dialed.iter().all(|(host, _)| host == HOST), "{dialed:?}");
    node.stop().await;
}

#[tokio::test]
async fn a_node_trusts_the_root_it_is_given_for_its_control_server() {
    let (control, root) = FakeControl::start_tls(&[KEY]).await;
    let mut machine = Machine::new(&control, "alice").with_key(KEY);
    machine.env = Arc::new(TestEnv::trusting(&root));
    let mut node = machine.start();

    node.running().await;

    assert_eq!(control.devices().len(), 1);
    node.stop().await;
}

#[tokio::test]
async fn a_control_url_whose_key_is_redirected_to_https_logs_in() {
    let control = server().await;
    let (secure, root) = FakeControl::start_tls(&[]).await;
    secure.tell_key_of(&control);
    control.redirect_key(&format!("{}/key?v=1", secure.url()));
    let mut machine = Machine::new(&control, "alice").with_key(KEY);
    machine.env = Arc::new(TestEnv::trusting(&root));
    let mut node = machine.start();

    node.running().await;

    assert!(machine.env.dials("localhost") >= 1);
    assert_eq!(control.devices().len(), 1);
    assert!(secure.registrations().is_empty());
    node.stop().await;
}

#[tokio::test]
async fn a_login_without_a_link_in_time_fails_and_a_late_link_still_shows() {
    let control = server().await;
    let machine = Machine::new(&control, "alice");
    machine.env.refuse("127.0.0.1");
    let mut node = machine.start();
    let tries = || machine.env.dials("127.0.0.1");
    // By the third try the node has heard what went wrong with the first.
    within("a third try", machine.env.until(|| tries() >= 3)).await;
    assert_eq!(node.view.borrow().login, MeshLogin::Fetching);

    // Nothing reaches the server, so no socket is waited for while time is skipped.
    tokio::time::pause();
    tokio::time::advance(BOUND).await;
    let why = node.failure().await;
    tokio::time::resume();

    assert!(why.contains("refused"), "{why}");
    let tried = tries();
    within("another try", machine.env.until(|| tries() > tried)).await;
    assert_eq!(node.view.borrow().login, MeshLogin::Failed(why));
    machine.env.unblock("127.0.0.1");
    node.link().await;
    node.stop().await;
}

#[tokio::test]
async fn a_node_that_registered_and_waits_for_its_map_reports_no_failed_login() {
    let control = server().await;
    control.set_map_held(true);
    let machine = Machine::new(&control, "alice").with_key(KEY);
    let mut node = machine.start();
    let polled = control.until(|| !control.polls().is_empty());
    within("the poll for a map", polled).await;

    tokio::time::pause();
    tokio::time::advance(BOUND).await;
    tokio::time::resume();

    let view = node.view.borrow().clone();
    assert_eq!(view.login, MeshLogin::Idle);
    assert_eq!(view.digest.state, BackendState::Starting);
    control.set_map_held(false);
    control.refresh();
    node.running().await;
    node.stop().await;
}

#[tokio::test]
async fn a_login_that_waits_for_approval_is_over() {
    let control = server().await;
    control.set_authorized(false);
    let machine = Machine::new(&control, "alice");
    let mut node = machine.start();
    node.link().await;
    control.approve();

    let waiting = node.until("the wait for approval", |view| {
        view.digest.state == BackendState::NeedsApproval
    });
    let view = waiting.await;

    assert_eq!(view.login, MeshLogin::Idle);
    control.set_authorized(true);
    node.running().await;
    node.stop().await;
}

#[tokio::test]
async fn a_node_that_needs_a_login_says_it_is_asking_and_has_no_node_of_its_own() {
    let control = server().await;
    control.set_silent(true);
    let machine = Machine::new(&control, "alice");
    let mut node = machine.start();

    let first = node.until("word of a login", |view| view.login != MeshLogin::Idle);
    let view = first.await;

    assert_eq!(view.login, MeshLogin::Fetching);
    assert_eq!(view.digest.state, BackendState::NeedsLogin);
    assert_eq!(view.digest.own, None);
    assert!(view.digest.peers.is_empty());
    within("login", node.node.login(MeshLoginBy::Link))
        .await
        .unwrap();
    control.set_silent(false);
    node.link().await;
    node.stop().await;
}

#[tokio::test]
async fn a_logout_whose_dial_times_out_says_so() {
    let control = server().await;
    let machine = Machine::new(&control, "alice").with_key(KEY);
    let mut node = machine.start();
    node.running().await;
    machine.env.hang("127.0.0.1");

    tokio::time::pause();
    // Longer than the product's own bound, which is what has to end it.
    let answer = timeout(2 * BOUND, node.node.logout()).await;
    tokio::time::resume();

    let answer = answer.expect("the logout to end by itself");
    assert!(
        matches!(&answer, Err(NodeError::Retry(err)) if err.kind() == io::ErrorKind::TimedOut),
        "{answer:?}"
    );
    node.stop().await;
}

#[tokio::test]
async fn a_stop_ends_a_request_in_flight_and_answers_it() {
    let control = server().await;
    let machine = Machine::new(&control, "alice").with_key(KEY);
    let mut node = machine.start();
    node.running().await;
    control.set_silent(true);
    let dialed = machine.env.dials("127.0.0.1");
    let logout = tokio::spawn(node.node.logout());
    let out = machine
        .env
        .until(|| machine.env.dials("127.0.0.1") > dialed);
    within("the logout to reach for the server", out).await;

    let stopping = Instant::now();
    node.stop().await;

    // The server never answers, and the request has all of its bound left.
    assert!(stopping.elapsed() < BOUND / 3, "{:?}", stopping.elapsed());
    let answer = within("an answer", logout).await.unwrap();
    assert!(answer.is_err(), "{answer:?}");
}
