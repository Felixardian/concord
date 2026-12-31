use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use concord_common::Tasks;
use concord_common::sync::lock;
use concord_platform::HomeEntry;
use serde_json::Value;
use ts_keys::{MachineKeyPair, NodeKeyPair};

use super::document::{self, Document};
use super::profile::{self, View};
use crate::lock::store::LOCK_STATES;
use crate::types::{NodeConfig, NodeError, Secret};

/// The file as last read or written. It alone writes it, whole, with whatever it does not know
/// kept as found.
pub(crate) struct Store {
    config: Arc<NodeConfig>,
    held: Arc<Mutex<Held>>,
}

#[derive(Default)]
struct Held {
    file: Document,
    view: View,
}

#[derive(Clone)]
pub(crate) struct Profile {
    /// The store's to choose: [`Change::LoggedIn`] ignores it. Empty while the login is not known
    /// in full, and so not on disk.
    pub(crate) id: String,
    pub(crate) control_url: String,
    pub(crate) node_key: Option<NodeKeyPair>,
    pub(crate) old_node_key: Option<NodeKeyPair>,
    /// Go's 64-byte Ed25519 private key in its `nlpriv:` text form. Every node has one, whether
    /// or not Tailnet Lock is on.
    pub(crate) lock_key: Option<Secret>,
    pub(crate) node_id: String,
    /// `tailcfg.UserProfile`, as the control server sent it.
    pub(crate) user: Value,
    pub(crate) logged_out: bool,
    pub(crate) disallowed_lock_ids: Vec<String>,
}

impl Profile {
    /// Go looks for no other profile of a login without either, and gives it no ID of its own.
    pub(crate) fn is_known(&self) -> bool {
        let login_name = self.user.get("LoginName").and_then(Value::as_str);
        !self.node_id.is_empty() && login_name.is_some_and(|name| !name.is_empty())
    }
}

/// One operation of the user's or the server's, written in one replacement of the file.
pub(crate) enum Change {
    /// Before the first registration, on its own.
    MachineKey(MachineKeyPair),
    LoggedIn {
        profile: Box<Profile>,
        /// `ipn.NetworkProfile`.
        network: Value,
        /// The digest of the auth key that is not to be sent by itself from now on.
        retired: Option<[u8; 32]>,
    },
    LoggedOut {
        retire: Option<[u8; 32]>,
    },
    Forget {
        profile: String,
    },
}

impl Store {
    pub(crate) async fn open(config: Arc<NodeConfig>, tasks: &Tasks) -> Result<Self, NodeError> {
        let held = if config.ephemeral {
            Held::default()
        } else {
            let config = config.clone();
            tasks
                .spawn_blocking(move || read(&config))
                .await
                .map_err(|_| NodeError::Fatal("reading the Tailscale state failed".into()))??
        };
        Ok(Self {
            config,
            held: Arc::new(Mutex::new(held)),
        })
    }

    pub(crate) fn machine_key(&self) -> Option<MachineKeyPair> {
        lock(&self.held).view.machine_key.clone()
    }

    /// `None` before the first login and once a logout was confirmed.
    pub(crate) fn current(&self) -> Option<Profile> {
        lock(&self.held).view.current.clone()
    }

    pub(crate) fn retired_auth_key(&self) -> Option<[u8; 32]> {
        lock(&self.held).view.retired
    }

    /// On `Err` the file and this store are as they were. `Ok(Some(warning))` replaced the file
    /// without its directory being synced.
    pub(crate) async fn commit(
        &mut self,
        change: Change,
        tasks: &Tasks,
    ) -> Result<Option<String>, NodeError> {
        let (config, held) = (self.config.clone(), self.held.clone());
        // The file and this store change in one closure: a caller that stops waiting must not
        // leave the store behind the file, for its next write to undo this one.
        tasks
            .spawn_blocking(move || apply(&config, &mut lock(&held), &change))
            .await
            .map_err(|_| NodeError::Fatal("writing the Tailscale state failed".into()))?
    }
}

fn state_path(config: &NodeConfig) -> PathBuf {
    config.state_dir.join(document::FILE)
}

fn unusable(path: &Path, why: &document::Unusable) -> NodeError {
    NodeError::Fatal(format!("Tailscale state {}: {why}", path.display()))
}

fn retry(doing: &str, path: &Path, err: &io::Error) -> NodeError {
    let message = format!("{doing} {}: {err}", path.display());
    NodeError::Retry(io::Error::new(err.kind(), message))
}

fn read(config: &NodeConfig) -> Result<Held, NodeError> {
    let path = state_path(config);
    let file = document::load(&config.home, &path).map_err(|why| unusable(&path, &why))?;
    let view = View::read(&file).map_err(|why| unusable(&path, &why))?;
    Ok(Held { file, view })
}

fn apply(
    config: &NodeConfig,
    held: &mut Held,
    change: &Change,
) -> Result<Option<String>, NodeError> {
    if let Change::LoggedIn { profile, .. } = change
        && !profile.is_known()
        && held
            .view
            .current
            .as_ref()
            .is_none_or(|last| last.id.is_empty())
    {
        held.view.current = Some(Profile {
            id: String::new(),
            ..Profile::clone(profile)
        });
        return Ok(None);
    }
    let path = state_path(config);
    let mut file = held.file.clone();
    let edited = match change {
        Change::MachineKey(key) => {
            profile::set_machine_key(&mut file, key);
            Ok(())
        }
        Change::LoggedIn {
            profile: login,
            network,
            retired,
        } => {
            let reserved = if config.ephemeral {
                Vec::new()
            } else {
                lock_state_ids(config)?
            };
            profile::set_retired(&mut file, retired.as_ref());
            profile::log_in(&mut file, login, network, config, &reserved)
        }
        Change::LoggedOut { retire } => {
            if let Some(hash) = retire {
                profile::set_retired(&mut file, Some(hash));
            }
            profile::log_out(&mut file)
        }
        Change::Forget { profile: id } => profile::forget(&mut file, id),
    };
    edited.map_err(|why| unusable(&path, &why))?;
    // Read back first: nothing goes to disk that the next start would refuse.
    let view = View::read(&file).map_err(|why| unusable(&path, &why))?;
    if file == held.file {
        held.view = view;
        return Ok(None);
    }
    let warning = if config.ephemeral {
        None
    } else {
        document::save(&config.home, &path, &file).map_err(|err| retry("writing", &path, &err))?
    };
    *held = Held { file, view };
    Ok(warning)
}

fn lock_state_ids(config: &NodeConfig) -> Result<Vec<String>, NodeError> {
    let path = config.state_dir.join(LOCK_STATES);
    let listed = match config.home.open_read_entry(&path) {
        Ok(HomeEntry::Dir(dir)) => dir.read_entries(),
        Ok(HomeEntry::File { .. }) => Ok(Vec::new()),
        Err(err) => Err(err),
    };
    match listed {
        Ok(entries) => Ok(entries.into_iter().map(|(name, _)| name).collect()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(err) => Err(retry("listing", &path, &err)),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fs;

    use base64::Engine as _;
    use base64::prelude::BASE64_STANDARD;
    use serde_json::json;
    use tempfile::TempDir;
    use tokio_util::sync::CancellationToken;
    use tokio_util::task::TaskTracker;
    use ts_keys::ExportableKey as _;

    use super::super::document::Object;
    use super::super::profile::tests::{config, login};
    use super::*;

    const RETIRED: &str = "_concord/retired-auth-key";

    struct Home {
        dir: TempDir,
        config: Arc<NodeConfig>,
        tasks: Tasks,
    }

    impl Home {
        fn new() -> Self {
            Self::with(false)
        }

        fn with(ephemeral: bool) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let mut config = config(dir.path());
            config.ephemeral = ephemeral;
            Self {
                dir,
                config: Arc::new(config),
                tasks: Tasks::current(TaskTracker::new(), CancellationToken::new()),
            }
        }

        fn file(&self) -> PathBuf {
            self.dir.path().join("tailscale").join(document::FILE)
        }

        /// Puts a state file in place; one Go wrote goes in as it is.
        fn seed(&self, bytes: &[u8]) {
            fs::create_dir_all(self.dir.path().join("tailscale")).unwrap();
            fs::write(self.file(), bytes).unwrap();
        }

        fn entries(&self) -> Object {
            serde_json::from_slice(&fs::read(self.file()).unwrap()).unwrap()
        }

        async fn open(&self) -> Result<Store, NodeError> {
            Store::open(self.config.clone(), &self.tasks).await
        }

        async fn commit(&self, store: &mut Store, change: Change) {
            assert_eq!(store.commit(change, &self.tasks).await.unwrap(), None);
        }
    }

    /// Under the names the recorded states have for the tailnet.
    fn logged_in(profile: Profile) -> Change {
        Change::LoggedIn {
            profile: Box::new(profile),
            network: json!({
                "MagicDNSName": "fake.test", "DomainName": "fake.test", "DisplayName": "",
            }),
            retired: None,
        }
    }

    fn bytes(file: &Object, key: &str) -> Option<Vec<u8>> {
        let text = file.get(key)?.as_str().unwrap();
        Some(BASE64_STANDARD.decode(text).unwrap())
    }

    fn json_in(file: &Object, key: &str) -> Value {
        serde_json::from_slice(&bytes(file, key).unwrap()).unwrap()
    }

    /// The top-level entries that differ, in order.
    fn changed(before: &Object, after: &Object) -> Vec<String> {
        let keys: BTreeSet<&String> = before.keys().chain(after.keys()).collect();
        keys.into_iter()
            .filter(|key| before.get(*key) != after.get(*key))
            .cloned()
            .collect()
    }

    #[tokio::test]
    async fn a_missing_or_empty_state_is_no_login_and_stays_unwritten() {
        for seeded in [None, Some(&b""[..]), Some(b"{}")] {
            let home = Home::new();
            if let Some(bytes) = seeded {
                home.seed(bytes);
            }
            let mut store = home.open().await.unwrap();
            assert!(store.machine_key().is_none());
            assert!(store.current().is_none());
            assert!(store.retired_auth_key().is_none());

            home.commit(&mut store, Change::LoggedOut { retire: None })
                .await;
            assert_eq!(fs::read(home.file()).ok().as_deref(), seeded);
        }
    }

    #[tokio::test]
    async fn an_unreadable_state_is_fatal_and_left_alone() {
        for bytes in [
            &b"{"[..],
            br#"{"_machinekey":"!"}"#,
            br#"{"_current-profile":"cHJvZmlsZS1hYWFh","_profiles":""}"#,
        ] {
            let home = Home::new();
            home.seed(bytes);
            let Err(NodeError::Fatal(why)) = home.open().await else {
                panic!("a state that cannot be read opened");
            };
            assert!(why.contains(document::FILE), "{why}");
            assert_eq!(fs::read(home.file()).unwrap(), bytes);
        }

        let home = Home::new();
        fs::create_dir_all(home.file()).unwrap();
        assert!(matches!(home.open().await, Err(NodeError::Fatal(_))));
    }

    #[tokio::test]
    async fn each_operation_is_read_back_by_the_next_run() {
        let home = Home::new();
        let mut store = home.open().await.unwrap();
        let machine = MachineKeyPair::random();
        home.commit(&mut store, Change::MachineKey(machine.clone()))
            .await;
        assert!(home.entries().keys().eq(["_machinekey"]));

        home.commit(&mut store, logged_in(login(7, "n1"))).await;
        let id = store.current().unwrap().id;
        let retire = Some([7; 32]);
        home.commit(&mut store, Change::LoggedOut { retire }).await;

        let mut store = home.open().await.unwrap();
        assert_eq!(store.machine_key(), Some(machine));
        assert_eq!(store.retired_auth_key(), retire);
        let profile = store.current().unwrap();
        assert!(profile.logged_out && profile.node_key.is_none());
        assert_eq!(profile.id, id);

        home.commit(&mut store, Change::Forget { profile: id })
            .await;
        let store = home.open().await.unwrap();
        assert!(store.current().is_none());
        assert_eq!(store.retired_auth_key(), retire);
        assert!(store.machine_key().is_some());
    }

    #[tokio::test]
    async fn a_retired_key_is_written_as_its_thirty_two_bytes() {
        let home = Home::new();
        let mut store = home.open().await.unwrap();
        let retire = Some([9; 32]);
        home.commit(&mut store, Change::LoggedOut { retire }).await;

        let file = home.entries();
        assert!(file.keys().eq([RETIRED]));
        assert_eq!(bytes(&file, RETIRED).unwrap(), [9; 32]);
    }

    #[tokio::test]
    async fn a_login_not_known_in_full_is_held_and_stored_once_it_is() {
        let home = Home::new();
        let mut store = home.open().await.unwrap();
        let mut early = login(7, "n1");
        early.user = json!({ "ID": 7, "LoginName": "" });
        home.commit(&mut store, logged_in(early)).await;
        let held = store.current().unwrap();
        assert!(held.id.is_empty() && held.node_key.is_some());
        assert!(!home.file().exists());

        home.commit(&mut store, logged_in(login(7, "n1"))).await;
        let stored = store.current().unwrap();
        assert_eq!(stored.id.len(), 4);
        assert_eq!(home.open().await.unwrap().current().unwrap().id, stored.id);
    }

    #[tokio::test]
    async fn a_login_by_link_retires_the_auth_key_with_it() {
        let home = Home::new();
        let mut store = home.open().await.unwrap();
        let change = Change::LoggedIn {
            profile: Box::new(login(7, "n1")),
            network: Value::Null,
            retired: Some([3; 32]),
        };
        home.commit(&mut store, change).await;

        let store = home.open().await.unwrap();
        assert!(store.current().is_some());
        assert_eq!(store.retired_auth_key(), Some([3; 32]));
    }

    #[tokio::test]
    async fn a_change_that_changes_nothing_is_not_written() {
        let home = Home::new();
        let mut store = home.open().await.unwrap();
        home.commit(&mut store, logged_in(login(7, "n1"))).await;
        let profile = store.current().unwrap();

        // Another formatting of the same content shows whether the file is written again.
        let compact = Value::Object(home.entries()).to_string();
        home.seed(compact.as_bytes());
        let mut store = home.open().await.unwrap();
        for change in [
            logged_in(profile),
            Change::Forget {
                profile: "none".into(),
            },
        ] {
            home.commit(&mut store, change).await;
        }
        assert_eq!(fs::read(home.file()).unwrap(), compact.as_bytes());
    }

    #[tokio::test]
    async fn a_failed_write_changes_nothing() {
        let home = Home::new();
        let mut store = home.open().await.unwrap();
        fs::write(home.dir.path().join("tailscale"), b"in the way").unwrap();

        let machine = MachineKeyPair::random();
        let change = || Change::MachineKey(machine.clone());
        let failed = store.commit(change(), &home.tasks).await;

        assert!(matches!(failed, Err(NodeError::Retry(_))));
        assert!(store.machine_key().is_none());

        fs::remove_file(home.dir.path().join("tailscale")).unwrap();
        home.commit(&mut store, change()).await;
        assert_eq!(home.open().await.unwrap().machine_key(), Some(machine));
    }

    #[tokio::test]
    async fn an_ephemeral_node_neither_reads_nor_writes() {
        let home = Home::with(true);
        home.seed(b"not read");
        let mut store = home.open().await.unwrap();
        home.commit(&mut store, Change::MachineKey(MachineKeyPair::random()))
            .await;
        home.commit(&mut store, logged_in(login(7, "n1"))).await;

        assert!(store.machine_key().is_some());
        assert!(store.current().is_some());
        assert_eq!(fs::read(home.file()).unwrap(), b"not read");
    }

    #[tokio::test]
    async fn lock_state_directories_keep_their_ids() {
        let home = Home::new();
        assert!(lock_state_ids(&home.config).unwrap().is_empty());
        let states = home.dir.path().join("tailscale").join(LOCK_STATES);
        fs::create_dir_all(states.join("0a1b")).unwrap();
        assert_eq!(lock_state_ids(&home.config).unwrap(), ["0a1b"]);
    }

    #[tokio::test]
    async fn another_profile_and_unknown_entries_survive_a_login() {
        let home = Home::new();
        let listed = br#"{"ffff":{"Key":"profile-ffff","Future":1}}"#;
        let other = json!({
            "_profiles": BASE64_STANDARD.encode(listed),
            "profile-ffff": BASE64_STANDARD.encode(br#"{"Future":1}"#),
            "later": BASE64_STANDARD.encode([0, 1, 2]),
        });
        home.seed(other.to_string().as_bytes());
        let before = home.entries();
        let mut store = home.open().await.unwrap();
        home.commit(&mut store, logged_in(login(7, "n1"))).await;

        let after = home.entries();
        assert_eq!(after["later"], before["later"]);
        assert_eq!(after["profile-ffff"], before["profile-ffff"]);
        let profiles = json_in(&after, "_profiles");
        assert_eq!(profiles["ffff"]["Future"], 1);
        assert_eq!(profiles.as_object().unwrap().len(), 2);
    }

    fn key_text(key: Option<NodeKeyPair>) -> String {
        key.map_or_else(
            || format!("privkey:{}", "0".repeat(64)),
            |key| key.export().to_string(),
        )
    }

    /// Opens a file the Go node wrote and holds what the store reads against what is in it.
    async fn recorded(text: &str) -> (Home, Store, Object) {
        let home = Home::new();
        home.seed(text.as_bytes());
        let store = home.open().await.unwrap();
        let file = home.entries();

        let machine = store
            .machine_key()
            .map(|key| key.export().to_string().into_bytes());
        assert_eq!(machine, bytes(&file, "_machinekey"));
        assert_eq!(
            store.retired_auth_key().map(Vec::from),
            bytes(&file, RETIRED)
        );
        let named = bytes(&file, "_current-profile").unwrap_or_default();
        let named = String::from_utf8(named).unwrap();
        let listed = json_in(&file, "_profiles");
        let listed = listed
            .as_object()
            .unwrap()
            .iter()
            .find(|(_, entry)| entry["Key"] == named.as_str())
            .map(|(id, _)| id.clone());
        let current = store.current();
        assert_eq!(current.as_ref().map(|profile| profile.id.clone()), listed);
        if let Some(profile) = current {
            let prefs = json_in(&file, &named);
            let persist = &prefs["Config"];
            assert_eq!(profile.control_url, prefs["ControlURL"]);
            assert_eq!(profile.logged_out, prefs["LoggedOut"]);
            assert_eq!(profile.node_id, persist["NodeID"]);
            assert_eq!(profile.user, persist["UserProfile"]);
            assert_eq!(key_text(profile.node_key), persist["PrivateNodeKey"]);
            assert_eq!(key_text(profile.old_node_key), persist["OldPrivateNodeKey"]);
            let lock_key = profile.lock_key.unwrap();
            assert_eq!(lock_key.expose(), persist["NetworkLockKey"]);
        }
        (home, store, file)
    }

    /// Preferences without what a new node key and a login or logout write.
    fn untouched(mut prefs: Value) -> Value {
        if let Some(fields) = prefs.as_object_mut() {
            fields.retain(|name, _| name != "WantRunning" && name != "LoggedOut");
        }
        if let Some(persist) = prefs.get_mut("Config").and_then(Value::as_object_mut) {
            persist.retain(|name, _| name != "PrivateNodeKey" && name != "OldPrivateNodeKey");
        }
        prefs
    }

    /// Registers the current profile with a new node key, which changes nothing else.
    async fn rotate(home: &Home, store: &mut Store) {
        let before = home.entries();
        let mut profile = store.current().unwrap();
        let old = profile.node_key.replace(NodeKeyPair::random());
        let new = profile.node_key.clone();
        let key = format!("profile-{}", profile.id);
        home.commit(store, logged_in(profile)).await;

        let after = home.entries();
        assert_eq!(changed(&before, &after), std::slice::from_ref(&key));
        assert_eq!(
            untouched(json_in(&after, &key)),
            untouched(json_in(&before, &key))
        );
        let read = store.current().unwrap();
        assert!(!read.logged_out);
        assert_eq!((read.node_key, read.old_node_key), (new, old));
    }

    /// Forgets the current profile, which leaves the others and `_current-profile`.
    async fn forget(home: &Home, store: &mut Store) {
        let before = home.entries();
        let id = store.current().unwrap().id;
        let key = format!("profile-{id}");
        let change = Change::Forget {
            profile: id.clone(),
        };
        home.commit(store, change).await;

        let after = home.entries();
        assert_eq!(changed(&before, &after), ["_profiles", key.as_str()]);
        assert!(!after.contains_key(&key));
        let mut others = json_in(&before, "_profiles");
        others
            .as_object_mut()
            .unwrap()
            .retain(|held, _| *held != id);
        assert_eq!(json_in(&after, "_profiles"), others);
        assert!(store.current().is_none());
    }

    #[tokio::test]
    async fn a_go_login_is_read_and_updated_in_place() {
        let text = include_str!("../../testdata/state-logged-in.json");
        let (home, mut store, _) = recorded(text).await;
        let profile = store.current().unwrap();
        assert!(!profile.logged_out && profile.node_key.is_some());
        assert!(store.machine_key().is_some());

        rotate(&home, &mut store).await;
        let before = home.entries();
        let key = format!("profile-{}", profile.id);
        let retire = Some([5; 32]);
        home.commit(&mut store, Change::LoggedOut { retire }).await;
        let after = home.entries();
        assert_eq!(changed(&before, &after), [RETIRED, key.as_str()]);
        assert_eq!(
            untouched(json_in(&after, &key)),
            untouched(json_in(&before, &key))
        );
    }

    #[tokio::test]
    async fn a_go_logout_is_no_login_and_a_new_one_adds_to_it() {
        let text = include_str!("../../testdata/state-logged-out.json");
        let (home, mut store, before) = recorded(text).await;
        assert!(store.current().is_none());
        assert!(store.machine_key().is_some());
        assert_eq!(json_in(&before, "_profiles"), json!({}));

        let change = Change::LoggedIn {
            profile: Box::new(login(7, "n1")),
            network: Value::Null,
            retired: store.retired_auth_key(),
        };
        home.commit(&mut store, change).await;
        let key = format!("profile-{}", store.current().unwrap().id);
        let mut differs = changed(&before, &home.entries());
        // The new ID may be the deleted one again.
        differs.retain(|held| held != "_current-profile");
        assert_eq!(differs, ["_profiles", key.as_str()]);
    }

    #[tokio::test]
    async fn a_go_logout_cut_off_from_the_server_stays_logged_out() {
        let text = include_str!("../../testdata/state-logout-offline.json");
        let (home, mut store, _) = recorded(text).await;
        let profile = store.current().unwrap();
        assert!(profile.logged_out && profile.node_key.is_some());
        assert!(store.retired_auth_key().is_some());

        forget(&home, &mut store).await;
    }

    #[tokio::test]
    async fn a_go_state_with_two_profiles_keeps_the_other_one() {
        let text = include_str!("../../testdata/state-two-profiles.json");
        let (home, mut store, before) = recorded(text).await;
        let profiles = json_in(&before, "_profiles");
        assert_eq!(profiles.as_object().unwrap().len(), 2);

        rotate(&home, &mut store).await;
        forget(&home, &mut store).await;
    }

    #[tokio::test]
    async fn a_go_state_under_tailnet_lock_keeps_its_lock_key() {
        let text = include_str!("../../testdata/state-lock.json");
        let (home, mut store, _) = recorded(text).await;
        assert!(store.current().unwrap().lock_key.is_some());

        rotate(&home, &mut store).await;
    }
}
