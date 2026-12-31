//! What the entries of the state file mean: Go's `ipn.Prefs` with its `persist.Persist`, its
//! `ipn.LoginProfile` list, and the keys in their text forms.

use std::str::FromStr;

use serde_json::Value;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use ts_keys::{ExportableKey as _, MachineKeyPair, NodeKeyPair};

use super::document::{Document, Object, Unusable};
use super::store::Profile;
use crate::types::{NodeConfig, Secret};

const MACHINE_KEY: &str = "_machinekey";
const PROFILES: &str = "_profiles";
const CURRENT: &str = "_current-profile";
const RETIRED: &str = "_concord/retired-auth-key";

const DEFAULT_CONTROL: &str = "https://controlplane.tailscale.com";
const OLD_DEFAULT_CONTROL: &str = "https://login.tailscale.com";

const PRIVATE: &str = "privkey:";
const LOCK_PRIVATE: &str = "nlpriv:";
const KEY_HEX: usize = 64;
/// Go's Ed25519 private key: the seed and the public key.
const LOCK_KEY_HEX: usize = 128;

#[derive(Clone, Default)]
pub(super) struct View {
    pub(super) machine_key: Option<MachineKeyPair>,
    pub(super) current: Option<Profile>,
    pub(super) retired: Option<[u8; 32]>,
}

impl View {
    pub(super) fn read(file: &Document) -> Result<Self, Unusable> {
        Ok(Self {
            machine_key: machine_key(file)?,
            current: current(file)?,
            retired: retired(file)?,
        })
    }
}

fn machine_key(file: &Document) -> Result<Option<MachineKeyPair>, Unusable> {
    let Some(bytes) = file.bytes(MACHINE_KEY)? else {
        return Ok(None);
    };
    // A zero machine key is an error to Go too, unlike the keys of a profile.
    std::str::from_utf8(&bytes)
        .ok()
        .and_then(|text| private_key(text).ok().flatten())
        .map(Some)
        .ok_or_else(|| format!("`{MACHINE_KEY}` is not a machine key").into())
}

fn retired(file: &Document) -> Result<Option<[u8; 32]>, Unusable> {
    match file.bytes(RETIRED)? {
        Some(hash) if !hash.is_empty() => hash
            .try_into()
            .map(Some)
            .map_err(|_| format!("`{RETIRED}` is not a SHA-256 digest").into()),
        _ => Ok(None),
    }
}

/// The digits of a key's text form; `None` for Go's zero key.
fn key_digits<'a>(text: &'a str, prefix: &str, len: usize) -> Result<Option<&'a str>, ()> {
    let digits = text.strip_prefix(prefix).ok_or(())?;
    // `ts_keys` panics on text that is not ASCII, so the digits are checked first.
    if digits.len() != len || !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(());
    }
    Ok(digits.bytes().any(|byte| byte != b'0').then_some(digits))
}

fn private_key<K: FromStr>(text: &str) -> Result<Option<K>, ()> {
    match key_digits(text, PRIVATE, KEY_HEX)? {
        Some(_) => text.parse().map(Some).map_err(|_| ()),
        None => Ok(None),
    }
}

fn zero_key(prefix: &str, len: usize) -> String {
    format!("{prefix}{}", "0".repeat(len))
}

fn field<'a>(object: &'a Object, name: &str) -> Option<&'a Value> {
    object.get(name).filter(|value| !value.is_null())
}

fn text<'a>(object: &'a Object, name: &str) -> Result<&'a str, Unusable> {
    match field(object, name) {
        None => Ok(""),
        Some(Value::String(text)) => Ok(text),
        Some(_) => Err(format!("`{name}` is not a string").into()),
    }
}

fn flag(object: &Object, name: &str) -> Result<bool, Unusable> {
    match field(object, name) {
        None => Ok(false),
        Some(Value::Bool(set)) => Ok(*set),
        Some(_) => Err(format!("`{name}` is not a boolean").into()),
    }
}

fn nested(object: &Object, name: &str) -> Result<Object, Unusable> {
    match field(object, name) {
        None => Ok(Object::new()),
        Some(Value::Object(inner)) => Ok(inner.clone()),
        Some(_) => Err(format!("`{name}` is not an object").into()),
    }
}

fn node_key(persist: &Object, name: &str) -> Result<Option<NodeKeyPair>, Unusable> {
    match text(persist, name)? {
        "" => Ok(None),
        held => private_key(held).map_err(|()| format!("`{name}` is not a node key").into()),
    }
}

fn lock_key(persist: &Object) -> Result<Option<Secret>, Unusable> {
    let name = "NetworkLockKey";
    match text(persist, name)? {
        "" => Ok(None),
        held => key_digits(held, LOCK_PRIVATE, LOCK_KEY_HEX)
            .map(|digits| digits.map(|_| Secret::new(held)))
            .map_err(|()| format!("`{name}` is not a Tailnet Lock key").into()),
    }
}

fn strings(object: &Object, name: &str) -> Result<Vec<String>, Unusable> {
    let wrong = || Unusable::from(format!("`{name}` is not a list of strings"));
    match field(object, name) {
        None => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| item.as_str().map(str::to_owned).ok_or_else(wrong))
            .collect(),
        Some(_) => Err(wrong()),
    }
}

fn profiles(file: &Document) -> Result<Object, Unusable> {
    match file.object(PROFILES)? {
        None if file.contains(PROFILES) => Err(format!("`{PROFILES}` is empty").into()),
        None => Ok(Object::new()),
        Some(all) if all.values().all(Value::is_object) => Ok(all),
        Some(_) => Err(format!("`{PROFILES}` has an entry that is not an object").into()),
    }
}

fn state_key(id: &str, entry: Option<&Value>) -> String {
    match entry.and_then(|entry| entry.get("Key")?.as_str()) {
        Some(key) if !key.is_empty() => key.to_owned(),
        _ => format!("profile-{id}"),
    }
}

/// The ID of the profile `_current-profile` names. Go keeps the name when it deletes a profile,
/// so one that names none is a logout.
fn current_id(file: &Document, all: &Object) -> Result<Option<String>, Unusable> {
    let Some(named) = file.bytes(CURRENT)?.filter(|named| !named.is_empty()) else {
        return Ok(None);
    };
    let named = String::from_utf8(named).map_err(|_| format!("`{CURRENT}` is not text"))?;
    let mut found = all
        .iter()
        .filter(|(_, entry)| entry.get("Key").and_then(Value::as_str) == Some(named.as_str()));
    match (found.next(), found.next()) {
        (first, None) => Ok(first.map(|(id, _)| id.clone())),
        _ => Err(format!("`{PROFILES}` has two profiles under the current key").into()),
    }
}

fn current(file: &Document) -> Result<Option<Profile>, Unusable> {
    let all = profiles(file)?;
    let Some(id) = current_id(file, &all)? else {
        return Ok(None);
    };
    let key = state_key(&id, all.get(&id));
    let Some(prefs) = file.object(&key)? else {
        return Ok(None);
    };
    profile(id, &prefs)
        .map(Some)
        .map_err(|why| why.within(&key))
}

fn profile(id: String, prefs: &Object) -> Result<Profile, Unusable> {
    let persist = nested(prefs, "Config")?;
    nested(&persist, "UserProfile")?;
    Ok(Profile {
        id,
        control_url: text(prefs, "ControlURL")?.to_owned(),
        node_key: node_key(&persist, "PrivateNodeKey")?,
        old_node_key: node_key(&persist, "OldPrivateNodeKey")?,
        lock_key: lock_key(&persist)?,
        node_id: text(&persist, "NodeID")?.to_owned(),
        user: persist.get("UserProfile").cloned().unwrap_or(Value::Null),
        logged_out: flag(prefs, "LoggedOut")?,
        disallowed_lock_ids: strings(&persist, "DisallowedTKAStateIDs")?,
    })
}

pub(super) fn set_machine_key(file: &mut Document, key: &MachineKeyPair) {
    file.set_bytes(MACHINE_KEY, key.export().to_string().as_bytes());
}

pub(super) fn set_retired(file: &mut Document, hash: Option<&[u8; 32]>) {
    match hash {
        Some(hash) => file.set_bytes(RETIRED, hash),
        None => file.remove(RETIRED),
    }
}

pub(super) fn log_out(file: &mut Document) -> Result<(), Unusable> {
    let all = profiles(file)?;
    let Some(id) = current_id(file, &all)? else {
        return Ok(());
    };
    let key = state_key(&id, all.get(&id));
    if let Some(mut prefs) = file.object(&key)? {
        prefs.insert("LoggedOut".into(), true.into());
        prefs.insert("WantRunning".into(), false.into());
        // Go's own node forgets `LoggedOut` when it starts, and joins again with a key it finds.
        let mut persist = nested(&prefs, "Config")?;
        for name in ["PrivateNodeKey", "OldPrivateNodeKey"] {
            if let Some(held) = persist.get_mut(name) {
                *held = zero_key(PRIVATE, KEY_HEX).into();
            }
        }
        if !persist.is_empty() {
            prefs.insert("Config".into(), persist.into());
        }
        file.set_object(&key, prefs);
    }
    Ok(())
}

pub(super) fn forget(file: &mut Document, id: &str) -> Result<(), Unusable> {
    let mut all = profiles(file)?;
    if drop_profile(file, &mut all, id) {
        file.set_object(PROFILES, all);
    }
    Ok(())
}

fn drop_profile(file: &mut Document, all: &mut Object, id: &str) -> bool {
    let Some(entry) = all.get(id) else {
        return false;
    };
    file.remove(&state_key(id, Some(entry)));
    all.retain(|held, _| held != id);
    true
}

fn canonical(control_url: &str) -> &str {
    match control_url {
        "" | OLD_DEFAULT_CONTROL => DEFAULT_CONTROL,
        other => other,
    }
}

fn same_node(entry: &Value, control: &str, login: &Profile) -> bool {
    let url = entry.get("ControlURL").and_then(Value::as_str);
    if canonical(url.unwrap_or_default()) != control {
        return false;
    }
    let user = |of: &Value| of.get("ID").and_then(Value::as_i64).filter(|id| *id != 0);
    let same_user =
        user(&login.user).is_some_and(|id| entry.get("UserProfile").and_then(user) == Some(id));
    let node = entry.get("NodeID").and_then(Value::as_str);
    same_user || node == Some(login.node_id.as_str())
}

/// The order in which Go picks among several matches: oldest first, undated before all.
fn age(entry: Option<&Value>) -> (Option<OffsetDateTime>, &str, &str) {
    let get = |name: &'static str| entry.and_then(|entry| entry.get(name));
    let created = get("Created")
        .and_then(Value::as_str)
        .and_then(|text| OffsetDateTime::parse(text, &Rfc3339).ok());
    let name = get("Name").and_then(Value::as_str);
    let domain = get("NetworkProfile").and_then(|network| network.get("DomainName")?.as_str());
    (
        created,
        name.unwrap_or_default(),
        domain.unwrap_or_default(),
    )
}

/// As Go draws them, and not the name of a Tailnet Lock directory left by an earlier profile.
fn unused_id(file: &Document, all: &Object, reserved: &[String]) -> String {
    loop {
        let id = format!("{:04x}", rand::random::<u16>());
        if !all.contains_key(&id)
            && !file.contains(&format!("profile-{id}"))
            && !reserved.contains(&id)
        {
            return id;
        }
    }
}

fn logged_in(
    file: &Document,
    key: &str,
    login: &Profile,
    config: &NodeConfig,
) -> Result<Object, Unusable> {
    let Some(node_key) = &login.node_key else {
        return Err(String::from("a login without a node key").into());
    };
    let mut prefs = match file.object(key)? {
        Some(prefs) => prefs,
        None => new_prefs(config),
    };
    write_login(&mut prefs, login, node_key).map_err(|why| why.within(key))?;
    Ok(prefs)
}

/// Records a registration under the profile Go would choose, dropping the older duplicates it
/// drops. `reserved` are IDs a new profile must not take.
pub(super) fn log_in(
    file: &mut Document,
    login: &Profile,
    network: &Value,
    config: &NodeConfig,
    reserved: &[String],
) -> Result<(), Unusable> {
    let mut all = profiles(file)?;
    let current = current_id(file, &all)?;
    // Until it is known whose login this is, the list of profiles stays as it is.
    if !login.is_known()
        && let Some(id) = &current
    {
        let key = state_key(id, all.get(id));
        let prefs = logged_in(file, &key, login, config)?;
        file.set_object(&key, prefs);
        return Ok(());
    }
    let control = canonical(&login.control_url);
    let mut matches: Vec<String> = all
        .iter()
        .filter(|(_, entry)| same_node(entry, control, login))
        .map(|(id, _)| id.clone())
        .collect();
    matches.sort_by(|a, b| age(all.get(a)).cmp(&age(all.get(b))));
    let id = match matches.first().or(current.as_ref()) {
        Some(id) => id.clone(),
        None => unused_id(file, &all, reserved),
    };
    for duplicate in matches.iter().skip(1) {
        drop_profile(file, &mut all, duplicate);
    }

    let listed = all.get(&id);
    let new = listed.is_none();
    let key = state_key(&id, listed);
    let mut entry = listed
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let prefs = logged_in(file, &key, login, config)?;

    if new {
        entry.insert("LocalUserID".into(), "".into());
        if let Ok(now) = OffsetDateTime::now_utc().format(&Rfc3339) {
            entry.insert("Created".into(), now.into());
        }
    }
    entry.insert("NetworkProfile".into(), network.clone());
    describe(&mut entry, &prefs, &id, &key)?;

    all.insert(id, entry.into());
    file.set_object(PROFILES, all);
    file.set_object(&key, prefs);
    file.set_bytes(CURRENT, key.as_bytes());
    Ok(())
}

/// The preferences Go's embedded node would start a profile with; every field left out has
/// Go's own default when it loads them.
fn new_prefs(config: &NodeConfig) -> Object {
    let mut prefs = Object::new();
    // Go's default for this one depends on the platform.
    prefs.insert("RouteAll".into(), config.accept_routes.into());
    prefs.insert(
        "ExitNodeAllowLANAccess".into(),
        config.exit_node_allow_lan_access.into(),
    );
    if !config.hostname.is_empty() {
        prefs.insert("Hostname".into(), config.hostname.clone().into());
    }
    if let Some(auto) = config.exit_node.strip_prefix("auto:")
        && !auto.is_empty()
    {
        prefs.insert("AutoExitNode".into(), auto.into());
    }
    prefs
}

fn write_login(
    prefs: &mut Object,
    login: &Profile,
    node_key: &NodeKeyPair,
) -> Result<(), Unusable> {
    let control = canonical(&login.control_url);
    let url = text(prefs, "ControlURL")?;
    if url.is_empty() || canonical(url) != control {
        prefs.insert("ControlURL".into(), control.into());
    }
    prefs.insert("WantRunning".into(), true.into());
    prefs.insert("LoggedOut".into(), false.into());

    let mut persist = nested(prefs, "Config")?;
    let previous = match self::node_key(&persist, "PrivateNodeKey")? {
        Some(held) if held != *node_key => Some(held),
        _ => login.old_node_key.clone(),
    };
    match previous {
        Some(key) => {
            let key = key.export().to_string();
            persist.insert("OldPrivateNodeKey".into(), key.into());
        }
        None => {
            persist
                .entry("OldPrivateNodeKey")
                .or_insert_with(|| zero_key(PRIVATE, KEY_HEX).into());
        }
    }
    let key = node_key.export().to_string();
    persist.insert("PrivateNodeKey".into(), key.into());
    if login.user.is_object() {
        persist.insert("UserProfile".into(), login.user.clone());
    }
    match &login.lock_key {
        Some(key) => {
            persist.insert("NetworkLockKey".into(), key.expose().into());
        }
        None => {
            persist
                .entry("NetworkLockKey")
                .or_insert_with(|| zero_key(LOCK_PRIVATE, LOCK_KEY_HEX).into());
        }
    }
    persist.insert("NodeID".into(), login.node_id.clone().into());
    if login.disallowed_lock_ids.is_empty() {
        persist.retain(|name, _| name != "DisallowedTKAStateIDs");
    } else {
        let ids = login.disallowed_lock_ids.clone();
        persist.insert("DisallowedTKAStateIDs".into(), ids.into());
    }
    prefs.insert("Config".into(), persist.into());
    Ok(())
}

fn describe(entry: &mut Object, prefs: &Object, id: &str, key: &str) -> Result<(), Unusable> {
    let persist = nested(prefs, "Config")?;
    let mut user = nested(&persist, "UserProfile")?;
    let login_name = text(&user, "LoginName")?.to_owned();
    if text(&user, "DisplayName")?.is_empty() {
        user.insert("DisplayName".into(), login_name.clone().into());
    }
    let name = match text(prefs, "ProfileName")? {
        "" => login_name,
        chosen => chosen.to_owned(),
    };
    entry.insert("ID".into(), id.into());
    entry.insert("Name".into(), name.into());
    entry.insert("Key".into(), key.into());
    entry.insert("UserProfile".into(), user.into());
    entry.insert("NodeID".into(), text(&persist, "NodeID")?.into());
    entry.insert("ControlURL".into(), text(prefs, "ControlURL")?.into());
    Ok(())
}

#[cfg(test)]
pub(super) mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;

    use concord_platform::HomeDir;
    use serde_json::json;

    use super::*;

    pub(in crate::state) fn config(root: impl Into<PathBuf>) -> NodeConfig {
        NodeConfig {
            hostname: "host".into(),
            auth_key: Secret::default(),
            control_url: String::new(),
            home: Arc::new(HomeDir::new(root)),
            state_dir: "tailscale".into(),
            ephemeral: false,
            accept_routes: true,
            exit_node: String::new(),
            exit_node_allow_lan_access: false,
        }
    }

    pub(in crate::state) fn login(user: i64, node: &str) -> Profile {
        Profile {
            id: String::new(),
            control_url: String::new(),
            node_key: Some(NodeKeyPair::random()),
            old_node_key: None,
            lock_key: Some(Secret::new(format!("{LOCK_PRIVATE}{}", "1a".repeat(64)))),
            node_id: node.into(),
            user: json!({ "ID": user, "LoginName": format!("user{user}@example.com") }),
            logged_out: false,
            disallowed_lock_ids: Vec::new(),
        }
    }

    fn apply(file: &mut Document, login: &Profile) {
        let network = json!({ "DomainName": "new.example" });
        log_in(file, login, &network, &config("/nowhere"), &[]).unwrap();
    }

    fn view(file: &Document) -> View {
        View::read(file).unwrap()
    }

    fn id(file: &Document) -> String {
        view(file).current.unwrap().id
    }

    fn prefs(file: &Document, id: &str) -> Object {
        file.object(&format!("profile-{id}")).unwrap().unwrap()
    }

    fn entry(file: &Document, id: &str) -> Value {
        profiles(file).unwrap().get(id).unwrap().clone()
    }

    fn edit_prefs(file: &mut Document, id: &str, name: &str, value: Value) {
        let mut held = prefs(file, id);
        held.insert(name.into(), value);
        file.set_object(&format!("profile-{id}"), held);
    }

    #[test]
    fn the_first_login_writes_what_go_loads() {
        let mut file = Document::default();
        let first = login(7, "n1");
        apply(&mut file, &first);

        let id = id(&file);
        assert_eq!(id.len(), 4);
        let key = format!("profile-{id}");
        assert_eq!(file.bytes(CURRENT).unwrap().unwrap(), key.as_bytes());
        let prefs = prefs(&file, &id);
        assert_eq!(prefs["ControlURL"], DEFAULT_CONTROL);
        assert_eq!(prefs["WantRunning"], true);
        assert_eq!(prefs["LoggedOut"], false);
        assert_eq!(prefs["RouteAll"], true);
        assert_eq!(prefs["Hostname"], "host");
        assert_eq!(
            prefs["Config"]["OldPrivateNodeKey"],
            zero_key(PRIVATE, KEY_HEX)
        );
        let entry = entry(&file, &id);
        assert_eq!(entry["ID"], id.as_str());
        assert_eq!(entry["Key"], key.as_str());
        assert_eq!(entry["Name"], "user7@example.com");
        assert_eq!(entry["UserProfile"]["DisplayName"], "user7@example.com");
        assert_eq!(entry["NodeID"], "n1");
        assert_eq!(entry["ControlURL"], DEFAULT_CONTROL);
        assert!(entry["Created"].is_string());

        let read = view(&file).current.unwrap();
        assert_eq!(read.node_key, first.node_key);
        assert!(read.old_node_key.is_none());
        assert!(read.lock_key == first.lock_key);
        assert!(!read.logged_out);
    }

    #[test]
    fn a_new_key_keeps_the_one_before_it_and_every_unknown_field() {
        let mut file = Document::default();
        let mut node = login(7, "n1");
        apply(&mut file, &node);
        let id = id(&file);
        edit_prefs(&mut file, &id, "FutureField", json!({ "a": [1, 2] }));
        let mut held = prefs(&file, &id);
        held["Config"]["AttestationKey"] = json!("kept");
        file.set_object(&format!("profile-{id}"), held);
        file.set_bytes("_other", b"untouched");

        let before = node.node_key.clone();
        node.node_key = Some(NodeKeyPair::random());
        apply(&mut file, &node);

        assert_eq!(self::id(&file), id);
        let read = view(&file).current.unwrap();
        assert_eq!(read.node_key, node.node_key);
        assert_eq!(read.old_node_key, before);
        let prefs = prefs(&file, &id);
        assert_eq!(prefs["FutureField"], json!({ "a": [1, 2] }));
        assert_eq!(prefs["Config"]["AttestationKey"], "kept");
        assert_eq!(file.bytes("_other").unwrap().unwrap(), b"untouched");

        let unchanged = file.clone();
        apply(&mut file, &node);
        assert!(file == unchanged);
    }

    #[test]
    fn another_account_takes_over_the_current_profile() {
        let mut file = Document::default();
        apply(&mut file, &login(7, "n1"));
        let id = id(&file);
        let created = entry(&file, &id)["Created"].clone();
        let mut all = profiles(&file).unwrap();
        all.get_mut(&id).unwrap()["NetworkProfile"]["DomainName"] = json!("old.example");
        file.set_object(PROFILES, all);

        apply(&mut file, &login(8, "n2"));

        assert_eq!(self::id(&file), id);
        assert_eq!(profiles(&file).unwrap().len(), 1);
        let entry = entry(&file, &id);
        assert_eq!(entry["NodeID"], "n2");
        assert_eq!(entry["Created"], created);
        assert_eq!(entry["NetworkProfile"]["DomainName"], "new.example");
    }

    /// `id` listed, with its preferences, without being current.
    fn list(file: &mut Document, id: &str, user: i64, node: &str, created: &str) {
        let mut all = profiles(file).unwrap();
        let key = format!("profile-{id}");
        all.insert(
            id.into(),
            json!({
                "ID": id, "Key": key, "NodeID": node, "ControlURL": DEFAULT_CONTROL,
                "UserProfile": { "ID": user }, "Created": created,
            }),
        );
        file.set_object(PROFILES, all);
        file.set_object(&key, Object::from_iter([("Own".into(), id.into())]));
    }

    #[test]
    fn a_login_returns_to_its_profile_and_drops_the_newer_duplicates() {
        let mut file = Document::default();
        list(&mut file, "bbbb", 7, "n9", "2025-02-01T00:00:00+08:00");
        list(&mut file, "aaaa", 9, "n1", "2025-01-01T00:00:00.5Z");
        list(&mut file, "cccc", 9, "n9", "2024-01-01T00:00:00Z");
        file.set_bytes(CURRENT, b"profile-cccc");

        apply(&mut file, &login(7, "n1"));

        assert_eq!(id(&file), "aaaa");
        let all = profiles(&file).unwrap();
        let ids: Vec<_> = all.keys().map(String::as_str).collect();
        assert_eq!(ids, ["aaaa", "cccc"]);
        assert!(!file.contains("profile-bbbb"));
        assert_eq!(prefs(&file, "aaaa")["Own"], "aaaa");
        assert_eq!(prefs(&file, "cccc").len(), 1);
    }

    #[test]
    fn a_login_not_known_in_full_leaves_the_list_of_profiles() {
        let nameless = |node| Profile {
            user: json!({ "ID": 7, "LoginName": "" }),
            ..login(7, node)
        };
        for partial in [nameless("n1"), login(7, ""), nameless("")] {
            let mut file = Document::default();
            list(&mut file, "aaaa", 9, "n1", "2025-01-01T00:00:00Z");
            list(&mut file, "bbbb", 7, "n9", "2025-02-01T00:00:00Z");
            let mut all = profiles(&file).unwrap();
            all["bbbb"]["NetworkProfile"] = json!({ "DomainName": "corp.example" });
            file.set_object(PROFILES, all);
            file.set_bytes(CURRENT, b"profile-bbbb");
            let listed = file.bytes(PROFILES).unwrap();

            apply(&mut file, &partial);
            assert_eq!(file.bytes(PROFILES).unwrap(), listed);
            assert_eq!(view(&file).current.unwrap().node_key, partial.node_key);

            apply(&mut file, &login(7, "n9"));
            let network = &entry(&file, "bbbb")["NetworkProfile"];
            assert_eq!(network["DomainName"], "new.example");
        }
    }

    #[test]
    fn the_same_account_on_another_server_is_another_login() {
        let mut file = Document::default();
        list(&mut file, "aaaa", 7, "n1", "2025-01-01T00:00:00Z");
        list(&mut file, "bbbb", 8, "n2", "2025-01-01T00:00:00Z");
        file.set_bytes(CURRENT, b"profile-bbbb");
        let mut elsewhere = login(7, "n1");
        elsewhere.control_url = "https://control.example".into();

        apply(&mut file, &elsewhere);

        assert_eq!(id(&file), "bbbb");
        assert_eq!(entry(&file, "aaaa")["ControlURL"], DEFAULT_CONTROL);
        assert_eq!(
            prefs(&file, "bbbb")["ControlURL"],
            "https://control.example"
        );
    }

    #[test]
    fn logout_marks_the_profile_and_forget_removes_it_alone() {
        let mut file = Document::default();
        list(&mut file, "aaaa", 9, "n9", "2025-01-01T00:00:00Z");
        let mut node = login(7, "n1");
        node.old_node_key = Some(NodeKeyPair::random());
        apply(&mut file, &node);
        let id = id(&file);

        log_out(&mut file).unwrap();
        let read = view(&file).current.unwrap();
        assert!(read.logged_out);
        assert!(read.node_key.is_none() && read.old_node_key.is_none());
        assert_eq!(read.lock_key, node.lock_key);
        assert_eq!(prefs(&file, &id)["WantRunning"], false);

        forget(&mut file, &id).unwrap();
        assert!(view(&file).current.is_none());
        assert!(!file.contains(&format!("profile-{id}")));
        assert!(file.contains("profile-aaaa"));
        assert!(profiles(&file).unwrap().contains_key("aaaa"));
        assert!(file.contains(CURRENT));

        apply(&mut file, &login(7, "n1"));
        assert_eq!(profiles(&file).unwrap().len(), 2);
        assert!(!view(&file).current.unwrap().logged_out);
    }

    #[test]
    fn a_new_id_avoids_everything_that_has_one() {
        let mut file = Document::default();
        list(&mut file, "0001", 7, "n1", "2025-01-01T00:00:00Z");
        file.set_bytes("profile-0002", b"{}");
        // All but one are taken, so that a draw which avoided nothing would show.
        let reserved: Vec<String> = (3..0xffff).map(|id| format!("{id:04x}")).collect();
        file.set_bytes("profile-0000", b"{}");
        let id = unused_id(&file, &profiles(&file).unwrap(), &reserved);
        assert_eq!(id, "ffff");
    }

    #[test]
    fn zero_keys_and_absent_fields_are_no_keys() {
        let prefs = json!({ "Config": {
            "PrivateNodeKey": zero_key(PRIVATE, KEY_HEX),
            "NetworkLockKey": zero_key(LOCK_PRIVATE, LOCK_KEY_HEX),
        }});
        for prefs in [prefs, json!({}), json!({ "Config": null })] {
            let read = profile("id".into(), prefs.as_object().unwrap()).unwrap();
            assert!(read.node_key.is_none() && read.old_node_key.is_none());
            assert!(read.lock_key.is_none() && !read.logged_out);
        }
    }

    #[test]
    fn a_malformed_current_profile_or_key_is_refused() {
        let mut file = Document::default();
        apply(&mut file, &login(7, "n1"));
        let id = id(&file);
        for (name, value) in [
            ("Config", json!("text")),
            ("LoggedOut", json!("yes")),
            ("Config", json!({ "PrivateNodeKey": "privkey:12" })),
            ("Config", json!({ "PrivateNodeKey": "é".repeat(32) })),
            (
                "Config",
                json!({ "PrivateNodeKey": format!("{PRIVATE}{}", "é".repeat(32)) }),
            ),
            ("Config", json!({ "NetworkLockKey": "nlpriv:00" })),
        ] {
            let mut broken = file.clone();
            edit_prefs(&mut broken, &id, name, value);
            assert!(View::read(&broken).is_err());
        }
        for (key, bytes) in [
            (MACHINE_KEY, &b""[..]),
            (MACHINE_KEY, b"privkey:zz"),
            (RETIRED, b"short"),
            (PROFILES, b""),
            (PROFILES, b"[]"),
        ] {
            let mut broken = file.clone();
            broken.set_bytes(key, bytes);
            assert!(View::read(&broken).is_err(), "{key}");
        }
        let mut broken = file.clone();
        broken.set_bytes(MACHINE_KEY, zero_key(PRIVATE, KEY_HEX).as_bytes());
        assert!(View::read(&broken).is_err());
    }

    #[test]
    fn a_current_profile_that_is_gone_is_no_login() {
        let mut file = Document::default();
        list(&mut file, "aaaa", 7, "n1", "2025-01-01T00:00:00Z");
        assert!(view(&file).current.is_none());
        file.set_bytes(CURRENT, b"profile-ffff");
        assert!(view(&file).current.is_none());
    }
}
