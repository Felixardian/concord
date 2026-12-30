//! The keys and disablement values in force at one point of the chain, and how an update
//! changes them.

use std::collections::BTreeSet;

use argon2::{Algorithm, Argon2, Params, Version};

use super::aum::{Aum, Key, Kind, to_hash};
use super::cbor::{self, Value, Writer};
use super::{AumHash, Untrusted};

const MAX_DISABLEMENT_VALUES: usize = 32;
const MAX_KEYS: usize = 512;
const DISABLEMENT_LENGTH: usize = 32;

const DISABLEMENT_SALT: &[u8] = b"tailscale network-lock disablement salt";

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct State {
    /// The update that led here; `None` before the first, and always in a checkpoint's own.
    pub(super) last: Option<AumHash>,
    pub(super) disablement: Option<Vec<Option<Vec<u8>>>>,
    pub(super) keys: Option<Vec<Key>>,
    pub(super) id1: u64,
    pub(super) id2: u64,
}

impl State {
    pub(super) fn from_value(value: &Value<'_>) -> Result<Self, Untrusted> {
        let fields = value.fields()?;
        let disablement = fields.get(2).map_or(Ok(None), Value::array)?;
        let keys = fields.get(3).map_or(Ok(None), Value::array)?;
        Ok(Self {
            last: fields.bytes(1)?.map(|hash| to_hash(&hash)),
            disablement: disablement
                .map(|values| values.iter().map(Value::bytes).collect::<Result<_, _>>())
                .transpose()?,
            keys: keys
                .map(|keys| keys.iter().map(Key::from_value).collect::<Result<_, _>>())
                .transpose()?,
            id1: fields.uint(4)?,
            id2: fields.uint(5)?,
        })
    }

    pub(super) fn encode(&self, out: &mut Vec<u8>) {
        let mut writer = Writer::default();
        cbor::bytes(
            writer.field(1),
            self.last.as_ref().map(<[u8; 32]>::as_slice),
        );
        cbor::array(
            writer.field(2),
            self.disablement.as_deref(),
            |out, value| {
                cbor::bytes(out, value.as_deref());
            },
        );
        cbor::array(writer.field(3), self.keys.as_deref(), |out, key| {
            key.encode(out);
        });
        if self.id1 != 0 {
            cbor::uint(writer.field(4), self.id1);
        }
        if self.id2 != 0 {
            cbor::uint(writer.field(5), self.id2);
        }
        writer.finish(out);
    }

    pub(super) fn validate_checkpoint(&self) -> Result<(), Untrusted> {
        let refuse = |why: &str| Err(Untrusted::new(format!("checkpoint: {why}")));
        if self.last.is_some() {
            return refuse("names a parent");
        }
        let values = self.disablement.as_deref().unwrap_or_default();
        if values.is_empty() || values.len() > MAX_DISABLEMENT_VALUES {
            return refuse("disablement values out of range");
        }
        let mut seen = BTreeSet::new();
        for value in values {
            let value = value.as_deref().unwrap_or_default();
            if value.len() != DISABLEMENT_LENGTH || !seen.insert(value) {
                return refuse("a disablement value is malformed or repeated");
            }
        }
        let keys = self.keys();
        if keys.is_empty() || keys.len() > MAX_KEYS {
            return refuse("keys out of range");
        }
        let mut seen = BTreeSet::new();
        for key in keys {
            key.validate()?;
            if !seen.insert(key.id()) {
                return refuse("a key is repeated");
            }
        }
        Ok(())
    }

    pub(super) fn keys(&self) -> &[Key] {
        self.keys.as_deref().unwrap_or_default()
    }

    pub(super) fn key(&self, id: &[u8]) -> Option<&Key> {
        self.keys().iter().find(|key| key.id() == id)
    }

    /// The state after `aum`, whose hash is `hash` and whose signatures the caller has checked.
    pub(super) fn apply(&self, aum: &Aum, hash: AumHash) -> Result<State, Untrusted> {
        let refuse = |why: &str| Err(Untrusted::new(why));
        if let Some(last) = &self.last
            && aum.prev.as_deref() != Some(last.as_slice())
        {
            return refuse("the update does not follow the last one");
        }
        let id = aum.key_id.as_deref().unwrap_or_default();
        let mut next = self.clone();
        match aum.kind {
            Kind::Checkpoint => {
                let Some(state) = &aum.state else {
                    return refuse("a checkpoint without a state");
                };
                if (state.id1, state.id2) != (self.id1, self.id2) {
                    return refuse("the checkpoint is of another authority");
                }
                next = state.clone();
            }
            Kind::AddKey => {
                let Some(key) = aum.key.as_ref().filter(|key| key.is_ed25519()) else {
                    return refuse("no key to add");
                };
                if self.key(key.id()).is_some() {
                    return refuse("the key is trusted already");
                }
                next.keys.get_or_insert_default().push(key.clone());
            }
            Kind::UpdateKey => {
                let Some(mut key) = self.key(id).cloned() else {
                    return refuse("key not found");
                };
                if let Some(votes) = aum.votes {
                    key.votes = votes;
                }
                if let Some(meta) = &aum.meta {
                    key.meta = Some(meta.clone());
                }
                key.validate()?;
                for held in next.keys.iter_mut().flatten() {
                    if held.id() == id {
                        *held = key.clone();
                    }
                }
            }
            Kind::RemoveKey => {
                let index = self.keys().iter().position(|key| key.id() == id);
                let (Some(index), Some(keys)) = (index, next.keys.as_mut()) else {
                    return refuse("key not found");
                };
                keys.remove(index);
            }
            Kind::NoOp | Kind::Other(_) => {}
        }
        next.last = Some(hash);
        Ok(next)
    }

    pub(super) fn disabled_by(&self, secret: &[u8]) -> bool {
        let Some(derived) = disablement_value(secret) else {
            return false;
        };
        let values = self.disablement.iter().flatten();
        values.flatten().any(|value| value.as_slice() == derived)
    }
}

/// Argon2i with Go's parameters. The values it is compared with are public.
fn disablement_value(secret: &[u8]) -> Option<[u8; DISABLEMENT_LENGTH]> {
    let params = Params::new(16 * 1024, 4, 4, Some(DISABLEMENT_LENGTH)).ok()?;
    let mut value = [0; DISABLEMENT_LENGTH];
    Argon2::new(Algorithm::Argon2i, Version::V0x13, params)
        .hash_password_into(secret, DISABLEMENT_SALT, &mut value)
        .ok()?;
    Some(value)
}

#[cfg(test)]
mod tests {
    use super::super::fixtures::{self, b64};
    use super::*;

    #[test]
    fn the_disablement_value_is_gos() {
        let vectors = fixtures::vectors();
        let secret = b64(&vectors["disablement_secret"]);
        let value = disablement_value(&secret).unwrap();
        assert_eq!(value.to_vec(), b64(&vectors["disablement_value"]));

        let state = State {
            disablement: Some(vec![None, Some(value.to_vec())]),
            ..State::default()
        };
        assert!(state.disabled_by(&secret));
        assert!(!state.disabled_by(b"another secret"));
    }
}
