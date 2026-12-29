//! One update of the chain: its form, its hashes and what makes it well formed.

use std::collections::BTreeMap;

use blake2::{Blake2s256, Digest as _};

use super::cbor::{self, Value, Writer};
use super::state::State;
use super::{AumHash, Untrusted};

const MAX_VOTES: u64 = 4096;
const MAX_META_BYTES: usize = 512;

const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub(super) fn blake2s(data: &[u8]) -> [u8; 32] {
    Blake2s256::digest(data).into()
}

/// A hash as file names and the control server spell it.
pub(crate) fn hash_text(hash: &AumHash) -> String {
    let (mut held, mut bits) = (0u32, 0);
    let mut text = String::new();
    let mut emit = |index: u32| {
        let letter = usize::try_from(index & 31).ok().and_then(|i| BASE32.get(i));
        text.extend(letter.copied().map(char::from));
    };
    for byte in hash {
        held = (held << 8 | u32::from(*byte)) & 0xfff;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            emit(held >> bits);
        }
    }
    if bits > 0 {
        emit(held << (5 - bits));
    }
    text
}

/// The bits left over in the last letter are ignored, as Go ignores them.
pub(crate) fn parse_hash(text: &str) -> Option<AumHash> {
    if text.len() != 52 {
        return None;
    }
    let (mut held, mut bits) = (0u32, 0);
    let mut bytes = Vec::with_capacity(32);
    for letter in text.bytes() {
        let index = BASE32.iter().position(|known| *known == letter)?;
        held = (held << 5 | u32::try_from(index).ok()?) & 0xfff;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            bytes.push(u8::try_from((held >> bits) & 0xff).ok()?);
        }
    }
    bytes.try_into().ok()
}

/// Cut or zero-filled to a hash's length, as Go copies a slice into one.
pub(super) fn to_hash(bytes: &[u8]) -> AumHash {
    let mut hash = AumHash::default();
    for (to, from) in hash.iter_mut().zip(bytes) {
        *to = *from;
    }
    hash
}

/// A key the tailnet trusts, or would.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Key {
    pub(super) kind: u8,
    pub(super) votes: u64,
    pub(super) public: Option<Vec<u8>>,
    pub(super) meta: Option<BTreeMap<String, String>>,
}

impl Key {
    pub(super) fn is_ed25519(&self) -> bool {
        self.kind == 1
    }

    pub(super) fn id(&self) -> &[u8] {
        self.public.as_deref().unwrap_or_default()
    }

    pub(super) fn from_value(value: &Value<'_>) -> Result<Self, Untrusted> {
        let fields = value.fields()?;
        Ok(Self {
            kind: fields.small(1)?,
            votes: fields.uint(2)?,
            public: fields.bytes(3)?,
            meta: fields.get(12).map_or(Ok(None), Value::text_map)?,
        })
    }

    pub(super) fn encode(&self, out: &mut Vec<u8>) {
        let mut writer = Writer::default();
        cbor::uint(writer.field(1), self.kind.into());
        cbor::uint(writer.field(2), self.votes);
        cbor::bytes(writer.field(3), self.public.as_deref());
        if let Some(meta) = self.meta.as_ref().filter(|meta| !meta.is_empty()) {
            cbor::text_map(writer.field(12), meta);
        }
        writer.finish(out);
    }

    pub(super) fn validate(&self) -> Result<(), Untrusted> {
        if self.votes == 0 || self.votes > MAX_VOTES {
            return Err(Untrusted::new("key votes out of range"));
        }
        let meta = self.meta.iter().flatten();
        if meta.map(|(k, v)| k.len() + v.len()).sum::<usize>() > MAX_META_BYTES {
            return Err(Untrusted::new("key metadata too big"));
        }
        if !self.is_ed25519() {
            return Err(Untrusted::new("unrecognized key kind"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct AumSignature {
    pub(super) key_id: Option<Vec<u8>>,
    pub(super) signature: Option<Vec<u8>>,
}

impl AumSignature {
    fn from_value(value: &Value<'_>) -> Result<Self, Untrusted> {
        let fields = value.fields()?;
        Ok(Self {
            key_id: fields.bytes(1)?,
            signature: fields.bytes(2)?,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        let mut writer = Writer::default();
        cbor::bytes(writer.field(1), self.key_id.as_deref());
        cbor::bytes(writer.field(2), self.signature.as_deref());
        writer.finish(out);
    }
}

/// What an update does. A kind of a later version changes nothing but the head.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    AddKey,
    RemoveKey,
    NoOp,
    UpdateKey,
    Checkpoint,
    Other(u8),
}

impl From<u8> for Kind {
    fn from(code: u8) -> Self {
        match code {
            1 => Self::AddKey,
            2 => Self::RemoveKey,
            3 => Self::NoOp,
            4 => Self::UpdateKey,
            5 => Self::Checkpoint,
            other => Self::Other(other),
        }
    }
}

impl Kind {
    fn code(self) -> u8 {
        match self {
            Self::AddKey => 1,
            Self::RemoveKey => 2,
            Self::NoOp => 3,
            Self::UpdateKey => 4,
            Self::Checkpoint => 5,
            Self::Other(code) => code,
        }
    }
}

/// `None` and empty are kept apart where Go tells a nil slice or map from an empty one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Aum {
    pub(super) kind: Kind,
    pub(super) prev: Option<Vec<u8>>,
    pub(super) key: Option<Key>,
    pub(super) key_id: Option<Vec<u8>>,
    pub(super) state: Option<State>,
    pub(super) votes: Option<u64>,
    pub(super) meta: Option<BTreeMap<String, String>>,
    pub(super) signatures: Vec<AumSignature>,
}

impl Aum {
    pub(super) fn decode(data: &[u8]) -> Result<Self, Untrusted> {
        Self::from_value(&cbor::parse(data)?)
    }

    pub(super) fn from_value(value: &Value<'_>) -> Result<Self, Untrusted> {
        let fields = value.fields()?;
        let signatures = fields.get(23).map_or(Ok(None), Value::array)?;
        Ok(Self {
            kind: fields.small(1)?.into(),
            prev: fields.bytes(2)?,
            key: fields.get(3).map(Key::from_value).transpose()?,
            key_id: fields.bytes(4)?,
            state: fields.get(5).map(State::from_value).transpose()?,
            votes: fields.get(6).map(Value::uint).transpose()?,
            meta: fields.get(7).map_or(Ok(None), Value::text_map)?,
            signatures: signatures
                .unwrap_or_default()
                .iter()
                .map(AumSignature::from_value)
                .collect::<Result<_, _>>()?,
        })
    }

    fn encode_with(&self, signatures: &[AumSignature], out: &mut Vec<u8>) {
        let mut writer = Writer::default();
        cbor::uint(writer.field(1), self.kind.code().into());
        cbor::bytes(writer.field(2), self.prev.as_deref());
        if let Some(key) = &self.key {
            key.encode(writer.field(3));
        }
        if let Some(id) = self.key_id.as_deref().filter(|id| !id.is_empty()) {
            cbor::bytes(writer.field(4), Some(id));
        }
        if let Some(state) = &self.state {
            state.encode(writer.field(5));
        }
        if let Some(votes) = self.votes {
            cbor::uint(writer.field(6), votes);
        }
        if let Some(meta) = self.meta.as_ref().filter(|meta| !meta.is_empty()) {
            cbor::text_map(writer.field(7), meta);
        }
        if !signatures.is_empty() {
            cbor::array(writer.field(23), Some(signatures), |out, signature| {
                signature.encode(out);
            });
        }
        writer.finish(out);
    }

    pub(super) fn encode(&self, out: &mut Vec<u8>) {
        self.encode_with(&self.signatures, out);
    }

    pub(super) fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode(&mut out);
        out
    }

    pub(super) fn hash(&self) -> AumHash {
        blake2s(&self.to_bytes())
    }

    /// What the signatures are over: the update without them.
    pub(super) fn sig_hash(&self) -> [u8; 32] {
        let mut out = Vec::new();
        self.encode_with(&[], &mut out);
        blake2s(&out)
    }

    pub(super) fn parent(&self) -> Option<AumHash> {
        let prev = self.prev.as_deref().filter(|prev| !prev.is_empty())?;
        Some(to_hash(prev))
    }

    /// A stored update may have lost an empty `meta` that was all it changed: encoding omits it,
    /// and the signatures are over that encoding, so Go reads such a file back without complaint.
    pub(super) fn validate(&self, stored: bool) -> Result<(), Untrusted> {
        if let Some(key) = &self.key {
            key.validate()?;
        }
        if self.prev.as_ref().is_some_and(Vec::is_empty) {
            return Err(Untrusted::new("an absent parent must be null"));
        }
        let well_formed = |s: &AumSignature| {
            s.key_id.as_ref().is_some_and(|id| id.len() == 32)
                && s.signature.as_ref().is_some_and(|sig| sig.len() == 64)
        };
        if !self.signatures.iter().all(well_formed) {
            return Err(Untrusted::new("malformed signature"));
        }
        if let Some(state) = &self.state {
            state.validate_checkpoint()?;
        }
        let has_id = self.key_id.as_ref().is_some_and(|id| !id.is_empty());
        let (key, id, state) = (
            self.key.is_some(),
            self.key_id.is_some(),
            self.state.is_some(),
        );
        let (votes, meta) = (self.votes.is_some(), self.meta.is_some());
        let fits = match self.kind {
            Kind::AddKey => key && !(id || state || votes || meta),
            Kind::RemoveKey => has_id && !(key || state || votes || meta),
            Kind::UpdateKey => has_id && (stored || votes || meta) && !(key || state),
            Kind::Checkpoint => state && !(id || key || votes || meta),
            Kind::NoOp | Kind::Other(_) => true,
        };
        if !fits {
            return Err(Untrusted::new("fields do not fit the kind of update"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::fixtures::{self, b64};
    use super::*;

    #[test]
    fn go_updates_read_back_byte_for_byte_with_gos_hashes() {
        let vectors = fixtures::vectors();
        let forks = vectors["forks"].as_array().unwrap();
        let stored = forks.iter().flat_map(|f| f["stored"].as_array().unwrap());
        for item in vectors["chain"].as_array().unwrap().iter().chain(stored) {
            let bytes = b64(&item["bytes"]);
            let aum = Aum::decode(&bytes).unwrap();
            aum.validate(false).unwrap();
            assert_eq!(aum.to_bytes(), bytes, "{}", item["kind"]);
            assert_eq!(hash_text(&aum.hash()), item["hash"].as_str().unwrap());
            assert_eq!(aum.sig_hash().to_vec(), b64(&item["sig_hash"]));
            assert_eq!(parse_hash(item["hash"].as_str().unwrap()), Some(aum.hash()));
        }
    }

    #[test]
    fn a_loose_encoding_hashes_as_the_canonical_one() {
        let canonical = [0xa2, 0x01, 0x03, 0x02, 0xf6];
        let loose = [
            0xa3, 0x02, 0xf7, 0x09, 0x61, b'?', 0x18, 0x01, 0x19, 0x00, 0x03,
        ];
        let aum = Aum::decode(&loose).unwrap();
        assert_eq!(aum.to_bytes(), canonical);
        assert_eq!(aum.hash(), blake2s(&canonical));
    }

    #[test]
    fn only_a_whole_hash_parses() {
        let text = hash_text(&[0xa7; 32]);
        assert_eq!(parse_hash(&text), Some([0xa7; 32]));
        assert_eq!(parse_hash(text.get(1..).unwrap()), None);
        assert_eq!(parse_hash(&text.to_lowercase()), None);
    }
}
