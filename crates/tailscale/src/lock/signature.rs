//! Node key signatures, the two Ed25519 checks Go uses, and which peers the signatures of a
//! whole network map leave out.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use ts_keys::{ExportableKey as _, NodePublicKey};

use super::Untrusted;
use super::aum::{Key, blake2s};
use super::cbor::{self, Value, Writer};
use super::state::State;

type NodeBytes = [u8; 32];

/// ZIP-215, what Go's `ed25519consensus` accepts: signatures by trusted keys, on updates and on
/// direct and credential signatures.
pub(super) fn verify_consensus(public: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let (Ok(public), Ok(signature)) = (
        <[u8; 32]>::try_from(public),
        <[u8; 64]>::try_from(signature),
    ) else {
        return false;
    };
    let signature = ed25519_zebra::ed25519::Signature::from_bytes(&signature);
    ed25519_zebra::VerificationKey::try_from(public)
        .is_ok_and(|key| key.verify(&signature, message).is_ok())
}

/// What Go's `crypto/ed25519` accepts, which is less: a rotation's signature by the wrapping
/// key. Not `verify_strict`, and never with the `legacy_compatibility` feature.
fn verify_standard(public: &[u8], message: &[u8], signature: &[u8]) -> bool {
    use ed25519_dalek::Verifier as _;

    let (Ok(public), Ok(signature)) = (
        <[u8; 32]>::try_from(public),
        <[u8; 64]>::try_from(signature),
    ) else {
        return false;
    };
    let signature = ed25519_dalek::Signature::from_bytes(&signature);
    ed25519_dalek::VerifyingKey::from_bytes(&public)
        .is_ok_and(|key| key.verify(message, &signature).is_ok())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SigKind {
    Direct,
    Rotation,
    Credential,
    Other(u8),
}

impl From<u8> for SigKind {
    fn from(code: u8) -> Self {
        match code {
            1 => Self::Direct,
            2 => Self::Rotation,
            3 => Self::Credential,
            other => Self::Other(other),
        }
    }
}

impl SigKind {
    fn code(self) -> u8 {
        match self {
            Self::Direct => 1,
            Self::Rotation => 2,
            Self::Credential => 3,
            Self::Other(code) => code,
        }
    }
}

/// Nesting is bounded by the decoder's, as in Go.
#[derive(Clone, Debug)]
pub(super) struct NodeKeySignature {
    pub(super) kind: SigKind,
    pub(super) pubkey: Vec<u8>,
    pub(super) key_id: Vec<u8>,
    pub(super) signature: Vec<u8>,
    pub(super) nested: Option<Box<NodeKeySignature>>,
    pub(super) wrapping: Vec<u8>,
}

/// What a valid rotation says about the keys before it.
#[derive(Debug)]
struct Rotation {
    previous: Vec<NodeBytes>,
    /// The wrapping key of the direct signature the rotations began with; `None` when they
    /// began with a credential, which any number of nodes may have used.
    direct_wrapping: Option<Vec<u8>>,
}

/// A node key in Go's binary form.
pub(super) fn marshal(node: &NodeBytes) -> Vec<u8> {
    [b"np".as_slice(), node].concat()
}

fn unmarshal(binary: &[u8]) -> Result<NodeBytes, Untrusted> {
    binary
        .strip_prefix(b"np")
        .and_then(|node| node.try_into().ok())
        .ok_or_else(|| Untrusted::new("a signature does not hold a node key"))
}

impl NodeKeySignature {
    pub(super) fn from_value(value: &Value<'_>) -> Result<Self, Untrusted> {
        let fields = value.fields()?;
        let nested = fields.get(5).map(Self::from_value).transpose()?;
        Ok(Self {
            kind: fields.small(1)?.into(),
            pubkey: fields.bytes(2)?.unwrap_or_default(),
            key_id: fields.bytes(3)?.unwrap_or_default(),
            signature: fields.bytes(4)?.unwrap_or_default(),
            nested: nested.map(Box::new),
            wrapping: fields.bytes(6)?.unwrap_or_default(),
        })
    }

    fn encode_with(&self, signature: &[u8], out: &mut Vec<u8>) {
        let mut writer = Writer::default();
        cbor::uint(writer.field(1), self.kind.code().into());
        let mut held = |key, bytes: &[u8]| {
            if !bytes.is_empty() {
                cbor::bytes(writer.field(key), Some(bytes));
            }
        };
        held(2, &self.pubkey);
        held(3, &self.key_id);
        held(4, signature);
        if let Some(nested) = &self.nested {
            nested.encode_with(&nested.signature, writer.field(5));
        }
        if !self.wrapping.is_empty() {
            cbor::bytes(writer.field(6), Some(&self.wrapping));
        }
        writer.finish(out);
    }

    pub(super) fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_with(&self.signature, &mut out);
        out
    }

    pub(super) fn sig_hash(&self) -> [u8; 32] {
        let mut out = Vec::new();
        self.encode_with(&[], &mut out);
        blake2s(&out)
    }

    /// The key that must sign a rotation around this signature.
    fn wrapping_public(&self) -> Option<&[u8]> {
        if !self.wrapping.is_empty() {
            return Some(&self.wrapping);
        }
        match self.kind {
            SigKind::Rotation => self.nested.as_deref()?.wrapping_public(),
            _ => None,
        }
    }

    fn authorizing_key_id(&self) -> Result<&[u8], Untrusted> {
        match (self.kind, &self.nested) {
            (SigKind::Direct | SigKind::Credential, _) if !self.key_id.is_empty() => {
                Ok(&self.key_id)
            }
            (SigKind::Rotation, Some(nested)) => nested.authorizing_key_id(),
            _ => Err(Untrusted::new("a signature names no authorizing key")),
        }
    }

    /// `node` is the marshalled key the signature has to be for; a credential is for none.
    fn verify(&self, node: &[u8], trusted: &Key) -> Result<(), Untrusted> {
        let refuse = |why: &str| Err(Untrusted::new(why));
        if self.kind != SigKind::Credential && self.pubkey != node {
            return refuse("the signature is for another node key");
        }
        let hash = self.sig_hash();
        match (self.kind, &self.nested) {
            (SigKind::Rotation, Some(nested)) => {
                let Some(wrapping) = nested.wrapping_public() else {
                    return refuse("no rotation key");
                };
                if !verify_standard(wrapping, &hash, &self.signature) {
                    return refuse("invalid rotation signature");
                }
                let inner = if nested.kind == SigKind::Credential {
                    Vec::new()
                } else {
                    marshal(&unmarshal(&nested.pubkey)?)
                };
                nested.verify(&inner, trusted)
            }
            (SigKind::Direct | SigKind::Credential, None) => {
                if trusted.is_ed25519() && verify_consensus(trusted.id(), &hash, &self.signature) {
                    Ok(())
                } else {
                    refuse("invalid signature")
                }
            }
            _ => refuse("a signature of an unknown kind or shape"),
        }
    }

    fn rotation(&self) -> Result<Option<Rotation>, Untrusted> {
        if self.kind != SigKind::Rotation {
            return Ok(None);
        }
        let mut previous = Vec::new();
        let mut direct_wrapping = None;
        let mut nested = self.nested.as_deref();
        while let Some(inner) = nested {
            if !inner.pubkey.is_empty() {
                previous.push(unmarshal(&inner.pubkey)?);
            }
            if inner.kind != SigKind::Rotation {
                direct_wrapping = (inner.kind == SigKind::Direct).then(|| inner.wrapping.clone());
                break;
            }
            nested = inner.nested.as_deref();
        }
        Ok(Some(Rotation {
            previous,
            direct_wrapping,
        }))
    }
}

/// Whether `signature` lets `node` onto the tailnet.
fn check(state: &State, node: &NodeBytes, signature: &[u8]) -> Result<Option<Rotation>, Untrusted> {
    let signature = NodeKeySignature::from_value(&cbor::parse(signature)?)?;
    if signature.kind == SigKind::Credential {
        return Err(Untrusted::new("a credential authorizes no node by itself"));
    }
    let Some(trusted) = state.key(signature.authorizing_key_id()?) else {
        return Err(Untrusted::new("signed by an untrusted key"));
    };
    signature.verify(&marshal(node), trusted)?;
    signature.rotation()
}

pub(super) fn admits(
    state: &State,
    node: &NodePublicKey,
    signature: &[u8],
) -> Result<(), Untrusted> {
    check(state, node.export().as_bytes(), signature).map(drop)
}

/// What the lock reads of a peer.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Candidate<'a> {
    pub(crate) key: &'a NodePublicKey,
    pub(crate) signature: &'a [u8],
    /// Needs no signature, but is still dropped if its key was rotated away.
    pub(crate) unsigned_peer_api_only: bool,
}

#[derive(Debug)]
pub(crate) enum Refusal {
    Unsigned,
    Invalid,
    /// Another peer's signature says this key was rotated away.
    RotatedAway,
    /// Another peer rotated from the same signature at least as often.
    Cloned,
}

/// One verdict for each of `peers`, which must be all of them: a signature can put another
/// peer's key out of use.
pub(super) fn refusals(state: &State, peers: &[Candidate<'_>]) -> Vec<Option<Refusal>> {
    let mut rotated_away = BTreeSet::new();
    let mut by_wrapping: BTreeMap<Vec<u8>, Vec<(NodeBytes, usize)>> = BTreeMap::new();
    let mut verdicts: Vec<_> = peers
        .iter()
        .map(|peer| -> Option<Refusal> {
            if peer.unsigned_peer_api_only {
                return None;
            }
            if peer.signature.is_empty() {
                return Some(Refusal::Unsigned);
            }
            let node = *peer.key.export().as_bytes();
            let rotation = match check(state, &node, peer.signature) {
                Ok(rotation) => rotation?,
                Err(why) => {
                    tracing::debug!("[Tailscale] a peer's signature does not count: {why}");
                    return Some(Refusal::Invalid);
                }
            };
            if let Some(wrapping) = rotation.direct_wrapping {
                let group = by_wrapping.entry(wrapping).or_default();
                group.push((node, rotation.previous.len()));
            }
            rotated_away.extend(rotation.previous);
            None
        })
        .collect();

    let mut cloned = BTreeSet::new();
    for group in by_wrapping.values_mut() {
        group.retain(|(node, _)| !rotated_away.contains(node));
        group.sort_by_key(|&(_, rotations)| Reverse(rotations));
        let tied = matches!(group.as_slice(), [a, b, ..] if a.1 == b.1);
        let kept = usize::from(!tied);
        cloned.extend(group.iter().skip(kept).map(|&(node, _)| node));
    }

    for (verdict, peer) in verdicts.iter_mut().zip(peers) {
        let node = peer.key.export();
        if verdict.is_none() && rotated_away.contains(node.as_bytes()) {
            *verdict = Some(Refusal::RotatedAway);
        } else if verdict.is_none() && cloned.contains(node.as_bytes()) {
            *verdict = Some(Refusal::Cloned);
        }
    }
    verdicts
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer as _, SigningKey};

    use super::super::fixtures::{self, b64, hex};
    use super::*;

    #[test]
    fn go_signatures_get_gos_verdicts() {
        let vectors = fixtures::vectors();
        let authority = fixtures::authority(&vectors);
        for case in vectors["signatures"].as_array().unwrap() {
            let name = &case["name"];
            let node: NodePublicKey = case["node"].as_str().unwrap().parse().ok().unwrap();
            let signature = match &case["signature"] {
                serde_json::Value::Null => Vec::new(),
                signature => b64(signature),
            };
            let verdict = check(&authority.chain.state, node.export().as_bytes(), &signature);
            assert_eq!(verdict.is_ok(), case["ok"].as_bool().unwrap(), "{name}");
            let Ok(Some(rotation)) = verdict else {
                assert!(case["initial"].is_null(), "{name}");
                continue;
            };
            let previous: Vec<NodeBytes> = case["previous"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|key| {
                    let key: NodePublicKey = key.as_str().unwrap().parse().ok().unwrap();
                    *key.export().as_bytes()
                })
                .collect();
            assert_eq!(rotation.previous, previous, "{name}");
            let initial = if rotation.direct_wrapping.is_some() {
                "direct"
            } else {
                "credential"
            };
            assert_eq!(case["initial"].as_str(), Some(initial), "{name}");
        }
    }

    #[test]
    fn each_ed25519_check_accepts_what_gos_does() {
        for (i, case) in fixtures::edges().as_array().unwrap().iter().enumerate() {
            let (key, message) = (hex(&case["key"]), hex(&case["message"]));
            let signature = hex(&case["signature"]);
            let consensus = verify_consensus(&key, &message, &signature);
            assert_eq!(consensus, case["consensus"].as_bool().unwrap(), "case {i}");
            let standard = verify_standard(&key, &message, &signature);
            assert_eq!(standard, case["standard"].as_bool().unwrap(), "case {i}");
        }
    }

    fn encoded(signature: &NodeKeySignature) -> Vec<u8> {
        let mut out = Vec::new();
        signature.encode_with(&signature.signature, &mut out);
        out
    }

    fn node(n: u8) -> NodePublicKey {
        NodePublicKey::from_bytes([n; 32])
    }

    fn signed(
        kind: SigKind,
        for_node: Option<u8>,
        nested: Option<NodeKeySignature>,
        by: &SigningKey,
    ) -> NodeKeySignature {
        let wrapping = SigningKey::from_bytes(&[2; 32]).verifying_key();
        let leaf = nested.is_none();
        let mut signature = NodeKeySignature {
            kind,
            pubkey: for_node.map_or_else(Vec::new, |n| marshal(&[n; 32])),
            key_id: if leaf {
                by.verifying_key().to_bytes().to_vec()
            } else {
                Vec::new()
            },
            signature: Vec::new(),
            nested: nested.map(Box::new),
            wrapping: if leaf {
                wrapping.to_bytes().to_vec()
            } else {
                Vec::new()
            },
        };
        signature.signature = by.sign(&signature.sig_hash()).to_bytes().to_vec();
        signature
    }

    #[test]
    fn a_rotated_or_cloned_key_is_dropped() {
        let trusted = SigningKey::from_bytes(&[1; 32]);
        let wrapping = SigningKey::from_bytes(&[2; 32]);
        let state = State {
            keys: Some(vec![Key {
                kind: 1,
                votes: 1,
                public: Some(trusted.verifying_key().to_bytes().to_vec()),
                meta: None,
            }]),
            ..State::default()
        };
        let first = |kind, n: Option<u8>| signed(kind, n, None, &trusted);
        let rotated = |n, inner| signed(SigKind::Rotation, Some(n), Some(inner), &wrapping);
        let direct = || first(SigKind::Direct, Some(1));
        let refused = |signatures: &[(u8, Vec<u8>)]| {
            let keys: Vec<_> = signatures.iter().map(|(n, _)| node(*n)).collect();
            let peers: Vec<_> = signatures
                .iter()
                .zip(&keys)
                .map(|((_, signature), key)| Candidate {
                    key,
                    signature,
                    unsigned_peer_api_only: false,
                })
                .collect();
            refusals(&state, &peers)
        };

        let mut peers = vec![
            (1, encoded(&direct())),
            (2, encoded(&rotated(2, direct()))),
            (3, encoded(&rotated(3, direct()))),
        ];
        assert!(matches!(
            refused(&peers).as_slice(),
            [
                Some(Refusal::RotatedAway),
                Some(Refusal::Cloned),
                Some(Refusal::Cloned)
            ]
        ));

        peers.push((4, encoded(&rotated(4, rotated(2, direct())))));
        assert!(matches!(
            refused(&peers).as_slice(),
            [
                Some(Refusal::RotatedAway),
                Some(Refusal::RotatedAway),
                Some(Refusal::Cloned),
                None
            ]
        ));

        let credential = || first(SigKind::Credential, None);
        let shared = [
            (5, encoded(&rotated(5, credential()))),
            (6, encoded(&rotated(6, credential()))),
            (7, Vec::new()),
        ];
        assert!(matches!(
            refused(&shared).as_slice(),
            [None, None, Some(Refusal::Unsigned)]
        ));

        let (one, two) = (node(1), node(2));
        let exempt = Candidate {
            key: &one,
            signature: &[],
            unsigned_peer_api_only: true,
        };
        let newer = encoded(&rotated(2, direct()));
        let both = [
            exempt,
            Candidate {
                key: &two,
                signature: &newer,
                unsigned_peer_api_only: false,
            },
        ];
        assert!(matches!(
            refusals(&state, &both).as_slice(),
            [Some(Refusal::RotatedAway), None]
        ));
    }
}
