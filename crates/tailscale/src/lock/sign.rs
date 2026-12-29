//! The signatures this node makes itself: for a new node key of its own, and with the key an
//! auth key carries.

use base64::Engine as _;
use base64::alphabet::STANDARD;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
use ed25519_dalek::{Signer as _, SigningKey};
use ts_keys::{ExportableKey as _, NodePublicKey};

use super::Untrusted;
use super::cbor;
use super::signature::{NodeKeySignature, SigKind, marshal};

/// One more rotation around as many is past the nesting the decoder takes.
const MAX_PREVIOUS_KEYS: usize = 15;

fn rotation(pubkey: Vec<u8>, nested: NodeKeySignature, by: &SigningKey) -> NodeKeySignature {
    let mut signature = NodeKeySignature {
        kind: SigKind::Rotation,
        pubkey,
        key_id: Vec::new(),
        signature: Vec::new(),
        nested: Some(Box::new(nested)),
        wrapping: Vec::new(),
    };
    signature.signature = by.sign(&signature.sig_hash()).to_bytes().to_vec();
    signature
}

/// The signature of an earlier key of this node, carried over to `node` with its Lock key.
pub(crate) fn resign(
    lock_key: &SigningKey,
    node: &NodePublicKey,
    old: &[u8],
) -> Result<Vec<u8>, Untrusted> {
    let signature = NodeKeySignature::from_value(&cbor::parse(old)?)?;
    let pubkey = marshal(node.export().as_bytes());
    if signature.pubkey == pubkey {
        return Ok(old.to_vec());
    }
    Ok(rotation(pubkey, trimmed(signature, lock_key), lock_key).to_bytes())
}

/// Without the oldest keys before this one, the first signature kept, when there are too many.
fn trimmed(signature: NodeKeySignature, lock_key: &SigningKey) -> NodeKeySignature {
    if signature.kind != SigKind::Rotation {
        return signature;
    }
    let mut keys = vec![signature.pubkey.clone()];
    let mut inner = signature.nested.as_deref();
    while let Some(nested) = inner {
        if !nested.pubkey.is_empty() {
            keys.push(nested.pubkey.clone());
        }
        if nested.kind != SigKind::Rotation {
            break;
        }
        inner = nested.nested.as_deref();
    }
    let Some(first) = inner.filter(|_| keys.len() > MAX_PREVIOUS_KEYS) else {
        return signature;
    };
    let kept = keys.into_iter().take(MAX_PREVIOUS_KEYS - 1);
    kept.rev()
        .fold(first.clone(), |nested, key| rotation(key, nested, lock_key))
}

#[derive(Clone)]
pub(crate) struct Credential {
    signature: NodeKeySignature,
    key: SigningKey,
}

impl Credential {
    /// The part of an auth key after `--TL`, which holds a private key.
    pub(crate) fn parse(text: &str) -> Result<Self, Untrusted> {
        // Go decodes without padding and ignores bits left over.
        let config = GeneralPurposeConfig::new()
            .with_encode_padding(false)
            .with_decode_padding_mode(base64::engine::DecodePaddingMode::RequireNone)
            .with_decode_allow_trailing_bits(true);
        let base64 = GeneralPurpose::new(&STANDARD, config);
        let bad = || Untrusted::new("the auth key's Tailnet Lock part is damaged");
        let (signature, key) = text.split_once('-').ok_or_else(bad)?;
        let signature = base64.decode(signature).map_err(|_| bad())?;
        let signature = NodeKeySignature::from_value(&cbor::parse(&signature)?)?;
        let key = base64.decode(key).map_err(|_| bad())?;
        let key: [u8; 64] = key.try_into().map_err(|_| bad())?;
        let key = SigningKey::from_keypair_bytes(&key).map_err(|_| bad())?;
        if signature.kind != SigKind::Credential {
            return Err(bad());
        }
        Ok(Self { signature, key })
    }

    pub(crate) fn sign(&self, node: &NodePublicKey) -> Vec<u8> {
        let pubkey = marshal(node.export().as_bytes());
        rotation(pubkey, self.signature.clone(), &self.key).to_bytes()
    }
}

#[cfg(test)]
mod tests {
    use base64::engine::general_purpose::STANDARD_NO_PAD;

    use super::super::aum::Key;
    use super::super::signature::admits;
    use super::super::state::State;
    use super::*;

    fn key(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n; 32])
    }

    fn trusting(key: &SigningKey) -> State {
        State {
            keys: Some(vec![Key {
                kind: 1,
                votes: 1,
                public: Some(key.verifying_key().to_bytes().to_vec()),
                meta: None,
            }]),
            ..State::default()
        }
    }

    fn first(kind: SigKind, node: Option<u8>, by: &SigningKey, own: &SigningKey) -> Vec<u8> {
        let mut signature = NodeKeySignature {
            kind,
            pubkey: node.map_or_else(Vec::new, |n| marshal(&[n; 32])),
            key_id: by.verifying_key().to_bytes().to_vec(),
            signature: Vec::new(),
            nested: None,
            wrapping: own.verifying_key().to_bytes().to_vec(),
        };
        signature.signature = by.sign(&signature.sig_hash()).to_bytes().to_vec();
        signature.to_bytes()
    }

    #[test]
    fn a_new_node_key_stays_signed_however_often_it_changes() {
        let (trusted, own) = (key(1), key(2));
        let state = trusting(&trusted);
        let mut signature = first(SigKind::Direct, Some(1), &trusted, &own);
        for n in 2..40 {
            let node = NodePublicKey::from_bytes([n; 32]);
            signature = resign(&own, &node, &signature).unwrap();
            admits(&state, &node, &signature).unwrap();
            assert_eq!(resign(&own, &node, &signature).unwrap(), signature);
        }
        let node = NodePublicKey::from_bytes([50; 32]);
        let foreign = resign(&key(3), &node, &signature).unwrap();
        assert!(admits(&state, &node, &foreign).is_err());
    }

    #[test]
    fn a_signed_auth_key_signs_the_node() {
        let (trusted, delegated) = (key(1), key(2));
        let signature = first(SigKind::Credential, None, &trusted, &delegated);
        let part = |bytes: &[u8]| STANDARD_NO_PAD.encode(bytes);
        let text = format!(
            "{}-{}",
            part(&signature),
            part(&delegated.to_keypair_bytes())
        );
        let node = NodePublicKey::from_bytes([7; 32]);
        let signed = Credential::parse(&text).ok().unwrap().sign(&node);
        admits(&trusting(&trusted), &node, &signed).unwrap();
        assert!(Credential::parse(&part(&signature)).is_err());
        assert!(Credential::parse("x-y").is_err());
    }
}
