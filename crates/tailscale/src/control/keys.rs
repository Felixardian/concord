use ed25519_dalek::SigningKey;
use sha2::{Digest as _, Sha256};

use crate::types::Secret;

const PRIVATE: &str = "nlpriv:";
const PUBLIC: &str = "nlpub:";

/// What an auth key is remembered by once the user has taken the login over from it.
pub(super) fn hash(auth_key: &Secret) -> Option<[u8; 32]> {
    (!auth_key.is_empty()).then(|| Sha256::digest(auth_key.expose()).into())
}

pub(super) fn new_lock_key() -> Secret {
    let key = SigningKey::from_bytes(&rand::random());
    Secret::new(format!("{PRIVATE}{}", hex::encode(key.to_keypair_bytes())))
}

pub(super) fn lock_key(key: &Secret) -> Option<SigningKey> {
    let mut bytes = [0; 64];
    hex::decode_to_slice(key.expose().strip_prefix(PRIVATE)?, &mut bytes).ok()?;
    SigningKey::from_keypair_bytes(&bytes).ok()
}

pub(super) fn lock_public(key: &SigningKey) -> String {
    format!("{PUBLIC}{}", hex::encode(key.verifying_key()))
}
