//! Tailnet Lock, read only: which peers carry a signature the tailnet's own keys vouch for.

mod aum;
mod cbor;
mod chain;
mod sign;
mod signature;
mod state;
pub(crate) mod store;

use ts_keys::NodePublicKey;

use aum::{Aum, Kind};
pub(crate) use aum::{hash_text, parse_hash};
pub(crate) use chain::SyncOffer;
pub(crate) use sign::{Credential, resign};
pub(crate) use signature::{Candidate, Refusal};

pub(crate) type AumHash = [u8; 32];

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(crate) struct Untrusted(pub(crate) String);

impl Untrusted {
    fn new(why: impl Into<String>) -> Self {
        Self(why.into())
    }
}

/// Never compacted here, and a chain longer than Go walks does not open.
#[derive(Clone, Debug)]
pub(crate) struct Authority {
    aums: chain::Aums,
    chain: chain::Chain,
}

impl Authority {
    /// Verifies every descendant of the active chain's start; `active` picks among chains.
    pub(crate) fn open(
        updates: &[Vec<u8>],
        active: Option<AumHash>,
    ) -> Result<Authority, Untrusted> {
        let mut aums = chain::Aums::new();
        for update in updates {
            let aum = Aum::decode(update)?;
            aums.insert(aum.hash(), aum);
        }
        let chain = chain::active(&aums, active)?;
        chain::verify_from(&aums, chain.oldest)?;
        Ok(Authority { aums, chain })
    }

    /// A new authority from the checkpoint the control server hands out. The caller refuses a
    /// disallowed [`state_id`](Self::state_id) before storing [`head`](Self::head).
    pub(crate) fn bootstrap(genesis: &[u8]) -> Result<Authority, Untrusted> {
        let aum = Aum::decode(genesis)?;
        let (Kind::Checkpoint, Some(state)) = (aum.kind, &aum.state) else {
            return Err(Untrusted::new("an authority starts from a checkpoint"));
        };
        chain::verify(&aum, state, true, false)?;
        let hash = aum.hash();
        let aums = chain::Aums::from([(hash, aum)]);
        let chain = chain::active(&aums, Some(hash))?;
        Ok(Authority { aums, chain })
    }

    pub(crate) fn head(&self) -> AumHash {
        self.chain.head
    }

    /// As a profile's `DisallowedTKAStateIDs` spells it.
    pub(crate) fn state_id(&self) -> String {
        format!("{}:{}", self.chain.state.id1, self.chain.state.id2)
    }

    /// Leaves `self` as it is unless all of `updates` verify; returns what to store, parents first.
    pub(crate) fn advance(&mut self, updates: &[Vec<u8>]) -> Result<Vec<AumHash>, Untrusted> {
        let updates = updates
            .iter()
            .map(|update| Aum::decode(update))
            .collect::<Result<_, _>>()?;
        let (chain, added) = chain::inform(&mut self.aums, &self.chain, updates)?;
        self.chain = chain;
        Ok(added)
    }

    pub(crate) fn admits(&self, node: &NodePublicKey, signature: &[u8]) -> Result<(), Untrusted> {
        signature::admits(&self.chain.state, node, signature)
    }

    pub(crate) fn refusals(&self, peers: &[Candidate<'_>]) -> Vec<Option<Refusal>> {
        signature::refusals(&self.chain.state, peers)
    }

    pub(crate) fn may_disable(&self, secret: &[u8]) -> bool {
        self.chain.state.disabled_by(secret)
    }

    pub(crate) fn sync_offer(&self) -> SyncOffer {
        chain::offer(&self.aums, &self.chain)
    }

    /// The updates the control server lacks by its offer. Go sends them whether or not the node
    /// signs, and applies none of the server's when this fails.
    pub(crate) fn missing(&self, remote: &SyncOffer) -> Result<Vec<Vec<u8>>, Untrusted> {
        let missing = chain::missing(&self.aums, &self.chain, remote)?;
        let held = missing.iter().filter_map(|hash| self.aums.get(hash));
        Ok(held.map(Aum::to_bytes).collect())
    }
}

#[cfg(test)]
mod fixtures {
    use base64::Engine as _;
    use base64::prelude::BASE64_STANDARD;
    use serde_json::Value;

    use super::{Authority, hash_text};

    fn json(text: &str) -> Value {
        serde_json::from_str(text).unwrap()
    }

    pub(super) fn vectors() -> Value {
        json(include_str!("../../testdata/lock-vectors.json"))
    }

    pub(super) fn edges() -> Value {
        json(include_str!("../../testdata/ed25519-edges.json"))
    }

    pub(super) fn stores() -> Value {
        json(include_str!("../../testdata/lock-stores.json"))
    }

    pub(super) fn b64(value: &Value) -> Vec<u8> {
        BASE64_STANDARD.decode(value.as_str().unwrap()).unwrap()
    }

    pub(super) fn hex(value: &Value) -> Vec<u8> {
        let digits = value.as_str().unwrap().as_bytes();
        digits
            .chunks(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    pub(super) fn chain(vectors: &Value) -> Vec<Vec<u8>> {
        let chain = vectors["chain"].as_array().unwrap();
        chain.iter().map(|item| b64(&item["bytes"])).collect()
    }

    pub(super) fn authority(vectors: &Value) -> Authority {
        let chain = chain(vectors);
        let mut authority = Authority::bootstrap(&chain[0]).unwrap();
        authority.advance(&chain[1..]).unwrap();
        authority
    }

    pub(super) fn assert_at(authority: &Authority, case: &Value, name: &Value) {
        assert_eq!(hash_text(&authority.head()), case["head"], "{name}");
        let keys = authority.chain.state.keys();
        let mut held: Vec<_> = keys.iter().map(|key| key.id().to_vec()).collect();
        let trusted = case["trusted"].as_array().unwrap();
        let mut trusted: Vec<_> = trusted.iter().map(b64).collect();
        held.sort();
        trusted.sort();
        assert_eq!(held, trusted, "{name}");
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn gos_chain_ends_at_gos_head() {
        let vectors = fixtures::vectors();
        let name = json!("chain");
        fixtures::assert_at(&fixtures::authority(&vectors), &vectors, &name);
        let opened = Authority::open(&fixtures::chain(&vectors), None).unwrap();
        fixtures::assert_at(&opened, &vectors, &name);
        assert!(opened.may_disable(&fixtures::b64(&vectors["disablement_secret"])));
        assert!(!opened.may_disable(&[0; 32]));
    }

    #[test]
    fn a_batch_with_one_bad_update_changes_nothing() {
        let chain = fixtures::chain(&fixtures::vectors());
        let mut forged = chain[2].clone();
        *forged.last_mut().unwrap() ^= 1;

        let mut authority = Authority::bootstrap(&chain[0]).unwrap();
        let start = authority.head();
        let batch = [chain[1].clone(), forged.clone()];
        assert!(authority.advance(&batch).is_err());
        assert_eq!(authority.head(), start);
        assert_eq!(authority.aums.len(), 1);
        assert!(authority.advance(&chain[2..3]).is_err());

        assert_eq!(
            authority.advance(&chain[1..]).unwrap().len(),
            chain.len() - 1
        );
        assert!(authority.advance(&chain[1..]).unwrap().is_empty());

        assert!(Authority::open(&[chain[0].clone(), chain[1].clone(), forged], None).is_err());
        assert!(Authority::bootstrap(&chain[1]).is_err());
    }

    #[test]
    fn the_end_that_is_behind_gets_what_it_lacks() {
        let vectors = fixtures::vectors();
        let chain = fixtures::chain(&vectors);
        let ahead = fixtures::authority(&vectors);
        let behind = Authority::bootstrap(&chain[0]).unwrap();
        assert_eq!(ahead.missing(&behind.sync_offer()).unwrap(), chain[1..]);
        assert!(behind.missing(&ahead.sync_offer()).unwrap().is_empty());
        assert!(ahead.missing(&ahead.sync_offer()).unwrap().is_empty());
    }
}
