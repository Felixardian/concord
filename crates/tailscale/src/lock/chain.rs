//! The graph of updates: what may join it, which branch counts, and what a sync offers.

use std::cmp::Reverse;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

use super::aum::{Aum, Kind};
use super::signature::verify_consensus;
use super::state::State;
use super::{AumHash, Untrusted};

const MAX_SCAN: usize = 2000;
const MAX_SYNC_HEAD_WALK: usize = 1000;

pub(super) type Aums = BTreeMap<AumHash, Aum>;
type Children = BTreeMap<AumHash, Vec<AumHash>>;

#[derive(Clone, Debug)]
pub(super) struct Chain {
    pub(super) oldest: AumHash,
    pub(super) head: AumHash,
    pub(super) state: State,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SyncOffer {
    pub(crate) head: AumHash,
    /// Checkpoints, newest first, then the oldest update held.
    pub(crate) ancestors: Vec<AumHash>,
}

fn stored(aums: &Aums, hash: AumHash) -> Result<&Aum, Untrusted> {
    aums.get(&hash)
        .ok_or_else(|| Untrusted::new("an update of the chain is missing"))
}

fn too_long() -> Untrusted {
    Untrusted::new("the chain is too long")
}

fn children_of(aums: &Aums) -> Children {
    let mut children = Children::new();
    for (hash, aum) in aums {
        if let Some(parent) = aum.parent() {
            children.entry(parent).or_default().push(*hash);
        }
    }
    children
}

/// The first update of an authority is checked against its own state.
pub(super) fn verify(aum: &Aum, state: &State, first: bool, held: bool) -> Result<(), Untrusted> {
    aum.validate(held)?;
    if !first && (aum.parent().is_none() || aum.parent() != state.last) {
        return Err(Untrusted::new("the update has the wrong parent"));
    }
    if aum.signatures.is_empty() {
        return Err(Untrusted::new("unsigned update"));
    }
    let hash = aum.sig_hash();
    for signature in &aum.signatures {
        let key = signature.key_id.as_deref().and_then(|id| state.key(id));
        let Some(key) = key.filter(|key| key.is_ed25519()) else {
            return Err(Untrusted::new("an update is signed by an untrusted key"));
        };
        let signature = signature.signature.as_deref().unwrap_or_default();
        if !verify_consensus(key.id(), &hash, signature) {
            return Err(Untrusted::new("invalid signature on an update"));
        }
    }
    let last_key = match state.keys() {
        [only] => aum.key_id.as_deref() == Some(only.id()),
        _ => false,
    };
    if aum.kind == Kind::RemoveKey && last_key {
        return Err(Untrusted::new("the last key cannot be removed"));
    }
    Ok(())
}

/// The votes behind `aum`: each trusted signer counts once, others not at all.
fn weight(aum: &Aum, state: &State) -> u64 {
    let signers: BTreeSet<&[u8]> = aum
        .signatures
        .iter()
        .filter_map(|signature| signature.key_id.as_deref())
        .collect();
    signers
        .into_iter()
        .filter_map(|id| state.key(id))
        .fold(0u64, |sum, key| sum.saturating_add(key.votes))
}

/// Of the branches of a fork: the most votes, then a removal, then the lowest hash.
fn pick(aums: &Aums, state: &State, candidates: &[AumHash]) -> Option<AumHash> {
    candidates
        .iter()
        .filter_map(|hash| aums.get_key_value(hash))
        .max_by_key(|(hash, aum)| {
            let removes = aum.kind == Kind::RemoveKey;
            (weight(aum, state), removes, Reverse(**hash))
        })
        .map(|(hash, _)| *hash)
}

/// Along `want`'s own ancestry, on the active chain or not. `None` when `want` is not held.
fn state_at(aums: &Aums, want: AumHash) -> Result<Option<State>, Untrusted> {
    let Some(mut aum) = aums.get(&want) else {
        return Ok(None);
    };
    let mut at = want;
    let mut after = Vec::new();
    let mut state = loop {
        if aum.kind == Kind::Checkpoint {
            let Some(mut state) = aum.state.clone() else {
                return Err(Untrusted::new("a checkpoint without a state"));
            };
            state.last = Some(at);
            break state;
        }
        let Some(parent) = aum.parent() else {
            if !matches!(aum.kind, Kind::NoOp | Kind::AddKey) {
                return Err(Untrusted::new("invalid first update"));
            }
            break State::default().apply(aum, at)?;
        };
        after.push(at);
        if after.len() >= MAX_SCAN {
            return Err(too_long());
        }
        at = parent;
        aum = stored(aums, at)?;
    };
    for hash in after.into_iter().rev() {
        state = state.apply(stored(aums, hash)?, hash)?;
    }
    Ok(Some(state))
}

/// Follows the winning branches to the head or to `until`.
fn fast_forward(
    aums: &Aums,
    children: &Children,
    start: AumHash,
    mut state: State,
    until: Option<AumHash>,
) -> Result<(Vec<AumHash>, State), Untrusted> {
    let mut at = start;
    let mut passed = Vec::new();
    for _ in 0..MAX_SCAN {
        if until == Some(at) {
            return Ok((passed, state));
        }
        let next = children.get(&at).and_then(|c| pick(aums, &state, c));
        let Some(next) = next else {
            return Ok((passed, state));
        };
        state = state.apply(stored(aums, next)?, next)?;
        at = next;
        passed.push(next);
    }
    Err(too_long())
}

/// Among unconnected chains, `hint` names an ancestor in the one last active.
pub(super) fn active(aums: &Aums, hint: Option<AumHash>) -> Result<Chain, Untrusted> {
    let children = children_of(aums);
    // In the order of the heads' hashes, the last chain to reach an ancestor deciding for it.
    let mut ancestors = BTreeMap::new();
    for head in aums.keys().filter(|hash| !children.contains_key(*hash)) {
        let (mut oldest, mut hinted, mut steps) = (*head, false, 0);
        let parent_of = |hash: AumHash| aums.get(&hash).and_then(Aum::parent);
        while let Some(parent) = parent_of(oldest).filter(|p| aums.contains_key(p)) {
            steps += 1;
            if steps >= MAX_SCAN {
                return Err(too_long());
            }
            oldest = parent;
            hinted |= hint == Some(parent);
        }
        ancestors.insert(oldest, hinted);
    }
    let only = ancestors.len() == 1;
    let Some((&oldest, _)) = ancestors.iter().find(|(_, hinted)| only || **hinted) else {
        return Err(Untrusted::new("no chain, or more than one"));
    };
    let state = state_at(aums, oldest)?.ok_or_else(|| Untrusted::new("no chain"))?;
    let (passed, state) = fast_forward(aums, &children, oldest, state, None)?;
    Ok(Chain {
        oldest,
        head: passed.last().copied().unwrap_or(oldest),
        state,
    })
}

/// Checks every update that descends from `oldest`, on every branch. `oldest` itself can only
/// be checked when it began the authority: what signed a later checkpoint is gone.
pub(super) fn verify_from(aums: &Aums, oldest: AumHash) -> Result<(), Untrusted> {
    let children = children_of(aums);
    let root = stored(aums, oldest)?;
    root.validate(true)?;
    if root.parent().is_none()
        && root.kind == Kind::Checkpoint
        && let Some(state) = &root.state
    {
        verify(root, state, true, true)?;
    }
    let start = state_at(aums, oldest)?.ok_or_else(|| Untrusted::new("no chain"))?;
    let mut pending = vec![(oldest, start)];
    while let Some((hash, state)) = pending.pop() {
        for &child in children.get(&hash).into_iter().flatten() {
            let aum = stored(aums, child)?;
            verify(aum, &state, false, true)?;
            pending.push((child, state.apply(aum, child)?));
        }
    }
    Ok(())
}

/// Updates come oldest first and are added all or none; those held are passed over.
pub(super) fn inform(
    aums: &mut Aums,
    chain: &Chain,
    updates: Vec<Aum>,
) -> Result<(Chain, Vec<AumHash>), Untrusted> {
    let mut states = BTreeMap::from([(chain.head, chain.state.clone())]);
    let mut added = Vec::new();
    for aum in updates {
        let hash = aum.hash();
        if aums.contains_key(&hash) {
            continue;
        }
        let Some(parent) = aum.parent() else {
            return Err(Untrusted::new("an update without a parent"));
        };
        let state = match states.entry(parent) {
            Entry::Occupied(known) => known.into_mut(),
            Entry::Vacant(unknown) => unknown.insert(
                state_at(aums, parent)?
                    .ok_or_else(|| Untrusted::new("the parent of an update is missing"))?,
            ),
        };
        verify(&aum, state, false, false)?;
        let next = state.apply(&aum, hash)?;
        states.insert(hash, next);
        added.push((hash, aum));
    }
    let hashes: Vec<AumHash> = added.iter().map(|(hash, _)| *hash).collect();
    if hashes.is_empty() {
        return Ok((chain.clone(), hashes));
    }
    aums.extend(added);
    // The walk the next start makes, with its limits: what it would refuse is not stored.
    match active(aums, Some(chain.oldest)) {
        Ok(chain) => Ok((chain, hashes)),
        Err(refused) => {
            for hash in &hashes {
                aums.remove(hash);
            }
            Err(refused)
        }
    }
}

pub(super) fn offer(aums: &Aums, chain: &Chain) -> SyncOffer {
    let mut ancestors = Vec::new();
    let mut at = chain.head;
    for _ in 0..MAX_SYNC_HEAD_WALK {
        let Some(aum) = aums.get(&at).filter(|_| at != chain.oldest) else {
            break;
        };
        if aum.kind == Kind::Checkpoint {
            ancestors.push(at);
        }
        at = aum.parent().unwrap_or(at);
    }
    ancestors.push(chain.oldest);
    SyncOffer {
        head: chain.head,
        ancestors,
    }
}

pub(super) fn missing(
    aums: &Aums,
    chain: &Chain,
    remote: &SyncOffer,
) -> Result<Vec<AumHash>, Untrusted> {
    if remote.head == chain.head {
        return Ok(Vec::new());
    }
    let children = children_of(aums);
    let mut shared = None;
    if aums.contains_key(&remote.head) {
        let mut at = chain.head;
        for _ in 0..MAX_SYNC_HEAD_WALK {
            let Some(aum) = aums.get(&at) else { break };
            if at == remote.head {
                shared = Some(at);
                break;
            }
            at = aum.parent().unwrap_or(at);
        }
    }
    if shared.is_none() {
        for &ancestor in &remote.ancestors {
            let Some(state) = state_at(aums, ancestor)? else {
                continue;
            };
            let until = Some(chain.head);
            let (passed, _) = fast_forward(aums, &children, ancestor, state, until)?;
            if passed.last().copied().unwrap_or(ancestor) == chain.head {
                shared = Some(ancestor);
                break;
            }
        }
    }
    let none = || Untrusted::new("no update in common with the control server");
    let shared = shared.ok_or_else(none)?;
    let state = state_at(aums, shared)?.ok_or_else(none)?;
    Ok(fast_forward(aums, &children, shared, state, None)?.0)
}

/// Every held update, a branch or a whole chain before what it grows from.
pub(super) fn leaves_first(aums: &Aums, oldest: AumHash) -> Vec<AumHash> {
    let children = children_of(aums);
    let mut under = vec![oldest];
    let mut next = 0;
    while let Some(&hash) = under.get(next) {
        under.extend(children.get(&hash).into_iter().flatten());
        next += 1;
    }
    let connected: BTreeSet<AumHash> = under.iter().copied().collect();
    let apart = aums.keys().filter(|hash| !connected.contains(*hash));
    apart.copied().chain(under.into_iter().rev()).collect()
}

#[cfg(test)]
mod tests {
    use super::super::Authority;
    use super::super::fixtures::{self, b64};

    #[test]
    fn forks_resolve_as_go_resolves_them() {
        for fork in fixtures::vectors()["forks"].as_array().unwrap() {
            let stored = fork["stored"].as_array().unwrap();
            let updates: Vec<_> = stored.iter().map(|item| b64(&item["bytes"])).collect();
            let name = &fork["name"];
            let open = Authority::open(&updates, None).unwrap();
            fixtures::assert_at(&open, fork, name);

            let mut reversed = updates.clone();
            reversed.reverse();
            let open = Authority::open(&reversed, None).unwrap();
            fixtures::assert_at(&open, fork, name);

            let mut grown = Authority::bootstrap(&updates[0]).unwrap();
            for update in &updates[1..] {
                grown.advance(std::slice::from_ref(update)).unwrap();
            }
            fixtures::assert_at(&grown, fork, name);
        }
    }
}
