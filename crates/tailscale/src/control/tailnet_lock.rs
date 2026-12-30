//! Keeps the tailnet's own signing keys level with the control server's copy, and tells which
//! peers they vouch for.

use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use concord_platform::HomeDir;
use serde::Serialize;
use serde::de::DeserializeOwned;
use sha2::{Digest as _, Sha256};
use time::OffsetDateTime;
use tokio::time::{Instant, timeout_at};
use ts_keys::{ExportableKey as _, NodePublicKey};

use super::connect::{Session, unreadable};
use super::map::Tailnet;
use super::{REQUEST_TIMEOUT, Reach};
use crate::lock::store::StoreError;
use crate::lock::{
    AumHash, Authority, Candidate, SyncOffer, Untrusted, hash_text, parse_hash, store,
};
use crate::state::Profile;
use crate::types::NodeError;
use crate::wire::lock::{
    self, Bootstrap, BootstrapResponse, LockRequest, SyncOfferResponse, SyncSend, SyncSendResponse,
    Update,
};

const CAPABILITY: &str = "https://tailscale.com/cap/tailnet-lock";
const MAX_ANSWER_BYTES: usize = 16 << 20;

const LOCKED_OUT: &str = "this node is locked out by Tailnet Lock: no peer will talk to it until \
                          its key is signed";

/// What Tailnet Lock says of one network map.
#[derive(Clone, Default)]
pub(super) struct Verdict {
    pub(super) refused: BTreeSet<i64>,
    pub(super) complaint: Option<String>,
}

/// The authority of one profile. Once there is one, only its own disablement secret removes it.
#[derive(Default)]
pub(super) struct TailnetLock {
    /// Whose authority this is; `None` before the first is read.
    profile: Option<String>,
    authority: Option<Arc<Authority>>,
    /// The verdict on the last map, by the digest of everything it depends on.
    last: Option<([u8; 32], Verdict)>,
}

fn untrusted(why: &Untrusted) -> NodeError {
    io::Error::new(io::ErrorKind::InvalidData, format!("Tailnet Lock: {why}")).into()
}

fn stopped<E>(_: E) -> NodeError {
    NodeError::Fatal("a task on the Tailnet Lock state failed".into())
}

struct Peer {
    id: i64,
    key: NodePublicKey,
    signature: Vec<u8>,
    unsigned_peer_api_only: bool,
}

/// What the control server says of the Lock: on or off, and its head.
fn announced(tailnet: &Tailnet) -> (bool, Option<AumHash>) {
    let Some(info) = &tailnet.lock else {
        return (false, None);
    };
    let head = parse_hash(&info.head);
    let readable = info.head.is_empty() || head.is_some();
    (!info.disabled && readable, head)
}

impl TailnetLock {
    pub(super) fn head(&self) -> String {
        let authority = self.authority.as_ref();
        authority.map_or_else(String::new, |authority| hash_text(&authority.head()))
    }

    /// Reads the authority of `profile` unless it is the one in force. One that is there and
    /// cannot be read is an error: going on without it would trust every peer.
    pub(super) async fn load(&mut self, reach: &Reach, profile: &Profile) -> Result<(), NodeError> {
        if self.profile.as_ref() == Some(&profile.id) {
            return Ok(());
        }
        let authority = match directory(reach, profile) {
            None => None,
            Some(dir) => {
                let home = reach.config.home.clone();
                let read = move || -> Result<Option<Authority>, NodeError> {
                    let bad = |why: &dyn std::fmt::Display| {
                        let dir = dir.display();
                        NodeError::Fatal(format!("Tailnet Lock state {dir}: {why}"))
                    };
                    let stored = store::read(&home, &dir).map_err(|err| bad(&err))?;
                    stored
                        .map(|held| Authority::open(&held.updates, held.active))
                        .transpose()
                        .map_err(|why| bad(&why))
                };
                reach.tasks.spawn_blocking(read).await.map_err(stopped)??
            }
        };
        *self = Self {
            profile: Some(profile.id.clone()),
            authority: authority.map(Arc::new),
            last: None,
        };
        Ok(())
    }

    /// Brings the authority level with the server's first, as far as that goes: what fails leaves
    /// the last one verified and stored in force, and is tried again with the next map.
    pub(super) async fn judge(
        &mut self,
        reach: &Reach,
        profile: &Profile,
        tailnet: &Tailnet,
    ) -> Result<Verdict, NodeError> {
        let mut unchecked = None;
        if self.is_behind(tailnet) {
            match Box::pin(self.sync(reach, profile, tailnet)).await {
                Ok(()) => {}
                Err(err @ NodeError::Fatal(_)) => return Err(err),
                Err(err) => {
                    tracing::warn!("[Tailscale] syncing Tailnet Lock: {err}");
                    unchecked = self.authority.is_none().then(|| {
                        format!("Tailnet Lock is on, but peers are not checked yet: {err}")
                    });
                }
            }
        }
        let Some(authority) = self.authority.clone() else {
            return Ok(Verdict {
                refused: BTreeSet::new(),
                complaint: unchecked,
            });
        };
        let inputs = digest(&authority, tailnet);
        if let Some((last, verdict)) = &self.last
            && *last == inputs
        {
            return Ok(verdict.clone());
        }
        let own = tailnet
            .own
            .key
            .map(|key| (key, tailnet.own.key_signature.clone()));
        let mut keyless = BTreeSet::new();
        let mut peers = Vec::new();
        for (&id, node) in &tailnet.peers {
            match node.key {
                Some(key) => peers.push(Peer {
                    id,
                    key,
                    signature: node.key_signature.clone(),
                    unsigned_peer_api_only: node.unsigned_peer_api_only,
                }),
                None => {
                    keyless.insert(id);
                }
            }
        }
        let check = move || check(&authority, own, &peers);
        let mut verdict = reach.tasks.spawn_blocking(check).await.map_err(stopped)?;
        verdict.refused.append(&mut keyless);
        self.last = Some((inputs, verdict.clone()));
        Ok(verdict)
    }

    fn is_behind(&self, tailnet: &Tailnet) -> bool {
        let (wanted, head) = announced(tailnet);
        match &self.authority {
            None => wanted && tailnet.own.cap_map.contains_key(CAPABILITY),
            Some(authority) => !wanted || head != Some(authority.head()),
        }
    }

    async fn sync(
        &mut self,
        reach: &Reach,
        profile: &Profile,
        tailnet: &Tailnet,
    ) -> Result<(), NodeError> {
        let Some(key) = tailnet
            .own
            .key
            .or_else(|| profile.node_key.as_ref().map(|key| key.public))
        else {
            return Ok(());
        };
        let (wanted, head) = announced(tailnet);
        let until = Instant::now() + REQUEST_TIMEOUT;
        let session = bounded(until, reach.open()).await?;
        let server = Server {
            session,
            key,
            until,
        };
        let authority = match self.authority.clone() {
            None => {
                let answer: BootstrapResponse =
                    server.ask("bootstrap", String::new(), Bootstrap {}).await?;
                let genesis = Authority::bootstrap(&answer.genesis.0);
                let genesis = genesis.map_err(|why| untrusted(&why))?;
                let state_id = genesis.state_id();
                if profile.disallowed_lock_ids.contains(&state_id) {
                    let why = format!("the state {state_id} was disabled on this device");
                    return Err(untrusted(&Untrusted(why)));
                }
                let added = vec![genesis.head()];
                self.adopt(reach, profile, genesis, added).await?
            }
            Some(authority) if !wanted => {
                let answer: BootstrapResponse =
                    server.ask("bootstrap", self.head(), Bootstrap {}).await?;
                if self
                    .disable(reach, profile, answer.disablement_secret)
                    .await?
                {
                    return Ok(());
                }
                tracing::warn!("[Tailscale] Tailnet Lock stays on: wrong disablement secret");
                if head == Some(authority.head()) {
                    return Ok(());
                }
                authority
            }
            Some(authority) => authority,
        };
        self.exchange(reach, profile, &server, authority).await
    }

    async fn exchange(
        &mut self,
        reach: &Reach,
        profile: &Profile,
        server: &Server,
        mut authority: Arc<Authority>,
    ) -> Result<(), NodeError> {
        let offer = authority.sync_offer();
        let ancestors = offer.ancestors.iter().map(hash_text).collect();
        let answer: SyncOfferResponse = server
            .ask(
                "sync/offer",
                hash_text(&offer.head),
                lock::SyncOffer { ancestors },
            )
            .await?;
        let theirs = read_offer(&answer).ok_or_else(|| {
            untrusted(&Untrusted(
                "the control server's offer has no valid hash".into(),
            ))
        })?;
        if theirs.head == offer.head {
            return Ok(());
        }
        let missing = authority.missing(&theirs).map_err(|why| untrusted(&why))?;
        if !answer.missing.is_empty() {
            let updates: Vec<Vec<u8>> = answer.missing.into_iter().map(|u| u.0).collect();
            let advance = move || {
                let mut next = Authority::clone(&authority);
                next.advance(&updates).map(|added| (next, added))
            };
            let advanced = reach.tasks.spawn_blocking(advance).await.map_err(stopped)?;
            let (next, added) = advanced.map_err(|why| untrusted(&why))?;
            authority = self.adopt(reach, profile, next, added).await?;
        }
        let ours = hash_text(&authority.head());
        let send = SyncSend {
            missing: missing.into_iter().map(Update).collect(),
            interactive: false,
        };
        let answer: SyncSendResponse = server.ask("sync/send", ours.clone(), send).await?;
        if answer.head != ours {
            tracing::warn!(
                "[Tailscale] Tailnet Lock differs from the control server's after a sync"
            );
        }
        Ok(())
    }

    /// In force only once it is on disk.
    async fn adopt(
        &mut self,
        reach: &Reach,
        profile: &Profile,
        next: Authority,
        added: Vec<AumHash>,
    ) -> Result<Arc<Authority>, NodeError> {
        let next = Arc::new(next);
        let stored = next.clone();
        let now = OffsetDateTime::now_utc().unix_timestamp();
        self.settle(reach, profile, Some(next.clone()), move |home, dir| {
            store::write(home, dir, &stored, &added, now)
        })
        .await?;
        Ok(next)
    }

    /// Puts `next` in force once `write` has it on disk. No time bound cuts between the two.
    async fn settle(
        &mut self,
        reach: &Reach,
        profile: &Profile,
        next: Option<Arc<Authority>>,
        write: impl FnOnce(&HomeDir, &Path) -> Result<(), StoreError> + Send + 'static,
    ) -> Result<(), NodeError> {
        if let Some(dir) = directory(reach, profile) {
            let home = reach.config.home.clone();
            let write = move || write(&home, &dir);
            let written = reach.tasks.spawn_blocking(write).await.map_err(stopped)?;
            written.map_err(|err| io::Error::other(err.to_string()))?;
        }
        self.authority = next;
        self.last = None;
        Ok(())
    }

    /// Whether `secret` was the right one, and the authority is gone.
    async fn disable(
        &mut self,
        reach: &Reach,
        profile: &Profile,
        secret: Vec<u8>,
    ) -> Result<bool, NodeError> {
        let Some(authority) = self.authority.clone() else {
            return Ok(true);
        };
        let checked = authority.clone();
        let check = move || checked.may_disable(&secret);
        if !reach.tasks.spawn_blocking(check).await.map_err(stopped)? {
            return Ok(false);
        }
        self.settle(reach, profile, None, move |home, dir| {
            store::remove(home, dir, &authority)
        })
        .await?;
        Ok(true)
    }
}

/// An ephemeral node writes nothing.
fn directory(reach: &Reach, profile: &Profile) -> Option<PathBuf> {
    let config = &reach.config;
    (!config.ephemeral && !profile.id.is_empty())
        .then(|| store::directory(&config.state_dir, &profile.id))
}

fn read_offer(answer: &SyncOfferResponse) -> Option<SyncOffer> {
    Some(SyncOffer {
        head: parse_hash(&answer.head)?,
        ancestors: answer
            .ancestors
            .iter()
            .map(|hash| parse_hash(hash))
            .collect::<Option<_>>()?,
    })
}

fn digest(authority: &Authority, tailnet: &Tailnet) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(authority.head());
    let own = (&0, &tailnet.own);
    for (id, node) in std::iter::once(own).chain(&tailnet.peers) {
        hash.update(id.to_be_bytes());
        hash.update([
            u8::from(node.unsigned_peer_api_only),
            u8::from(node.key.is_some()),
        ]);
        if let Some(key) = &node.key {
            hash.update(key.export().as_bytes());
        }
        hash.update(node.key_signature.len().to_be_bytes());
        hash.update(&node.key_signature);
    }
    hash.finalize().into()
}

fn check(authority: &Authority, own: Option<(NodePublicKey, Vec<u8>)>, peers: &[Peer]) -> Verdict {
    let candidates: Vec<Candidate<'_>> = peers
        .iter()
        .map(|peer| Candidate {
            key: &peer.key,
            signature: &peer.signature,
            unsigned_peer_api_only: peer.unsigned_peer_api_only,
        })
        .collect();
    let mut refused = BTreeSet::new();
    for (peer, refusal) in peers.iter().zip(authority.refusals(&candidates)) {
        if let Some(why) = refusal {
            tracing::info!(
                "[Tailscale] Tailnet Lock turns node {} away: {why:?}",
                peer.id
            );
            refused.insert(peer.id);
        }
    }
    let locked_out =
        own.is_some_and(|(key, signature)| authority.admits(&key, &signature).is_err());
    Verdict {
        refused,
        complaint: locked_out.then(|| LOCKED_OUT.to_owned()),
    }
}

async fn bounded<T>(
    until: Instant,
    work: impl Future<Output = Result<T, NodeError>>,
) -> Result<T, NodeError> {
    timeout_at(until, work)
        .await
        .unwrap_or_else(|_| Err(io::Error::from(io::ErrorKind::TimedOut).into()))
}

struct Server {
    session: Session,
    key: NodePublicKey,
    /// When the whole exchange is given up.
    until: Instant,
}

impl Server {
    async fn ask<T: Serialize + Sync, A: DeserializeOwned>(
        &self,
        what: &str,
        head: String,
        rest: T,
    ) -> Result<A, NodeError> {
        let request = LockRequest::new(self.key, head, rest);
        let path = format!("/machine/tka/{what}");
        let asking = self.session.get(&path, &request, MAX_ANSWER_BYTES);
        let answer = bounded(self.until, asking).await?;
        Ok(serde_json::from_slice(&answer).map_err(|err| unreadable(&err))?)
    }
}
