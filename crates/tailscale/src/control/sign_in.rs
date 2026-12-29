//! Getting the node in: by the key on file, by the auth key, or by a link the user opens.

use std::time::Duration;

use concord_common::mesh::MeshLogin;
use serde_json::json;
use tokio::sync::mpsc;
use tokio::time::Instant;
use ts_keys::NodeKeyPair;

use super::connect::{self, ControlUrl, Session};
use super::feed::{Backoff, hostinfo, pause};
use super::map::Tailnet;
use super::register::{self, Outcome, Registration};
use super::{Actor, Open, Reach, Step, keys, until};
use crate::digest::Digest;
use crate::lock::{Credential, Untrusted, resign};
use crate::state::Profile;
use crate::types::{BackendState, ControlCommand, NodeError, Secret};
use crate::wire::register::{Login, User};

/// Without a link by then the login shows as failed, though it goes on being tried: the bound
/// Concord puts on a call to the node (`concord_common::mesh::CONTROL_TIMEOUT`).
const LINK_TIMEOUT: Duration = Duration::from_secs(30);

/// A login the server has accepted.
pub(super) struct Joined {
    pub(super) key: NodeKeyPair,
    old_key: Option<NodeKeyPair>,
    lock_key: Secret,
    user: User,
    login: Login,
    pub(super) session: Option<Session>,
    /// Not the key on file, so the server may have made another node of it.
    pub(super) fresh: bool,
    /// The user asked for a link though there is an auth key, which is not to be sent again.
    pub(super) by_link: bool,
    pub(super) saved: bool,
}

impl Joined {
    pub(super) fn profile(&self, open: &Open, tailnet: &Tailnet) -> Profile {
        let last = open.store.current();
        // The answer to the registration may be of another user than the map (`direct.go:1251`).
        let (id, login_name, display_name, picture) = match tailnet.users.get(&tailnet.own.user) {
            Some(user) => (
                user.id,
                &user.login_name,
                &user.display_name,
                &user.profile_pic_url,
            ),
            None => (
                self.user.id,
                &self.login.login_name,
                &self.login.display_name,
                &self.login.profile_pic_url,
            ),
        };
        let mut user = json!({ "ID": id, "LoginName": login_name });
        for (name, value) in [("DisplayName", display_name), ("ProfilePicURL", picture)] {
            if !value.is_empty() {
                user[name] = json!(value);
            }
        }
        Profile {
            id: last
                .as_ref()
                .map(|last| last.id.clone())
                .unwrap_or_default(),
            control_url: open.reach.server.to_string(),
            node_key: Some(self.key.clone()),
            old_node_key: self.old_key.clone(),
            lock_key: Some(self.lock_key.clone()),
            node_id: tailnet.own.stable_id.clone(),
            user,
            logged_out: false,
            disallowed_lock_ids: last
                .map(|last| last.disallowed_lock_ids)
                .unwrap_or_default(),
        }
    }
}

/// The auth key proper, and what a signed one carries besides.
fn split(key: &Secret) -> Result<(Secret, Option<Credential>), Untrusted> {
    match key.expose().split_once("--TL") {
        Some((key, lock)) => Ok((Secret::new(key.to_owned()), Some(Credential::parse(lock)?))),
        None => Ok((key.clone(), None)),
    }
}

enum Progress {
    Link(Secret),
    /// In the server's own words.
    Refused(String),
    /// Tried again; what to say if it lasts.
    Trouble(String),
}

struct Attempt {
    reach: Reach,
    /// On file, and how it was signed in before that.
    key: Option<NodeKeyPair>,
    old_key: Option<NodeKeyPair>,
    lock_key: Secret,
    auth_key: Option<Secret>,
    credential: Option<Credential>,
    renew: bool,
    wait: Duration,
    progress: mpsc::Sender<Progress>,
}

impl Actor {
    pub(super) async fn sign_in(
        &mut self,
        open: &mut Open,
        commands: &mut mpsc::Receiver<ControlCommand>,
        asked: bool,
        fresh: bool,
    ) -> Result<Step, NodeError> {
        // Another server is not shown the keys this one knows.
        let profile = open.store.current().filter(|profile| {
            ControlUrl::parse(&profile.control_url).is_ok_and(|url| url == open.reach.server)
        });
        let usable = profile.as_ref().filter(|profile| !profile.logged_out);
        let key = usable.and_then(|profile| profile.node_key.clone());
        let needed = fresh || key.is_none();
        let retired = open.store.retired_auth_key();
        let auth_key = (!asked && keys::hash(&open.auth_key) != retired)
            .then(|| open.auth_key.clone())
            .filter(|key| !key.is_empty());
        let mut complaint = None;
        let (auth_key, credential) = match auth_key.map(|key| split(&key)) {
            Some(Ok((key, credential))) => (Some(key), credential),
            Some(Err(why)) => {
                complaint = Some(why.to_string());
                (None, None)
            }
            None => (None, None),
        };

        let mut phase = if needed {
            MeshLogin::Fetching
        } else {
            MeshLogin::Idle
        };
        let state = if needed {
            BackendState::NeedsLogin
        } else {
            BackendState::Starting
        };
        self.publish(None, Digest::of_state(state), phase.clone(), complaint)
            .await;

        let (progress, mut heard) = mpsc::channel(1);
        let attempt = Attempt {
            reach: open.reach.clone(),
            old_key: usable.and_then(|profile| profile.old_node_key.clone()),
            lock_key: profile
                .as_ref()
                .and_then(|profile| profile.lock_key.clone())
                .unwrap_or_else(keys::new_lock_key),
            key,
            auth_key,
            credential,
            renew: needed,
            wait: std::mem::take(&mut self.rejoin_after),
            progress,
        };
        let mut trying = std::pin::pin!(attempt.run());
        let mut trouble = String::new();
        let mut deadline = needed.then(|| Instant::now() + LINK_TIMEOUT);
        loop {
            tokio::select! {
                command = commands.recv() => match command {
                    Some(ControlCommand::Login(reply)) => {
                        let _ = reply.send(match phase {
                            MeshLogin::Idle => Err(NodeError::NeedsLogin(
                                "tailscale node does not need a login".into(),
                            )),
                            _ => Ok(()),
                        });
                        if matches!(phase, MeshLogin::Ready(_) | MeshLogin::Failed(_)) {
                            return Ok(Step::SignIn { asked: true, fresh: true });
                        }
                    }
                    Some(ControlCommand::Logout(reply)) => {
                        let _ = reply.send(self.log_out(open).await);
                        return Ok(Step::SignIn { asked: false, fresh: true });
                    }
                    None => return std::future::pending().await,
                },
                res = &mut trying => {
                    let mut joined = res?;
                    joined.by_link = asked && !open.auth_key.is_empty();
                    // What is left is the wait for a network map, which is no part of a login.
                    if needed {
                        let starting = Digest::of_state(BackendState::Starting);
                        self.publish(None, starting, MeshLogin::Idle, None).await;
                    }
                    return Ok(Step::Follow(Box::new(joined)));
                }
                Some(progress) = heard.recv() => match progress {
                    Progress::Link(link) => {
                        deadline = None;
                        phase = MeshLogin::Ready(link.expose().to_owned());
                        self.show_login(&phase);
                    }
                    Progress::Refused(why) => {
                        if !matches!(phase, MeshLogin::Ready(_)) {
                            deadline = None;
                            phase = MeshLogin::Failed(why);
                            self.show_login(&phase);
                        }
                    }
                    Progress::Trouble(why) => trouble = why,
                },
                () = until(deadline) => {
                    deadline = None;
                    phase = MeshLogin::Failed(if trouble.is_empty() {
                        format!("the control server sent no login link within {LINK_TIMEOUT:?}")
                    } else {
                        trouble.clone()
                    });
                    self.show_login(&phase);
                }
            }
        }
    }

    fn show_login(&self, phase: &MeshLogin) {
        self.view.send_modify(|view| {
            view.login = phase.clone();
            if view.digest.state != BackendState::NeedsLogin {
                view.digest = Digest::of_state(BackendState::NeedsLogin).into();
            }
        });
    }
}

impl Attempt {
    async fn tell(&self, progress: Progress) {
        let _ = self.progress.send(progress).await;
    }

    /// Returns only what no other try can mend.
    async fn run(mut self) -> Result<Joined, NodeError> {
        pause(&mut self.reach, self.wait).await;
        let mut backoff = Backoff::default();
        let mut session: Option<Session> = None;
        let mut link: Option<Secret> = None;
        let lock_key = keys::lock_key(&self.lock_key)
            .ok_or_else(|| NodeError::Fatal("the saved Tailnet Lock key is damaged".into()))?;
        let lock_public = keys::lock_public(&lock_key);
        let mut earlier: Option<Vec<u8>> = None;
        let mut key = match self.key.take() {
            Some(key) if !self.renew => key,
            last => {
                self.old_key = last.or(self.old_key.take());
                NodeKeyPair::random()
            }
        };
        loop {
            let host = hostinfo(&self.reach);
            let signature = match (&earlier, &self.credential) {
                (Some(earlier), _) => {
                    resign(&lock_key, &key.public, earlier).unwrap_or_else(|why| {
                        tracing::warn!("[Tailscale] signing the new node key: {why}");
                        Vec::new()
                    })
                }
                (None, Some(credential)) => credential.sign(&key.public),
                (None, None) => Vec::new(),
            };
            let registration = Registration {
                key: &key,
                old_key: self.old_key.as_ref(),
                lock_public: &lock_public,
                auth_key: self.auth_key.as_ref(),
                hostinfo: &host,
                ephemeral: self.reach.config.ephemeral,
                signature,
            };
            let outcome = async {
                let session = match session.take().filter(|session| !session.is_closed()) {
                    Some(open) => session.insert(open),
                    None => session.insert(self.reach.open().await?),
                };
                match &link {
                    Some(link) => register::wait(session, &registration, link).await,
                    None => register::register(session, &registration).await,
                }
            }
            .await;
            let wait = match outcome {
                Ok(Outcome::In { user, login, .. }) => {
                    return Ok(Joined {
                        key,
                        old_key: self.old_key,
                        lock_key: self.lock_key,
                        user,
                        login,
                        session,
                        fresh: self.renew,
                        by_link: false,
                        saved: false,
                    });
                }
                Ok(Outcome::Visit(next)) => {
                    let same = link.as_ref() == Some(&next);
                    self.tell(Progress::Link(next.clone())).await;
                    link = Some(next);
                    if same {
                        backoff.next()
                    } else {
                        backoff.reset();
                        continue;
                    }
                }
                Ok(Outcome::KeyExpired) if !self.renew => {
                    self.renew = true;
                    self.old_key = Some(std::mem::replace(&mut key, NodeKeyPair::random()));
                    continue;
                }
                Ok(Outcome::KeyExpired) => {
                    let why = "the control server calls a new key expired";
                    self.tell(Progress::Trouble(why.into())).await;
                    backoff.next()
                }
                Ok(Outcome::Resign(signature)) => {
                    let last = std::mem::replace(&mut key, NodeKeyPair::random());
                    if !self.renew {
                        self.renew = true;
                        self.old_key = Some(last);
                    }
                    link = None;
                    if earlier.replace(signature).is_none() {
                        continue;
                    }
                    let why = "the control server asks for one signature after another";
                    self.tell(Progress::Trouble(why.into())).await;
                    backoff.next()
                }
                Err(NodeError::NeedsLogin(why)) => {
                    link = None;
                    self.tell(Progress::Refused(why)).await;
                    backoff.next()
                }
                Err(NodeError::Retry(err)) => {
                    session = None;
                    let err = NodeError::Retry(err);
                    self.tell(Progress::Trouble(err.to_string())).await;
                    connect::retry_after(&err).unwrap_or_else(|| backoff.next())
                }
                Err(err @ NodeError::Fatal(_)) => return Err(err),
            };
            pause(&mut self.reach, wait).await;
        }
    }
}
