use ts_keys::NodeKeyPair;

use super::connect::{Session, cut, unreadable};
use crate::types::{CAPABILITY_VERSION, NodeError, Secret};
use crate::wire::hostinfo::Hostinfo;
use crate::wire::register::{
    Login, RegisterAuth, RegisterRequest, RegisterResponse, Signature, User,
};

const REGISTER_PATH: &str = "/machine/register";
const MAX_ANSWER_BYTES: usize = 1 << 20;
const LOGOUT_EXPIRY: time::Duration = time::Duration::seconds(123);

pub(crate) struct Registration<'a> {
    pub(crate) key: &'a NodeKeyPair,
    pub(crate) old_key: Option<&'a NodeKeyPair>,
    pub(crate) lock_public: &'a str,
    pub(crate) auth_key: Option<&'a Secret>,
    pub(crate) hostinfo: &'a Hostinfo,
    pub(crate) ephemeral: bool,
    /// Tailnet Lock's, for `key`; empty for none.
    pub(crate) signature: Vec<u8>,
}

pub(crate) enum Outcome {
    In {
        user: User,
        login: Login,
    },
    /// The user is to open this; [`wait`] then tells how it went.
    Visit(Secret),
    /// The server refused `key` as expired: another one is needed.
    KeyExpired,
    /// Tailnet Lock: sign this for the new key and register again.
    Resign(Vec<u8>),
}

pub(crate) fn usable_auth_key(key: &Secret) -> Result<(), NodeError> {
    let why = if key.expose().contains("--TL") {
        // The control server never sees that part: it holds a private key.
        "the auth key carries a Tailnet Lock key"
    } else if key.expose().starts_with("tskey-client-") {
        "the auth key is an OAuth client secret, which is not supported yet"
    } else {
        return Ok(());
    };
    Err(NodeError::NeedsLogin(why.into()))
}

pub(crate) async fn register(
    session: &Session,
    registration: &Registration<'_>,
) -> Result<Outcome, NodeError> {
    let request = request(registration, Secret::default())?;
    let answer = session.call(REGISTER_PATH, &request, MAX_ANSWER_BYTES);
    examine(read(&answer.await?)?)
}

/// Waits, for as long as it takes, for the visit of `link`, with the key it was issued for.
pub(crate) async fn wait(
    session: &Session,
    registration: &Registration<'_>,
    link: &Secret,
) -> Result<Outcome, NodeError> {
    let request = request(registration, link.clone())?;
    let answer = session.call_held(REGISTER_PATH, &request, MAX_ANSWER_BYTES);
    examine(read(&answer.await?)?)
}

pub(crate) async fn logout(
    session: &Session,
    key: &NodeKeyPair,
    lock_public: Option<&str>,
    hostinfo: &Hostinfo,
) -> Result<(), NodeError> {
    // The server cannot read an empty `NLKey`; this is Go's text of one never set.
    let no_lock_key = format!("nlpub:{}", "0".repeat(64));
    let registration = Registration {
        key,
        old_key: None,
        lock_public: lock_public.unwrap_or(&no_lock_key),
        auth_key: None,
        hostinfo,
        ephemeral: false,
        signature: Vec::new(),
    };
    let mut request = request(&registration, Secret::default())?;
    request.expiry = Some(time::OffsetDateTime::UNIX_EPOCH + LOGOUT_EXPIRY);
    let answer = session.call(REGISTER_PATH, &request, MAX_ANSWER_BYTES);
    // An expired key is what was asked for, so only the server's error counts.
    refused(&read(&answer.await?)?)
}

fn request(
    registration: &Registration<'_>,
    followup: Secret,
) -> Result<RegisterRequest, NodeError> {
    let auth_key = registration.auth_key.filter(|key| !key.is_empty());
    if let Some(key) = auth_key {
        usable_auth_key(key)?;
    }
    Ok(RegisterRequest {
        version: CAPABILITY_VERSION,
        node_key: registration.key.public,
        old_node_key: registration.old_key.map(|key| key.public),
        nl_key: registration.lock_public.to_owned(),
        auth: auth_key.map(|key| RegisterAuth {
            auth_key: key.clone(),
        }),
        expiry: None,
        followup,
        hostinfo: registration.hostinfo.clone(),
        ephemeral: registration.ephemeral,
        node_key_signature: Signature(registration.signature.clone()),
    })
}

fn read(answer: &[u8]) -> Result<RegisterResponse, NodeError> {
    Ok(serde_json::from_slice(answer).map_err(|err| unreadable(&err))?)
}

fn refused(response: &RegisterResponse) -> Result<(), NodeError> {
    if response.error.is_empty() {
        Ok(())
    } else {
        Err(NodeError::NeedsLogin(cut(&response.error)))
    }
}

fn examine(response: RegisterResponse) -> Result<Outcome, NodeError> {
    refused(&response)?;
    Ok(if !response.node_key_signature.0.is_empty() {
        Outcome::Resign(response.node_key_signature.0)
    } else if response.node_key_expired {
        Outcome::KeyExpired
    } else if !response.auth_url.is_empty() {
        Outcome::Visit(response.auth_url)
    } else {
        Outcome::In {
            user: response.user,
            login: response.login,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_keys_the_node_cannot_use_are_refused() {
        for key in ["tskey-auth-a--TLsig-priv", "tskey-client-a-b"] {
            let refused = usable_auth_key(&Secret::new(key));
            assert!(matches!(refused, Err(NodeError::NeedsLogin(why)) if !why.contains(key)));
        }
        for key in ["tskey-auth-a-b", "0123456789abcdef"] {
            assert!(usable_auth_key(&Secret::new(key)).is_ok());
        }
    }

    #[test]
    fn an_answer_is_examined_in_order() {
        let mut response = RegisterResponse {
            error: "e".repeat(300),
            node_key_signature: Signature(vec![1]),
            node_key_expired: true,
            auth_url: Secret::new("https://login.example/a"),
            ..RegisterResponse::default()
        };
        let refused = examine(response.clone());
        assert!(matches!(refused, Err(NodeError::NeedsLogin(why)) if why.len() == 200));
        response.error.clear();
        let resign = examine(response.clone());
        assert!(matches!(resign, Ok(Outcome::Resign(sign)) if sign == [1]));
        response.node_key_signature = Signature::default();
        assert!(matches!(examine(response.clone()), Ok(Outcome::KeyExpired)));
        response.node_key_expired = false;
        assert!(matches!(examine(response.clone()), Ok(Outcome::Visit(_))));
        response.auth_url = Secret::default();
        assert!(matches!(examine(response), Ok(Outcome::In { .. })));
    }
}
