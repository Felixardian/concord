use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use time::OffsetDateTime;
use ts_keys::{MachinePublicKey, NodePublicKey};

use super::hostinfo::Hostinfo;
use super::{keys, nullable};
use crate::types::Secret;

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct OverTlsPublicKeyResponse {
    #[serde(with = "keys::optional")]
    pub(crate) legacy_public_key: Option<MachinePublicKey>,
    #[serde(with = "keys::optional")]
    pub(crate) public_key: Option<MachinePublicKey>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct RegisterRequest {
    pub(crate) version: u16,
    #[serde(serialize_with = "keys::text")]
    pub(crate) node_key: NodePublicKey,
    #[serde(with = "keys::optional")]
    pub(crate) old_node_key: Option<NodePublicKey>,
    /// `nlpub:` and an Ed25519 key, which the `ts_keys` network-lock types are not.
    #[serde(rename = "NLKey")]
    pub(crate) nl_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) auth: Option<RegisterAuth>,
    /// A time in the past expires the node key, which is how a node logs out.
    #[serde(serialize_with = "nullable::timestamp::serialize")]
    pub(crate) expiry: Option<OffsetDateTime>,
    /// The `AuthURL` whose visit this request waits for.
    #[serde(serialize_with = "expose")]
    pub(crate) followup: Secret,
    pub(crate) hostinfo: Hostinfo,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub(crate) ephemeral: bool,
    pub(crate) node_key_signature: Signature,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct RegisterAuth {
    #[serde(serialize_with = "expose")]
    pub(crate) auth_key: Secret,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub(crate) struct RegisterResponse {
    pub(crate) user: User,
    pub(crate) login: Login,
    pub(crate) node_key_expired: bool,
    #[serde(rename = "AuthURL", deserialize_with = "secret")]
    pub(crate) auth_url: Secret,
    /// Non-empty: re-sign it for the new node key and register again.
    pub(crate) node_key_signature: Signature,
    pub(crate) error: String,
}

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub(crate) struct Signature(#[serde(with = "nullable::go_bytes")] pub(crate) Vec<u8>);

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.0.is_empty() { "unset" } else { "***" })
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct User {
    #[serde(rename = "ID")]
    pub(crate) id: i64,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub(crate) struct Login {
    pub(crate) login_name: String,
    pub(crate) display_name: String,
    #[serde(rename = "ProfilePicURL")]
    pub(crate) profile_pic_url: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub(crate) struct UserProfile {
    #[serde(rename = "ID")]
    pub(crate) id: i64,
    pub(crate) login_name: String,
    pub(crate) display_name: String,
    #[serde(rename = "ProfilePicURL")]
    pub(crate) profile_pic_url: String,
}

fn expose<S: Serializer>(secret: &Secret, out: S) -> Result<S::Ok, S::Error> {
    out.serialize_str(secret.expose())
}

fn secret<'de, D: Deserializer<'de>>(input: D) -> Result<Secret, D::Error> {
    String::deserialize(input).map(Secret::new)
}
