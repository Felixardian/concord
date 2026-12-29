//! Tailnet Lock's requests. An update and a hash are opaque here.

use serde::{Deserialize, Serialize};
use ts_keys::NodePublicKey;

use super::{keys, nullable};
use crate::types::CAPABILITY_VERSION;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub(crate) struct Update(#[serde(with = "nullable::go_bytes")] pub(crate) Vec<u8>);

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct LockRequest<T> {
    pub(crate) version: u16,
    #[serde(serialize_with = "keys::text")]
    pub(crate) node_key: NodePublicKey,
    /// This node's, or empty without Tailnet Lock.
    pub(crate) head: String,
    #[serde(flatten)]
    pub(crate) rest: T,
}

impl<T> LockRequest<T> {
    pub(crate) fn new(node_key: NodePublicKey, head: String, rest: T) -> Self {
        Self {
            version: CAPABILITY_VERSION,
            node_key,
            head,
            rest,
        }
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct Bootstrap {}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct BootstrapResponse {
    #[serde(rename = "GenesisAUM")]
    pub(crate) genesis: Update,
    #[serde(rename = "DisablementSecret", with = "nullable::go_bytes")]
    pub(crate) disablement_secret: Vec<u8>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct SyncOffer {
    pub(crate) ancestors: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub(crate) struct SyncOfferResponse {
    pub(crate) head: String,
    #[serde(deserialize_with = "nullable::or_default")]
    pub(crate) ancestors: Vec<String>,
    #[serde(rename = "MissingAUMs", deserialize_with = "nullable::or_default")]
    pub(crate) missing: Vec<Update>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct SyncSend {
    #[serde(rename = "MissingAUMs")]
    pub(crate) missing: Vec<Update>,
    pub(crate) interactive: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub(crate) struct SyncSendResponse {
    pub(crate) head: String,
}
