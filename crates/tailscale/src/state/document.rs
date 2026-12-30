//! `tailscaled.state` itself: a JSON object of base64 values. An entry nobody sets keeps the
//! text it was read with.

use std::io;
use std::path::Path;

use base64::Engine as _;
use base64::prelude::BASE64_STANDARD;
use concord_platform::{HomeDir, ReplaceError};
use serde_json::{Map, Value};

pub(super) type Object = Map<String, Value>;

pub(super) const FILE: &str = "tailscaled.state";

/// What keeps the file from being understood. It names an entry and never quotes one, since most
/// of them hold keys.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(super) struct Unusable(String);

impl Unusable {
    pub(super) fn within(self, key: &str) -> Self {
        Self(format!("`{key}`: {self}"))
    }
}

impl From<String> for Unusable {
    fn from(why: String) -> Self {
        Self(why)
    }
}

#[derive(Clone, Default, PartialEq)]
pub(super) struct Document(Object);

impl Document {
    /// An empty file is a missing one.
    pub(super) fn parse(bytes: &[u8]) -> Result<Self, Unusable> {
        if bytes.is_empty() {
            return Ok(Self::default());
        }
        let entries: Object = serde_json::from_slice(bytes).map_err(|err| {
            let (line, column) = (err.line(), err.column());
            format!("not a JSON object (line {line}, column {column})")
        })?;
        let document = Self(entries);
        for key in document.0.keys() {
            document.bytes(key)?;
        }
        Ok(document)
    }

    pub(super) fn to_bytes(&self) -> io::Result<Vec<u8>> {
        serde_json::to_vec_pretty(&self.0).map_err(io::Error::other)
    }

    pub(super) fn contains(&self, key: &str) -> bool {
        self.0.contains_key(key)
    }

    pub(super) fn bytes(&self, key: &str) -> Result<Option<Vec<u8>>, Unusable> {
        match self.0.get(key) {
            None => Ok(None),
            Some(Value::Null) => Ok(Some(Vec::new())),
            Some(Value::String(text)) => BASE64_STANDARD
                .decode(text)
                .map(Some)
                .map_err(|_| format!("`{key}` is not base64").into()),
            Some(_) => Err(format!("`{key}` is not a base64 string").into()),
        }
    }

    pub(super) fn set_bytes(&mut self, key: &str, bytes: &[u8]) {
        if !matches!(self.bytes(key), Ok(Some(held)) if held == bytes) {
            self.0
                .insert(key.to_owned(), BASE64_STANDARD.encode(bytes).into());
        }
    }

    pub(super) fn remove(&mut self, key: &str) {
        self.0.retain(|held, _| held != key);
    }

    /// The JSON object stored under `key`; `None` where nothing is stored.
    pub(super) fn object(&self, key: &str) -> Result<Option<Object>, Unusable> {
        let Some(bytes) = self.bytes(key)?.filter(|bytes| !bytes.is_empty()) else {
            return Ok(None);
        };
        match serde_json::from_slice(&bytes) {
            Ok(Value::Object(object)) => Ok(Some(object)),
            Ok(Value::Null) => Ok(Some(Object::new())),
            _ => Err(format!("`{key}` is not a JSON object").into()),
        }
    }

    pub(super) fn set_object(&mut self, key: &str, object: Object) {
        if !matches!(self.object(key), Ok(Some(held)) if held == object) {
            self.set_bytes(key, Value::Object(object).to_string().as_bytes());
        }
    }
}

pub(super) fn load(home: &HomeDir, path: &Path) -> Result<Document, Unusable> {
    match home.read(path) {
        Ok(bytes) => Document::parse(&bytes),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(Document::default()),
        Err(err) => Err(format!("cannot be read: {err}").into()),
    }
}

/// `Err` left the file as it was. `Ok(Some(warning))` replaced it.
pub(super) fn save(home: &HomeDir, path: &Path, document: &Document) -> io::Result<Option<String>> {
    settle(home.replace_private(path, &document.to_bytes()?))
}

fn settle(replaced: Result<(), ReplaceError>) -> io::Result<Option<String>> {
    match replaced {
        Ok(()) => Ok(None),
        Err(ReplaceError::Unsynced(err)) => Ok(Some(format!(
            "the Tailscale state was replaced, but its directory was not synced: {err}"
        ))),
        Err(ReplaceError::Kept(err)) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn an_empty_file_and_an_empty_object_hold_nothing() {
        for bytes in [&b""[..], b"{}"] {
            let document = Document::parse(bytes).unwrap();
            assert!(document == Document::default());
        }
    }

    #[test]
    fn content_that_go_could_not_load_is_refused() {
        for bytes in [
            &b"{"[..],
            b"[]",
            b"null",
            b"\"text\"",
            br#"{"_machinekey": 1}"#,
            br#"{"unknown": "not base64!"}"#,
        ] {
            assert!(Document::parse(bytes).is_err());
        }
    }

    #[test]
    fn a_refusal_does_not_repeat_the_content() {
        let why = Document::parse(br#""privkey:secret""#).err().unwrap();
        assert!(!why.to_string().contains("secret"), "{why}");
    }

    #[test]
    fn an_unchanged_value_keeps_its_text() {
        let spaced = BASE64_STANDARD.encode(br#"{ "b": 1, "a": 2 }"#);
        let text = json!({ "one": spaced, "nothing": null }).to_string();
        let mut document = Document::parse(text.as_bytes()).unwrap();
        let before = document.clone();

        let object = document.object("one").unwrap().unwrap();
        document.set_object("one", object);
        assert!(document == before);
        assert_eq!(document.object("nothing").unwrap(), None);
    }

    #[test]
    fn a_new_value_leaves_the_others_alone() {
        let kept = BASE64_STANDARD.encode(b"kept");
        let text = json!({ "first": kept, "gone": "", "last": kept }).to_string();
        let mut document = Document::parse(text.as_bytes()).unwrap();
        document.remove("gone");
        document.set_bytes("new", &[7; 32]);

        let written = Document::parse(&document.to_bytes().unwrap()).unwrap();
        let keys: Vec<_> = written.0.keys().map(String::as_str).collect();
        assert_eq!(keys, ["first", "last", "new"]);
        assert_eq!(written.bytes("first").unwrap().unwrap(), b"kept");
        assert_eq!(written.bytes("new").unwrap().unwrap(), [7; 32]);
    }

    #[test]
    fn only_a_kept_file_is_an_error() {
        let failed = || io::Error::other("failed");
        assert_eq!(settle(Ok(())).unwrap(), None);
        assert!(
            settle(Err(ReplaceError::Unsynced(failed())))
                .unwrap()
                .is_some()
        );
        assert!(settle(Err(ReplaceError::Kept(failed()))).is_err());
    }
}
