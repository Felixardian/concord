//! Go's `tka-profiles/<profile>/` directory: a file for each update, named by its hash, and the
//! ancestor of the chain in force. Everything here blocks.

use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};

use concord_platform::{HomeDir, HomeEntry, ReplaceError};

use super::aum::{Aum, hash_text, parse_hash};
use super::cbor::{self, Value, Writer};
use super::{AumHash, Authority, Untrusted, chain};

/// Where Go keeps a Tailnet Lock state for each profile ID.
pub(crate) const LOCK_STATES: &str = "tka-profiles";
const ANCESTOR: &str = "last_active_ancestor";

#[derive(Debug, thiserror::Error)]
pub(crate) enum StoreError {
    #[error("{}: {source}", .path.display())]
    Io { path: PathBuf, source: io::Error },
    #[error("{}: {why}", .path.display())]
    Unreadable { path: PathBuf, why: Untrusted },
}

pub(crate) struct Stored {
    pub(crate) updates: Vec<Vec<u8>>,
    pub(crate) active: Option<AumHash>,
}

pub(crate) fn directory(state_dir: &Path, profile: &str) -> PathBuf {
    state_dir.join(LOCK_STATES).join(profile)
}

fn failed(path: &Path) -> impl FnOnce(io::Error) -> StoreError {
    let path = path.to_path_buf();
    |source| StoreError::Io { path, source }
}

fn unreadable(path: &Path) -> impl FnOnce(Untrusted) -> StoreError {
    let path = path.to_path_buf();
    |why| StoreError::Unreadable { path, why }
}

fn found<T>(read: io::Result<T>, path: &Path) -> Result<Option<T>, StoreError> {
    match read {
        Ok(read) => Ok(Some(read)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(failed(path)(err)),
    }
}

fn file_of(dir: &Path, hash: &AumHash) -> PathBuf {
    let name = hash_text(hash);
    let mut path = dir.join(name.get(..2).unwrap_or_default());
    path.push(name);
    path
}

fn list(home: &HomeDir, dir: &Path) -> Result<Option<Vec<(String, bool)>>, StoreError> {
    let entries = home.open_read_entry(dir).and_then(|entry| match entry {
        HomeEntry::Dir(dir) => dir.read_entries(),
        HomeEntry::File { .. } => Err(io::ErrorKind::NotADirectory.into()),
    });
    found(entries, dir)
}

/// Purged ones too. Other names, temporary files among them, are passed over.
fn held(home: &HomeDir, dir: &Path) -> Result<Option<BTreeSet<AumHash>>, StoreError> {
    let Some(prefixes) = list(home, dir)? else {
        return Ok(None);
    };
    let mut held = BTreeSet::new();
    for (prefix, is_dir) in prefixes {
        if is_dir {
            let files = list(home, &dir.join(prefix))?.unwrap_or_default();
            held.extend(files.iter().filter_map(|(name, _)| parse_hash(name)));
        }
    }
    Ok(Some(held))
}

/// A file is a map: the update (2), when it was stored (3) and when it was purged (4).
struct Entry<'a> {
    update: Option<Aum>,
    purged: bool,
    parsed: Value<'a>,
}

fn entry(bytes: &[u8], hash: AumHash) -> Result<Entry<'_>, Untrusted> {
    let parsed = cbor::parse_first(bytes)?;
    let (update, purged) = {
        let fields = parsed.fields()?;
        fields.get(3).map_or(Ok(0), Value::int)?;
        let purged = fields.get(4).map_or(Ok(0), Value::int)? > 0;
        (fields.get(2).map(Aum::from_value).transpose()?, purged)
    };
    if update.as_ref().is_some_and(|update| update.hash() != hash) {
        return Err(Untrusted::new(
            "the update is not the one the file is named for",
        ));
    }
    Ok(Entry {
        update,
        purged,
        parsed,
    })
}

/// `None` when Tailnet Lock was never on here: no directory, or one that has no update yet.
/// Anything that cannot be read is an error, never a smaller chain.
pub(crate) fn read(home: &HomeDir, dir: &Path) -> Result<Option<Stored>, StoreError> {
    let Some(held) = held(home, dir)?.filter(|held| !held.is_empty()) else {
        return Ok(None);
    };
    let mut updates = Vec::new();
    for hash in held {
        let path = file_of(dir, &hash);
        let bytes = home.read(&path).map_err(failed(&path))?;
        let entry = entry(&bytes, hash).map_err(unreadable(&path))?;
        if let Some(update) = entry.update.filter(|_| !entry.purged) {
            updates.push(update.to_bytes());
        }
    }
    let path = dir.join(ANCESTOR);
    let active = found(home.read(&path), &path)?
        .map(|bytes| AumHash::try_from(bytes.as_slice()))
        .transpose()
        .map_err(|_| unreadable(&path)(Untrusted::new("not a hash")))?;
    Ok(Some(Stored { updates, active }))
}

fn replace(home: &HomeDir, path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    match home.replace_private(path, bytes) {
        Ok(()) => Ok(()),
        // Lost to a power cut, this leaves a shorter chain, which the next sync completes.
        Err(ReplaceError::Unsynced(err)) => {
            tracing::warn!("{}: directory not synced: {err}", path.display());
            Ok(())
        }
        Err(ReplaceError::Kept(err)) => Err(failed(path)(err)),
    }
}

fn new_file(update: &Aum, now: i64) -> Vec<u8> {
    let mut writer = Writer::default();
    update.encode(writer.field(2));
    if now != 0 {
        cbor::int(writer.field(3), now);
    }
    let mut out = Vec::new();
    writer.finish(&mut out);
    out
}

/// A purged file made current again, with what else it holds left in it.
fn restored(update: &Aum, parsed: &Value<'_>) -> Vec<u8> {
    let pairs = match parsed {
        Value::Map(pairs) => pairs.as_slice(),
        _ => &[],
    };
    let kept: Vec<_> = pairs
        .iter()
        .filter(|(key, _)| !matches!(key, Value::Uint(2 | 4)))
        .collect();
    let mut out = Vec::new();
    cbor::head(
        &mut out,
        5,
        u64::try_from(kept.len() + 1).unwrap_or(u64::MAX),
    );
    cbor::uint(&mut out, 2);
    update.encode(&mut out);
    for (key, value) in kept {
        cbor::value(&mut out, key);
        cbor::value(&mut out, value);
    }
    out
}

/// Stores what [`Authority::advance`] returned, or a new authority's first update. Parents go
/// first, so that being cut off leaves a shorter chain that is whole. `now` is in Unix seconds.
pub(crate) fn write(
    home: &HomeDir,
    dir: &Path,
    authority: &Authority,
    added: &[AumHash],
    now: i64,
) -> Result<(), StoreError> {
    for hash in added {
        let Some(update) = authority.aums.get(hash) else {
            continue;
        };
        let path = file_of(dir, hash);
        let bytes = match found(home.read(&path), &path)? {
            None => new_file(update, now),
            Some(old) => {
                let old = entry(&old, *hash).map_err(unreadable(&path))?;
                if old.update.is_some() && !old.purged {
                    continue;
                }
                restored(update, &old.parsed)
            }
        };
        if let Some(prefix) = path.parent() {
            home.create_dir_all(prefix).map_err(failed(prefix))?;
        }
        replace(home, &path, &bytes)?;
    }
    let path = dir.join(ANCESTOR);
    if found(home.read(&path), &path)?.is_none() {
        replace(home, &path, &authority.chain.oldest)?;
    }
    Ok(())
}

/// Removes the directory once Tailnet Lock is disabled, in an order that leaves a chain that
/// opens however far it got: purged files, then each update after all that follow it.
pub(crate) fn remove(home: &HomeDir, dir: &Path, authority: &Authority) -> Result<(), StoreError> {
    let Some(held) = held(home, dir)? else {
        return Ok(());
    };
    let purged = held.into_iter().filter(|h| !authority.aums.contains_key(h));
    let chained = chain::leaves_first(&authority.aums, authority.chain.oldest);
    for hash in purged.chain(chained) {
        let path = file_of(dir, &hash);
        found(home.remove_file(&path), &path)?;
    }
    home.remove_dir_confined(dir).map_err(failed(dir))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::super::fixtures::{self, b64, hex};
    use super::*;

    fn home() -> (tempfile::TempDir, HomeDir) {
        let root = tempfile::tempdir().unwrap();
        let home = HomeDir::new(root.path());
        (root, home)
    }

    fn open(home: &HomeDir, dir: &Path) -> Authority {
        let stored = read(home, dir).unwrap().unwrap();
        Authority::open(&stored.updates, stored.active).unwrap()
    }

    #[test]
    fn directories_go_wrote_open_at_gos_head() {
        let stores = fixtures::stores();
        for name in ["lock", "lock-compacted"] {
            let (root, home) = home();
            let dir = directory(Path::new(""), "abcd");
            for (file, content) in stores[name].as_object().unwrap() {
                let path = root.path().join(&dir).join(file);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, b64(content)).unwrap();
            }
            let authority = open(&home, &dir);
            assert_eq!(hash_text(&authority.head()), stores["head"], "{name}");
            let trusted = hex(&stores["trusted"]);
            assert!(authority.chain.state.key(&trusted).is_some(), "{name}");
            if name == "lock-compacted" {
                assert_eq!(hash_text(&authority.chain.oldest), stores["oldest"]);
                assert_eq!(stores["left"], authority.aums.len());
            } else {
                fs::remove_file(root.path().join(&dir).join(ANCESTOR)).unwrap();
                assert_eq!(open(&home, &dir).head(), authority.head());
            }
            remove(&home, &dir, &authority).unwrap();
            assert!(read(&home, &dir).unwrap().is_none(), "{name}");
        }
    }

    #[test]
    fn what_is_written_reads_back() {
        let chain = fixtures::chain(&fixtures::vectors());
        let (root, home) = home();
        let dir = directory(Path::new("state"), "abcd");
        assert!(read(&home, &dir).unwrap().is_none());

        let mut authority = Authority::bootstrap(&chain[0]).unwrap();
        let first = authority.head();
        write(&home, &dir, &authority, &[first], 100).unwrap();
        let added = authority.advance(&chain[1..]).unwrap();
        write(&home, &dir, &authority, &added, 200).unwrap();

        let reopened = open(&home, &dir);
        assert_eq!(reopened.head(), authority.head());
        assert_eq!(reopened.chain.oldest, first);
        let ancestor = fs::read(root.path().join(&dir).join(ANCESTOR)).unwrap();
        assert_eq!(ancestor, first);

        // Purged by Go's compaction, with a field of an older version still in the file.
        let last = authority.head();
        let update = authority.aums.get(&last).unwrap().to_bytes();
        let mut purged = vec![0xa3, 0x01, 0x80, 0x02];
        purged.extend(&update);
        purged.extend([0x04, 0x01]);
        fs::write(root.path().join(file_of(&dir, &last)), purged).unwrap();
        assert_ne!(open(&home, &dir).head(), last);

        write(&home, &dir, &authority, &[last], 300).unwrap();
        assert_eq!(open(&home, &dir).head(), last);
        let restored = fs::read(root.path().join(file_of(&dir, &last))).unwrap();
        assert!(restored.ends_with(&[0x01, 0x80]));
    }

    #[test]
    fn a_damaged_file_is_an_error_and_a_stray_one_is_not() {
        let chain = fixtures::chain(&fixtures::vectors());
        let (root, home) = home();
        let dir = directory(Path::new(""), "abcd");
        let authority = Authority::bootstrap(&chain[0]).unwrap();
        write(&home, &dir, &authority, &[authority.head()], 0).unwrap();
        let file = root.path().join(file_of(&dir, &authority.head()));
        fs::write(file.with_file_name(".DS_Store"), b"?").unwrap();
        assert!(read(&home, &dir).unwrap().is_some());
        fs::write(&file, b"").unwrap();
        assert!(read(&home, &dir).is_err());
    }
}
