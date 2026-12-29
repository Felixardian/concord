use std::borrow::Cow;
use std::sync::Mutex;

use bytes::{Buf, BufMut};
use concord_common::sync::lock;
use concord_common::{FlowMeta, Network};
use sha2::{Digest, Sha256};
use tokio::sync::Notify;

use super::site::hashed;
use super::{SITE_KEPT, SiteKey, record};
use crate::strategy::destination_key;

const HTTPS: u16 = 443;
/// The last byte is the version of the layout.
const MAGIC: [u8; 4] = *b"CSM\x01";
const HEADER: usize = MAGIC.len() + size_of::<Salt>() + CHECK;
const CHECK: usize = 8;

pub(crate) type Salt = [u8; 16];

/// The smart groups' file of one home. It holds every name as a hash with the file's salt.
pub struct SmartMemory {
    salt: Salt,
    kept: bool,
}

impl Default for SmartMemory {
    fn default() -> Self {
        SmartMemory::open(Some(&[]))
    }
}

impl SmartMemory {
    pub const LIMIT: usize = 1 << 20;

    /// `file` is `None` when it is there and could not be read. Nothing is kept then, or the next save would
    /// replace what it holds.
    pub fn open(file: Option<&[u8]>) -> SmartMemory {
        SmartMemory {
            salt: file
                .and_then(header)
                .map_or_else(rand::random, |(salt, _)| salt),
            kept: file.is_some(),
        }
    }

    pub(crate) fn salt(&self) -> &Salt {
        &self.salt
    }

    pub(crate) fn is_kept(&self) -> bool {
        self.kept
    }

    pub(crate) fn network(&self, name: Option<&str>) -> Option<u64> {
        let name = name.filter(|_| self.kept)?;
        Some(hashed(&self.salt, name))
    }

    /// The registrable domain of a flow's name, else its destination address. Of UDP only the port of HTTP/3
    /// has sites.
    pub(crate) fn site_key(&self, meta: &FlowMeta, host: Option<&str>) -> Option<SiteKey> {
        if meta.network == Network::Udp && meta.dst.port() != HTTPS {
            return None;
        }
        let key = destination_key(&meta.dst, host);
        (!key.is_empty()).then(|| SiteKey::new(&self.salt, &key))
    }
}

#[derive(Debug, PartialEq)]
pub(crate) struct Learned {
    pub record: Vec<u8>,
    /// It took over what the file holds of its members, so the rest of that is of members it no longer has.
    pub whole: bool,
}

pub(crate) struct Left {
    pub network: u64,
    pub group: u64,
    pub learned: Learned,
}

#[derive(Default)]
pub(crate) struct Unsaved {
    left: Mutex<Vec<Left>>,
    learned: Notify,
    moved: Notify,
}

impl Unsaved {
    pub fn leave(&self, left: Vec<Left>) {
        let mut unsaved = lock(&self.left);
        let of = |left: &Left| (left.network, left.group);
        unsaved.retain(|old| !left.iter().any(|new| of(new) == of(old)));
        unsaved.extend(left);
        self.moved.notify_one();
    }

    pub fn take_left(&self) -> Vec<Left> {
        std::mem::take(&mut lock(&self.left))
    }

    pub fn note_learned(&self) {
        self.learned.notify_one();
    }

    pub async fn learned(&self) {
        self.learned.notified().await;
    }

    pub async fn moved(&self) {
        self.moved.notified().await;
    }
}

fn check(body: &[u8]) -> [u8; CHECK] {
    let mut check = [0; CHECK];
    let digest = Sha256::digest(body);
    check
        .iter_mut()
        .zip(digest)
        .for_each(|(to, from)| *to = from);
    check
}

fn header(file: &[u8]) -> Option<(Salt, &[u8])> {
    let (magic, rest) = file.split_first_chunk::<{ MAGIC.len() }>()?;
    let (salt, rest) = rest.split_first_chunk()?;
    let (sum, body) = rest.split_first_chunk::<CHECK>()?;
    (*magic == MAGIC && *sum == check(body)).then_some((*salt, body))
}

type Records<'a> = Vec<(u64, Cow<'a, [u8]>)>;

#[derive(Default)]
pub(crate) struct Stored<'a> {
    /// The one used last first.
    networks: Vec<(u64, Records<'a>)>,
}

impl<'a> Stored<'a> {
    pub fn read(salt: &Salt, file: &'a [u8]) -> Stored<'a> {
        let networks = header(file)
            .filter(|(held, _)| held == salt)
            .and_then(|(_, body)| Self::networks(body));
        if networks.is_none() && !file.is_empty() {
            tracing::warn!(
                "[Smart] the saved memory is damaged or of another version, starting empty"
            );
        }
        Stored {
            networks: networks.unwrap_or_default(),
        }
    }

    fn networks(mut body: &'a [u8]) -> Option<Vec<(u64, Records<'a>)>> {
        let mut networks = Vec::new();
        while !body.is_empty() {
            let network = body.try_get_u64().ok()?;
            let mut groups = Vec::new();
            for _ in 0..body.try_get_u16().ok()? {
                let group = body.try_get_u64().ok()?;
                let len = usize::try_from(body.try_get_u32().ok()?).ok()?;
                let (record, rest) = body.split_at_checked(len)?;
                groups.push((group, Cow::Borrowed(record)));
                body = rest;
            }
            networks.push((network, groups));
        }
        Some(networks)
    }

    pub fn get(&self, network: u64, group: u64) -> Option<&[u8]> {
        let (_, groups) = self.networks.iter().find(|(id, _)| *id == network)?;
        let (_, record) = groups.iter().find(|(id, _)| *id == group)?;
        Some(record)
    }

    fn take(&mut self, network: u64) -> Records<'a> {
        let at = self.networks.iter().position(|(id, _)| *id == network);
        at.map_or_else(Vec::new, |at| self.networks.remove(at).1)
    }

    pub fn renew(&mut self, network: u64) {
        let records = self.take(network);
        self.networks.insert(0, (network, records));
    }

    pub fn put(&mut self, network: u64, group: u64, learned: Learned) {
        let record = match self.get(network, group) {
            Some(older) if !learned.whole => record::filled(&learned.record, older),
            _ => learned.record,
        };
        let mut records = self.take(network);
        records.retain(|(id, _)| *id != group);
        if !record.is_empty() {
            records.push((group, Cow::Owned(record)));
            records.sort_unstable_by_key(|(id, _)| *id);
        }
        self.networks.insert(0, (network, records));
    }

    /// The file with the `groups` there are, less the networks it has no room for, the ones used last first. The
    /// very last stays with fewer sites of each group, unless not even one of each fits.
    pub fn write(&self, salt: &Salt, groups: &[u64]) -> Vec<u8> {
        let mut body = Vec::new();
        for (network, records) in &self.networks {
            let mut records = records.clone();
            records.retain(|(id, _)| groups.contains(id));
            if records.is_empty() {
                continue;
            }
            let room = (SmartMemory::LIMIT - HEADER).saturating_sub(body.len());
            let mut bytes = written(*network, &records);
            let mut sites = SITE_KEPT;
            while bytes.len() > room && body.is_empty() && sites > 1 {
                sites /= 2;
                for (_, record) in &mut records {
                    *record = Cow::Owned(record::newest(record, sites));
                }
                bytes = written(*network, &records);
            }
            if bytes.len() <= room {
                body.append(&mut bytes);
            }
        }
        let mut file = Vec::with_capacity(HEADER + body.len());
        file.extend_from_slice(&MAGIC);
        file.extend_from_slice(salt);
        file.extend_from_slice(&check(&body));
        file.append(&mut body);
        file
    }
}

fn written(network: u64, records: &[(u64, Cow<'_, [u8]>)]) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.put_u64(network);
    bytes.put_u16(records.len() as u16);
    for (group, record) in records {
        bytes.put_u64(*group);
        bytes.put_u32(record.len() as u32);
        bytes.extend_from_slice(record);
    }
    bytes
}
