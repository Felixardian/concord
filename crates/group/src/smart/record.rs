//! One group's memory of one network as bytes: its members' levels, and for each site the member that carried it
//! and the waits through those it tried. Members are salted hashes, as sites are.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use bytes::{Buf, BufMut};
use indexmap::{IndexMap, IndexSet};

use super::book::Side;
use super::node::Rtt;
use super::site::{self, hashed};
use super::wait::{Level, Usual, Wait};
use super::{CandidateView, SITE_KEPT, Salt, SiteKey, Stamp};

/// Written as nothing at all when there is nothing to keep.
#[derive(Default)]
pub(super) struct Record {
    pub tcp: Part,
    pub udp: Part,
}

#[derive(Default)]
pub(super) struct Part {
    levels: IndexMap<u64, Usual>,
    /// The one used last first.
    sites: IndexMap<u64, Carried>,
}

#[derive(Default)]
struct Carried {
    by: u64,
    waits: Vec<(u64, Rtt)>,
}

/// `record` with the levels and the waits of each site that `older` holds and it has none of.
pub(super) fn filled(record: &[u8], older: &[u8]) -> Vec<u8> {
    let mut record = Record::read(record).unwrap_or_default();
    let older = Record::read(older).unwrap_or_default();
    record.tcp.fill(older.tcp);
    record.udp.fill(older.udp);
    record.write()
}

/// `record` with only the `sites` used last, for each protocol, and the members they went through.
pub(super) fn newest(record: &[u8], sites: usize) -> Vec<u8> {
    let mut record = Record::read(record).unwrap_or_default();
    record.tcp.keep(sites);
    record.udp.keep(sites);
    record.write()
}

impl Record {
    pub fn of(tcp: &Side, udp: &Side, salt: &Salt) -> Record {
        Record {
            tcp: Part::of(tcp, salt),
            udp: Part::of(udp, salt),
        }
    }

    pub fn read(mut bytes: &[u8]) -> Option<Record> {
        Some(Record {
            tcp: Part::read(&mut bytes)?,
            udp: Part::read(&mut bytes)?,
        })
    }

    pub fn write(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        if !self.tcp.is_empty() || !self.udp.is_empty() {
            self.tcp.write(&mut bytes);
            self.udp.write(&mut bytes);
        }
        bytes
    }
}

impl Part {
    pub fn is_empty(&self) -> bool {
        self.levels.is_empty() && self.sites.is_empty()
    }

    fn of(side: &Side, salt: &Salt) -> Part {
        let mut ids = HashMap::new();
        let mut id = |name: &Arc<str>| {
            let (name, _) = side.nodes.get_key_value(&**name)?;
            Some(*ids.entry(&**name).or_insert_with(|| hashed(salt, name)))
        };
        let levels = side
            .nodes
            .iter()
            .filter_map(|(name, state)| Some((id(name)?, state.level.as_ref()?.usual()?)))
            .collect();
        let sites = side
            .sites
            .newest()
            .filter_map(|(key, site)| {
                let carried = Carried {
                    by: id(&site.node)?,
                    waits: (site.waits().iter())
                        .filter_map(|wait| Some((id(&wait.node)?, wait.usual())))
                        .collect(),
                };
                Some((key.raw(), carried))
            })
            .take(SITE_KEPT)
            .collect();
        Part { levels, sites }
    }

    fn fill(&mut self, older: Part) {
        for (id, usual) in older.levels {
            self.levels.entry(id).or_insert(usual);
        }
        for (key, carried) in older.sites {
            let own = self.sites.entry(key).or_default();
            if own.waits.is_empty() {
                own.by = carried.by;
            }
            site::fill(&mut own.waits, carried.waits, |(held, _), (id, _)| {
                held == id
            });
        }
        self.sites.truncate(SITE_KEPT);
    }

    fn members(&self) -> impl Iterator<Item = u64> {
        self.sites.values().flat_map(|carried| {
            let waited = carried.waits.iter().map(|(id, _)| *id);
            std::iter::once(carried.by).chain(waited)
        })
    }

    fn keep(&mut self, sites: usize) {
        self.sites.truncate(sites);
        let used: HashSet<u64> = self.members().collect();
        self.levels.retain(|id, _| used.contains(id));
    }

    fn read(bytes: &mut &[u8]) -> Option<Part> {
        let mut ids = Vec::new();
        let mut levels = IndexMap::new();
        for _ in 0..bytes.try_get_u16().ok()? {
            let id = bytes.try_get_u64().ok()?;
            let usual = Usual {
                ms: bytes.try_get_f32().ok()?,
                spread: bytes.try_get_f32().ok()?,
            };
            ids.push(id);
            if usual.ms > 0.0 {
                levels.insert(id, usual);
            }
        }
        let id = |index: u16| ids.get(usize::from(index)).copied();
        let mut sites = IndexMap::new();
        for _ in 0..bytes.try_get_u16().ok()? {
            let key = bytes.try_get_u64().ok()?;
            let by = id(bytes.try_get_u16().ok()?)?;
            let mut waits = Vec::new();
            for _ in 0..bytes.try_get_u8().ok()? {
                let through = id(bytes.try_get_u16().ok()?)?;
                let usual = Rtt {
                    srtt: bytes.try_get_f32().ok()?,
                    rttvar: bytes.try_get_f32().ok()?,
                };
                waits.push((through, usual));
            }
            sites.insert(key, Carried { by, waits });
        }
        Some(Part { levels, sites })
    }

    fn write(&self, out: &mut Vec<u8>) {
        // The sites' members come first, so that every index fits.
        let mut ids: IndexSet<u64> = self.members().collect();
        ids.extend(self.levels.keys());
        ids.truncate(u16::MAX.into());
        out.put_u16(ids.len() as u16);
        for id in &ids {
            let usual = self.levels.get(id).copied().unwrap_or(Usual::NONE);
            out.put_u64(*id);
            out.put_f32(usual.ms);
            out.put_f32(usual.spread);
        }
        let index = |id: u64| ids.get_index_of(&id).unwrap_or_default() as u16;
        out.put_u16(self.sites.len() as u16);
        for (key, carried) in &self.sites {
            out.put_u64(*key);
            out.put_u16(index(carried.by));
            out.put_u8(carried.waits.len() as u8);
            for (id, usual) in &carried.waits {
                out.put_u16(index(*id));
                out.put_f32(usual.srtt);
                out.put_f32(usual.rttvar);
            }
        }
    }

    /// Gives `side` what this holds of the `known` members and it has not measured itself.
    pub fn adopt(&self, side: &mut Side, known: &HashMap<u64, &Arc<str>>, now: Stamp) {
        for (id, usual) in &self.levels {
            if let Some(name) = known.get(id) {
                let level = &mut side.node_mut(name, now).level;
                let level = level.get_or_insert_with(|| Box::new(Level::recalled(*usual, now)));
                level.recall(*usual, now);
            }
        }
        for (key, carried) in &self.sites {
            let Some(name) = known.get(&carried.by) else {
                continue;
            };
            let waits = (carried.waits.iter())
                .filter_map(|(id, usual)| Some(Wait::recalled((*known.get(id)?).clone(), *usual)))
                .collect();
            side.sites.recall(SiteKey::from_raw(*key), name, waits, now);
        }
    }
}

pub(super) fn known<'a>(candidates: &CandidateView<'a>, salt: &Salt) -> HashMap<u64, &'a Arc<str>> {
    (0..candidates.len())
        .filter(|&index| !candidates.is_ambiguous(index))
        .filter_map(|index| candidates.name(index))
        .map(|name| (hashed(salt, name), name))
        .collect()
}
