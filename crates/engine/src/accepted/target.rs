//! The target a host's config was accepted as, bound to the home that saves it.

use std::sync::Arc;

use concord_common::Picks;
use concord_platform::HomeDir;

use super::{Header, read_profile_section, save_header};
use crate::error::Failure;

/// What the config in force was accepted as, and how later changes moved it; a change that
/// saves commits a header of this first, in the home it was accepted in.
#[derive(Clone, Debug)]
pub(crate) struct Target {
    pub(crate) header: Header,
    pub(crate) kept: Kept,
}

/// Where a target's config is, in the home it was accepted in.
#[derive(Clone, Debug)]
pub(crate) enum Kept {
    /// The home's saved apply: the header there names its body.
    Saved(Arc<HomeDir>),
    /// A host's legacy setup over the home's `config.yaml`; nothing of it is saved.
    Legacy(Arc<HomeDir>),
}

impl Target {
    pub(crate) fn new(header: Header, kept: Kept) -> Self {
        Target { header, kept }
    }

    pub(crate) fn picks(&self) -> Picks {
        let header = &self.header;
        Picks {
            label: header.label.clone(),
            seq: header.seq,
            selection: header.selection.clone(),
            changed: header.changed.clone(),
        }
    }

    /// `known` is the number up to which the host has the picks of `last`, which this replaces.
    pub(crate) fn go_on_from(&mut self, last: Option<&Target>, known: Option<u64>) {
        let header = &mut self.header;
        header.seq = known.unwrap_or_default();
        let Some(Target { header: last, .. }) = last else {
            return;
        };
        header.seq = header.seq.max(last.seq);
        let Some(known) = known.filter(|_| last.label.is_some() && last.label == header.label)
        else {
            return;
        };
        for (group, at) in last.changed.iter().filter(|(_, at)| **at > known) {
            match last.selection.get(group) {
                Some(proxy) => header.selection.insert(group.clone(), proxy.clone()),
                None => header.selection.remove(group),
            };
            header.changed.insert(group.clone(), *at);
        }
    }

    /// `false` where it was picked already.
    pub(crate) async fn pick(&mut self, group: &str, proxy: &str) -> Result<bool, Failure> {
        let picked = self.header.selection.get(group);
        if picked.map_or("", String::as_str) == proxy {
            return Ok(false);
        }
        let mut header = self.header.clone();
        if proxy.is_empty() {
            header.selection.remove(group);
        } else {
            header.selection.insert(group.to_owned(), proxy.to_owned());
        }
        header.seq += 1;
        header.changed.insert(group.to_owned(), header.seq);
        self.commit(header).await?;
        Ok(true)
    }

    /// Commits `header` as this target's next: saved in its home first, or only held for a
    /// legacy setup. One that could not be saved leaves the target as it was.
    pub(crate) async fn commit(&mut self, header: Header) -> Result<(), Failure> {
        if header == self.header {
            return Ok(());
        }
        if let Kept::Saved(home) = &self.kept {
            let (home, saved) = (home.clone(), header.clone());
            crate::ops::blocking(move || save_header(&home, &saved)).await??;
        }
        self.header = header;
        Ok(())
    }

    /// The definition of the node `name` in the profile this target was accepted with, read
    /// where the target keeps it.
    pub(crate) fn proxy_named(&self, name: &str) -> Result<Option<concord_config::Map>, Failure> {
        match &self.kept {
            Kept::Saved(home) => match &self.header.body {
                Some(body) => crate::ops::proxy_named(&read_profile_section(home, body)?, name),
                None => Ok(None),
            },
            Kept::Legacy(home) => {
                crate::ops::configured_proxy(home, &home.join(crate::ops::PROFILE_FILE), name)
            }
        }
    }
}
