use std::borrow::Cow;
use std::collections::HashSet;

use indexmap::IndexMap;

use crate::error::Result;
use crate::filter::{Matcher, compile_pattern};
use crate::group::GroupDef;

/// What a group chooses its members from: a node the core dials, or only a name and a type.
pub trait Candidate: Clone {
    fn name(&self) -> &str;
    fn type_name(&self) -> &str;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Emptiness {
    NotEmpty,
    /// Nothing to pick, and the empty fallback answers.
    Fallback,
    /// Every member that would match is a node the core dropped.
    Quarantined,
}

impl Emptiness {
    pub fn of(is_empty: bool, any_dropped: bool, explicit_fallback: bool) -> Emptiness {
        match (is_empty, any_dropped && !explicit_fallback) {
            (false, _) => Emptiness::NotEmpty,
            (true, true) => Emptiness::Quarantined,
            (true, false) => Emptiness::Fallback,
        }
    }

    pub fn listed<T: Clone>(self, members: &[T], fallback: impl FnOnce() -> T) -> Cow<'_, [T]> {
        match self {
            Emptiness::NotEmpty => members.into(),
            Emptiness::Fallback => vec![fallback()].into(),
            Emptiness::Quarantined => Vec::new().into(),
        }
    }
}

/// Fails with the name of one the core dropped: another would be a node nobody chose.
pub fn selected<'a, T>(
    pick: &'a str,
    default: &'a str,
    first: T,
    find: impl Fn(&str) -> Option<T>,
    is_dropped: impl Fn(&str) -> bool,
) -> std::result::Result<T, &'a str> {
    for name in [pick, default] {
        if name.is_empty() {
            continue;
        }
        if let Some(member) = find(name) {
            return Ok(member);
        }
        if is_dropped(name) {
            return Err(name);
        }
    }
    Ok(first)
}

/// How a group picks and orders its members.
pub struct Selection {
    use_position: IndexMap<String, i32>,
    filter: Vec<Matcher>,
    exclude_filter: Vec<Matcher>,
    exclude_type: Vec<String>,
}

impl Selection {
    pub fn of(def: &GroupDef) -> Result<Selection> {
        let compile = |key: &str, text: &str| {
            compile_parts(text).map_err(|err| err.prefixed(&format!("{}: {key}: ", def.name)))
        };
        Ok(Selection {
            use_position: def.use_position.clone(),
            filter: compile("filter", &def.filter)?,
            exclude_filter: compile("exclude-filter", &def.exclude_filter)?,
            exclude_type: if def.exclude_type.is_empty() {
                Vec::new()
            } else {
                def.exclude_type.split('|').map(str::to_string).collect()
            },
        })
    }

    /// The members of a group that lists `own` and uses `providers`, each with its name.
    pub fn members<T: Candidate>(&self, own: &[T], providers: &[(&str, &[T])]) -> Vec<T> {
        let sections = usize::from(!own.is_empty()) + providers.len();
        let provided = providers
            .iter()
            .map(|(name, items)| (*name, self.included(items)));
        let mut items = self.join(own, provided);
        if sections > 1 && self.filter.len() > 1 {
            items = self.in_filter_order(&items);
        }
        if !self.exclude_filter.is_empty() {
            items.retain(|item| {
                !self
                    .exclude_filter
                    .iter()
                    .any(|filter| filter.is_match(item.name()))
            });
        }
        if !self.exclude_type.is_empty() {
            items.retain(|item| {
                !self
                    .exclude_type
                    .iter()
                    .any(|excluded| item.type_name().eq_ignore_ascii_case(excluded))
            });
        }
        items
    }

    fn included<T: Candidate>(&self, items: &[T]) -> Vec<T> {
        if self.filter.is_empty() {
            return items.to_vec();
        }
        let mut seen = HashSet::new();
        self.matching(items, &mut seen)
    }

    fn in_filter_order<T: Candidate>(&self, items: &[T]) -> Vec<T> {
        let mut seen = HashSet::new();
        let mut ordered = self.matching(items, &mut seen);
        ordered.extend(
            items
                .iter()
                .filter(|item| seen.insert(item.name()))
                .cloned(),
        );
        ordered
    }

    fn matching<'a, T: Candidate>(&self, items: &'a [T], seen: &mut HashSet<&'a str>) -> Vec<T> {
        let mut kept = Vec::new();
        for filter in &self.filter {
            for item in items {
                if filter.is_match(item.name()) && seen.insert(item.name()) {
                    kept.push(item.clone());
                }
            }
        }
        kept
    }

    fn join<'a, T: Candidate>(
        &self,
        own: &[T],
        provided: impl Iterator<Item = (&'a str, Vec<T>)>,
    ) -> Vec<T> {
        if self.use_position.is_empty() || own.is_empty() {
            let mut out = own.to_vec();
            out.extend(provided.flat_map(|(_, items)| items));
            return out;
        }
        let mut before: Vec<Vec<T>> = vec![Vec::new(); own.len() + 1];
        for (provider, items) in provided {
            let position = self
                .use_position
                .get(provider)
                .map_or(own.len(), |position| {
                    usize::try_from(*position).unwrap_or(0).min(own.len())
                });
            if let Some(slot) = before.get_mut(position) {
                slot.extend(items);
            }
        }
        let mut out = Vec::new();
        for (index, section) in before.into_iter().enumerate() {
            out.extend(section);
            out.extend(own.get(index).cloned());
        }
        out
    }
}

fn compile_parts(text: &str) -> Result<Vec<Matcher>> {
    if text.is_empty() {
        return Ok(Vec::new());
    }
    text.split('`')
        .map(|part| compile_pattern(part, false))
        .collect()
}
