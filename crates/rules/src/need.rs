use crate::program::RuleRef;

/// What only a real connection carries and a condition asked for in a trial run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Need {
    Process,
    Source,
    Inbound,
    Http,
    Script,
}

impl Need {
    const ALL: [Need; 5] = [
        Need::Process,
        Need::Source,
        Need::Inbound,
        Need::Http,
        Need::Script,
    ];
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Needs(u8);

impl Needs {
    pub(crate) fn add(&mut self, need: Need) {
        self.0 |= 1 << need as u8;
    }

    pub(crate) fn merge(&mut self, other: Needs) {
        self.0 |= other.0;
    }

    pub(crate) fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub(crate) fn list(self) -> Vec<Need> {
        let held = |need: &Need| self.0 & (1 << *need as u8) != 0;
        Need::ALL.into_iter().filter(held).collect()
    }
}

/// A rule a trial run passed over without knowing whether it holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Undecided {
    pub rule: RuleRef,
    pub needs: Vec<Need>,
}
