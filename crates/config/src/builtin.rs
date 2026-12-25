//! The policies a profile names without defining them.

use concord_common::OutboundKind;

pub const GLOBAL: &str = "GLOBAL";

/// Surge's and Loon's REJECT variants, built in as `REJECT` is. They reject a connection as it
/// does; the MITM engine answers a request one rejects with the body the name asks for.
pub const REJECT_REPLIES: [&str; 7] = [
    "REJECT-NO-DROP",
    "REJECT-TINYGIF",
    "REJECT-IMG",
    "REJECT-DICT",
    "REJECT-ARRAY",
    "REJECT-200",
    "REJECT-VIDEO",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Builtin {
    Direct,
    Reject,
    RejectDrop,
    /// One of [`REJECT_REPLIES`], named so.
    RejectReply(&'static str),
    Compatible,
    Pass,
    PassRule,
}

impl Builtin {
    /// Those a list of nodes shows; a group can also name a `RejectReply`.
    pub const LISTED: [Builtin; 6] = [
        Builtin::Direct,
        Builtin::Reject,
        Builtin::RejectDrop,
        Builtin::Compatible,
        Builtin::Pass,
        Builtin::PassRule,
    ];

    pub fn replies() -> impl Iterator<Item = Builtin> {
        REJECT_REPLIES.into_iter().map(Builtin::RejectReply)
    }

    pub fn name(self) -> &'static str {
        match self {
            Builtin::Direct => "DIRECT",
            Builtin::Reject => "REJECT",
            Builtin::RejectDrop => "REJECT-DROP",
            Builtin::RejectReply(name) => name,
            Builtin::Compatible => "COMPATIBLE",
            Builtin::Pass => "PASS",
            Builtin::PassRule => "PASS-RULE",
        }
    }

    pub fn kind(self) -> OutboundKind {
        match self {
            Builtin::Direct => OutboundKind::Direct,
            Builtin::Reject | Builtin::RejectReply(_) => OutboundKind::Reject,
            Builtin::RejectDrop => OutboundKind::RejectDrop,
            Builtin::Compatible => OutboundKind::Compatible,
            Builtin::Pass => OutboundKind::Pass,
            Builtin::PassRule => OutboundKind::PassRule,
        }
    }
}

pub fn nodes() -> impl Iterator<Item = &'static str> {
    let nodes = Builtin::LISTED.into_iter().chain(Builtin::replies());
    nodes.map(Builtin::name)
}

pub fn is_builtin(name: &str) -> bool {
    name == GLOBAL || is_node(name)
}

pub fn is_node(name: &str) -> bool {
    nodes().any(|node| node == name)
}

/// A REJECT policy by what it does, whichever of its names a profile or module used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    Reject,
    Drop,
    NoDrop,
    TinyGif,
    Dict,
    Array,
    Ok200,
}

impl Reject {
    /// `REJECT-IMG` is Loon's `REJECT-TINYGIF` and `REJECT-VIDEO` its `REJECT-200`.
    pub fn named(name: &str) -> Option<Reject> {
        Some(match name {
            "REJECT" => Reject::Reject,
            "REJECT-DROP" => Reject::Drop,
            "REJECT-NO-DROP" => Reject::NoDrop,
            "REJECT-TINYGIF" | "REJECT-IMG" => Reject::TinyGif,
            "REJECT-DICT" => Reject::Dict,
            "REJECT-ARRAY" => Reject::Array,
            "REJECT-200" | "REJECT-VIDEO" => Reject::Ok200,
            _ => return None,
        })
    }

    /// Surge's name for it.
    pub fn name(self) -> &'static str {
        match self {
            Reject::Reject => "REJECT",
            Reject::Drop => "REJECT-DROP",
            Reject::NoDrop => "REJECT-NO-DROP",
            Reject::TinyGif => "REJECT-TINYGIF",
            Reject::Dict => "REJECT-DICT",
            Reject::Array => "REJECT-ARRAY",
            Reject::Ok200 => "REJECT-200",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_reject_name_reads_as_a_reject_that_keeps_its_surge_name() {
        for name in REJECT_REPLIES.into_iter().chain(["REJECT", "REJECT-DROP"]) {
            let reject = Reject::named(name).unwrap_or_else(|| panic!("{name}"));
            assert_eq!(Reject::named(reject.name()), Some(reject), "{name}");
        }
        assert_eq!(Reject::named("DIRECT"), None);
    }
}
