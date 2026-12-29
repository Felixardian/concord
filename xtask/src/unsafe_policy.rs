//! Holds `unsafe` to the crates `.agents/rules.md` allows it in. The workspace denies
//! `unsafe_code`, but any file can lift that with an attribute, so where the attribute appears
//! is checked from source. Clippy's `undocumented_unsafe_blocks` holds each block to its
//! `// SAFETY:` comment.

use std::path::Path;

use proc_macro2::{TokenStream, TokenTree};
use toml_edit::{DocumentMut, Item};

use crate::sources::{self, Source};

const SOURCE_ROOTS: &[&str] = &["crates", "bins", "tools"];
const ALLOWED: &[&str] = &[
    "crates/platform/",
    "crates/tun/",
    "crates/ffi/",
    "bins/",
    "tools/",
];
/// Files outside `ALLOWED` that may lift `unsafe_code`, each named in `.agents/rules.md`.
const EXEMPT: &[&str] = &["crates/mitm/src/quickjs/bytecode.rs"];

/// The workspace's `unsafe_code = "deny"` reaches a member only through `[lints] workspace = true`;
/// a member that drops it can allow `unsafe` without any attribute this check would see.
pub(crate) fn check_lints_inherited(root: &Path) -> Result<(), String> {
    let mut problems = Vec::new();
    for member in sources::members(root)? {
        if !inherits_lints(&sources::manifest(&root.join(&member))?) {
            problems.push(format!(
                "{member}/Cargo.toml: add `[lints] workspace = true`; every member takes the \
                 workspace lints"
            ));
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("\n"))
    }
}

fn inherits_lints(manifest: &DocumentMut) -> bool {
    let lints = manifest
        .get("lints")
        .and_then(|lints| lints.get("workspace"));
    lints.and_then(Item::as_bool) == Some(true)
}

pub(crate) fn check(root: &Path) -> Result<(), String> {
    let sources = sources::read(root, SOURCE_ROOTS)?;
    let problems = problems(&sources, EXEMPT)?;
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("\n"))
    }
}

fn problems(sources: &[Source], exempt: &[&str]) -> Result<Vec<String>, String> {
    let mut problems = Vec::new();
    let mut used = Vec::new();
    for Source { name, text } in sources {
        if permitted(name) {
            continue;
        }
        let tokens = text.parse().map_err(|err| format!("{name}: {err}"))?;
        let lines = lifts(tokens);
        if lines.is_empty() {
            continue;
        }
        if exempt.contains(&name.as_str()) {
            used.push(name.as_str());
            continue;
        }
        problems.extend(lines.into_iter().map(|line| {
            format!(
                "{name}:{line}: lifts `unsafe_code` outside platform, tun, ffi, bins and tools; \
                 move the call there or add an exemption to `.agents/rules.md` and `EXEMPT`"
            )
        }));
    }
    problems.extend(
        exempt
            .iter()
            .filter(|path| !used.contains(path))
            .map(|path| {
                format!("{path}: exempt but lifts no `unsafe_code`; drop it from `EXEMPT`")
            }),
    );
    Ok(problems)
}

fn permitted(name: &str) -> bool {
    ALLOWED.iter().any(|prefix| name.starts_with(prefix))
        || name.split('/').any(|part| part == "tests")
}

/// The lines of `allow(...)` and `expect(...)` that name `unsafe_code`, wherever they stand: in an
/// attribute, inside `cfg_attr`, or in a macro's tokens.
fn lifts(tokens: TokenStream) -> Vec<usize> {
    let mut lines = Vec::new();
    let mut keyword = None;
    for token in tokens {
        if let TokenTree::Group(group) = &token {
            let mut words = group.stream().into_iter();
            if let Some(line) = keyword
                && words.any(|word| matches!(word, TokenTree::Ident(word) if word == "unsafe_code"))
            {
                lines.push(line);
            }
            lines.extend(lifts(group.stream()));
        }
        keyword = match &token {
            TokenTree::Ident(word) if word == "allow" || word == "expect" => {
                Some(word.span().start().line)
            }
            _ => None,
        };
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source(name: &str, text: &str) -> Source {
        Source {
            name: name.to_string(),
            text: text.to_string(),
        }
    }

    #[test]
    fn the_workspace_keeps_unsafe_where_the_rules_allow_it() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        if let Err(problems) = check(&root) {
            panic!("{problems}");
        }
    }

    #[test]
    fn every_member_inherits_the_workspace_lints() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        if let Err(problems) = check_lints_inherited(&root) {
            panic!("{problems}");
        }
    }

    #[test]
    fn only_the_workspace_key_of_the_lints_table_inherits() {
        let inherits = |text: &str| inherits_lints(&text.parse().unwrap());
        assert!(inherits(
            "[package]\nname = \"a\"\n\n[lints]\nworkspace = true\n"
        ));
        assert!(inherits("lints.workspace = true\n"));
        assert!(!inherits("[lints.rust]\nunsafe_code = \"allow\"\n"));
        assert!(!inherits("[package]\nworkspace = true\n"));
    }

    #[test]
    fn an_allow_outside_the_permitted_crates_is_reported() {
        let found = problems(
            &[source(
                "crates/net/src/a.rs",
                "fn a() {}\n#[allow(\n    unsafe_code,\n    reason = \"x\"\n)]\nfn b() {}\n",
            )],
            &[],
        )
        .unwrap();
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].starts_with("crates/net/src/a.rs:2: lifts"),
            "{found:?}"
        );
    }

    #[test]
    fn expect_inner_attributes_and_cfg_attr_count() {
        let text = "#![expect(unsafe_code, reason = \"x\")]\n\
                    #[cfg_attr(unix, allow(dead_code, unsafe_code))]\nfn a() {}\n";
        assert_eq!(lifts(text.parse().unwrap()), [1, 2]);
    }

    #[test]
    fn comments_strings_and_other_lints_do_not_count() {
        let text = "// #[allow(unsafe_code)]\nconst A: &str = \"allow(unsafe_code)\";\n\
                    #[allow(unsafe_code_ish, reason = \"x\")]\nfn disallow(unsafe_code: u8) {}\n";
        assert!(lifts(text.parse().unwrap()).is_empty());
    }

    #[test]
    fn permitted_crates_tests_and_exemptions_pass() {
        let lift = "#[allow(unsafe_code, reason = \"x\")]\nfn a() {}\n";
        let sources = [
            source("crates/platform/src/a.rs", lift),
            source("bins/desktop/src/main.rs", lift),
            source("crates/engine/tests/alloc.rs", lift),
            source("crates/tls/src/boring_backend.rs", lift),
        ];
        assert_eq!(
            problems(&sources, &["crates/tls/src/boring_backend.rs"]),
            Ok(Vec::new())
        );
    }

    #[test]
    fn a_stale_exemption_is_reported() {
        let found = problems(
            &[source("crates/tls/src/boring_backend.rs", "fn a() {}\n")],
            &["crates/tls/src/boring_backend.rs"],
        )
        .unwrap();
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("exempt but lifts no"), "{found:?}");
    }
}
