//! The names a git-ignored list keeps out of every tracked file (`public_tree`) and every commit
//! message (`commits`). A checkout without the list checks none.

use std::path::Path;

const DENY_FILE: &str = "docs/private/public-tree-deny.txt";

/// A pattern ending in `_` or `-` matches a word that starts with it, one ending in `/` a path that
/// starts with it, and any other a whole word.
pub(crate) struct Deny {
    pattern: String,
    category: String,
}

impl Deny {
    fn matches(&self, line: &str) -> bool {
        if self.pattern.ends_with('/') {
            return line.match_indices(self.pattern.as_str()).any(|(start, _)| {
                !line[..start].ends_with(|c: char| c.is_ascii_alphanumeric() || "_/".contains(c))
            });
        }
        let prefix = self.pattern.ends_with(['_', '-']);
        words(line).any(|word| {
            if prefix {
                word.len() > self.pattern.len() && word.starts_with(self.pattern.as_str())
            } else {
                word == self.pattern
            }
        })
    }
}

/// Reads `<pattern> [category]` lines; `#` starts a comment. No file, no names.
pub(crate) fn load(root: &Path) -> Result<Vec<Deny>, String> {
    let text = match std::fs::read_to_string(root.join(DENY_FILE)) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(format!("{DENY_FILE}: {err}")),
    };
    Ok(text
        .lines()
        .map(|line| line.split_once('#').map_or(line, |(body, _)| body).trim())
        .filter(|line| !line.is_empty())
        .map(|line| {
            let (pattern, category) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
            let category = category.trim();
            Deny {
                pattern: pattern.to_string(),
                category: if category.is_empty() {
                    "a private name"
                } else {
                    category
                }
                .to_string(),
            }
        })
        .collect())
}

pub(crate) fn find(line: &str, deny: &[Deny]) -> Vec<String> {
    deny.iter()
        .filter(|name| name.matches(line))
        .map(|name| format!("`{}` is {}", name.pattern, name.category))
        .collect()
}

fn words(line: &str) -> impl Iterator<Item = &str> {
    line.split(|c: char| !(c.is_ascii_alphanumeric() || "_-.".contains(c)))
        .map(|word| word.trim_matches('.'))
        .filter(|word| !word.is_empty())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const FAKE_DENY: &str = "# fake names\n\
                             zzq_ an internal run name\n\
                             zzqres/ an internal result directory\n\
                             Zzqboss a coordination name\n\
                             zzq-ledger.md\n\
                             ZZQPLAN- a coordination file\n";

    pub(crate) fn fake_deny() -> Vec<Deny> {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("docs/private")).unwrap();
        std::fs::write(root.path().join(DENY_FILE), FAKE_DENY).unwrap();
        load(root.path()).unwrap()
    }

    pub(crate) const DENIED: &[(&str, &str)] = &[
        ("`zzq_rec_land_2`", "an internal run name"),
        ("(`zzq_diag_{6,9b}`)", "an internal run name"),
        ("read in `zzqres/refs/x`", "an internal result directory"),
        ("the Zzqboss approves", "a coordination name"),
        ("the `zzq-ledger.md` entry", "a private name"),
        ("see ZZQPLAN-T-TUN.md", "a coordination file"),
    ];

    pub(crate) const PASSED: &[&str] = &[
        "`zzq_` alone",
        "a/zzqres/x",
        "Zzqbosses",
        "`zzqx_run`",
        "ZZQPLAN-",
    ];

    #[test]
    fn a_listed_name_is_reported_by_category() {
        for (line, category) in DENIED {
            let found = find(line, &fake_deny());
            assert_eq!(found.len(), 1, "{line}: {found:?}");
            assert!(found[0].ends_with(category), "{line}: {found:?}");
        }
        for line in PASSED {
            assert_eq!(find(line, &fake_deny()), Vec::<String>::new(), "{line}");
        }
    }

    #[test]
    fn without_a_list_no_names_are_denied() {
        let root = tempfile::tempdir().unwrap();
        assert!(load(root.path()).unwrap().is_empty());
    }
}
