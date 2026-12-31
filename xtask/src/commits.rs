//! `xtask check-commits <git log revisions>`: holds commit messages to `rules.md`, Commits: a Conventional
//! Commits subject with a scope, no trailer or line that credits or links a coding agent, none of the
//! private names the published tree keeps out (`private_names`), and no published
//! third-party module's mark or link (`module_marks`). Commits older than the one that added this file
//! are skipped: published history, which other repositories pin, cannot be reworded.

use std::path::Path;
use std::process::Command;

use crate::private_names::{self, Deny};

const SELF: &str = "xtask/src/commits.rs";

const TYPES: &[&str] = &[
    "build", "chore", "ci", "docs", "feat", "fix", "perf", "refactor", "revert", "style", "test",
];
const AGENT_KEYS: &[&str] = &[
    "co-authored-by",
    "assisted-by",
    "generated-by",
    "claude-session",
];
const AGENT_NAMES: &[&str] = &[
    "claude",
    "anthropic",
    "codex",
    "openai",
    "copilot",
    "cursor",
    "gemini",
];

pub fn check(revisions: &[String]) -> Result<(), String> {
    if revisions.is_empty() {
        return Err("usage: xtask check-commits <git log revisions, e.g. origin/dev..HEAD>".into());
    }
    let deny = private_names::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join(".."))?;
    let mut command = Command::new("git");
    command
        .args(["log", "--no-merges", "--format=%H%x00%B%x1e"])
        .args(revisions);
    if let Some(start) = baseline()? {
        println!(
            "skipping commits older than {}",
            &start[..start.len().min(12)]
        );
        command.arg("--not").arg(format!("{start}^@"));
    }
    let output = command.output().map_err(|err| format!("git: {err}"))?;
    if !output.status.success() {
        return Err(format!(
            "git log: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let log = String::from_utf8_lossy(&output.stdout);
    let mut problems = Vec::new();
    let mut count = 0;
    for record in log.split('\x1e').map(str::trim).filter(|r| !r.is_empty()) {
        let (hash, message) = record.split_once('\0').unwrap_or((record, ""));
        count += 1;
        for problem in message_problems(message, &deny) {
            problems.push(format!("{}: {problem}", &hash[..hash.len().min(12)]));
        }
    }
    println!("checked {count} commit messages");
    if problems.is_empty() {
        Ok(())
    } else {
        problems.push(format!(
            "types: {}; `Revert \"...\"` subjects pass as git writes them",
            TYPES.join(", ")
        ));
        Err(problems.join("\n"))
    }
}

/// The oldest commit reachable from HEAD that added this file.
fn baseline() -> Result<Option<String>, String> {
    let output = Command::new("git")
        .args(["log", "--diff-filter=A", "--format=%H", "HEAD", "--"])
        .arg(format!(":(top){SELF}"))
        .output()
        .map_err(|err| format!("git: {err}"))?;
    if !output.status.success() {
        return Err(format!(
            "git log: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .last()
        .map(str::to_owned))
}

fn message_problems(message: &str, deny: &[Deny]) -> Vec<String> {
    let mut problems = Vec::new();
    let subject = message.lines().next().unwrap_or("");
    if !subject_ok(subject) {
        problems.push(format!(
            "subject `{subject}` is not `<type>(<scope>): <summary>`"
        ));
    }
    for line in message.lines().skip(1) {
        if credits_an_agent(line) {
            problems.push(format!("`{line}` credits or links a coding agent"));
        }
    }
    for line in message.lines() {
        for name in private_names::find(line, deny) {
            problems.push(format!("{name}; say what it is or measured"));
        }
    }
    problems.extend(crate::module_marks::message_problems(message));
    problems
}

fn subject_ok(subject: &str) -> bool {
    if subject.starts_with("Revert \"") {
        return true;
    }
    let Some((kind, rest)) = subject.split_once('(') else {
        return false;
    };
    let Some((scope, rest)) = rest.split_once(')') else {
        return false;
    };
    let rest = rest.strip_prefix('!').unwrap_or(rest);
    TYPES.contains(&kind)
        && !scope.is_empty()
        && scope
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "-_./, ".contains(c))
        && rest
            .strip_prefix(": ")
            .is_some_and(|summary| !summary.trim().is_empty())
}

fn credits_an_agent(line: &str) -> bool {
    let lower = line.trim().to_ascii_lowercase();
    if let Some((key, value)) = lower.split_once(':')
        && !key.contains(' ')
    {
        if AGENT_KEYS.contains(&key) {
            return true;
        }
        if AGENT_NAMES.iter().any(|name| value.contains(name)) {
            return true;
        }
    }
    lower.starts_with("generated with") || lower.contains("noreply@anthropic.com")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::private_names::tests::{DENIED, PASSED, fake_deny};

    fn message_problems(message: &str) -> Vec<String> {
        super::message_problems(message, &[])
    }

    #[test]
    fn the_baseline_is_a_commit_that_has_this_file() {
        let start = baseline()
            .unwrap()
            .expect("HEAD has this file, so some commit added it");
        let shown = Command::new("git")
            .args(["cat-file", "-e", &format!("{start}:{SELF}")])
            .status()
            .unwrap();
        assert!(shown.success());
    }

    #[test]
    fn scoped_subjects_pass() {
        for subject in [
            "fix(tun): keep the queue whole",
            "feat(mitm)!: drop the old rewrite form",
            "docs(agents, ci): name the weekly checks",
            "Revert \"fix(proxy): keep the AnyTLS session connection whole under a lock\"",
        ] {
            assert!(subject_ok(subject), "{subject}");
        }
    }

    #[test]
    fn unscoped_or_untyped_subjects_fail() {
        for subject in [
            "fix: no scope",
            "fix(): empty scope",
            "Fix(tun): capital type",
            "wip(tun): unknown type",
            "fix(tun):no space",
            "fix(tun): ",
            "Initial commit",
        ] {
            assert!(!subject_ok(subject), "{subject}");
        }
    }

    #[test]
    fn agent_trailers_are_reported() {
        for line in [
            "Co-authored-by: Someone <someone@example.com>",
            "Claude-Session: https://example.com/session",
            "Generated with an assistant",
            "Reviewed-by: Codex",
        ] {
            assert!(credits_an_agent(line), "{line}");
        }
    }

    #[test]
    fn a_private_name_in_a_message_is_reported() {
        for (line, category) in DENIED {
            for message in [
                format!("fix(tun): keep the queue whole\n\n{line}\n"),
                format!("fix(tun): {line}"),
            ] {
                let found = super::message_problems(&message, &fake_deny());
                assert_eq!(found.len(), 1, "{message}: {found:?}");
                assert!(found[0].contains(category), "{message}: {found:?}");
            }
        }
        for line in PASSED {
            let message = format!("fix(tun): keep the queue whole\n\n{line}\n");
            let found = super::message_problems(&message, &fake_deny());
            assert_eq!(found, Vec::<String>::new(), "{line}");
        }
    }

    #[test]
    fn a_module_link_in_a_message_is_reported() {
        let link = crate::module_marks::tests::MODULE_LINK;
        let found = message_problems(&format!(
            "fix(mitm): keep the queue whole\n\nSeen with {link}.\n"
        ));
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].starts_with(&format!("`{link}` links a module")),
            "{found:?}"
        );
    }

    #[test]
    fn a_published_module_mark_in_a_message_is_reported() {
        let marker = crate::module_marks::MARKERS[0];
        for message in [
            format!("fix(mitm): read the {} header", marker.to_uppercase()),
            format!("fix(mitm): keep the queue whole\n\nSeen with a {marker} sample.\n"),
        ] {
            let found = message_problems(&message);
            assert_eq!(found.len(), 1, "{message}: {found:?}");
            assert!(found[0].starts_with(&format!("`{marker}`")), "{found:?}");
        }
    }

    #[test]
    fn ordinary_body_lines_pass() {
        for line in [
            "The cursor in the ring buffer now wraps: it no longer reads past the end.",
            "Measured on the Linux VM: 5 rounds, the same as main.",
            "Refs: crates/tun/src/queue.rs",
        ] {
            assert!(!credits_an_agent(line), "{line}");
        }
    }
}
