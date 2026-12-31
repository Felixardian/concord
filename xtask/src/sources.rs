//! The Rust sources the checks read, and which of them only tests compile.

use std::collections::BTreeSet;
use std::ops::Range;
use std::path::{Path, PathBuf};

use syn::punctuated::Punctuated;
use toml_edit::DocumentMut;

/// Features only dev-dependencies and `fuzz/` turn on.
const TEST_FEATURES: &[&str] = &["test-support", "testing", "fuzzing"];

pub(crate) struct Source {
    /// `/`-separated, from the repository root.
    pub(crate) name: String,
    pub(crate) text: String,
}

pub(crate) struct Parsed {
    pub(crate) name: String,
    pub(crate) text: String,
    pub(crate) syntax: syn::File,
}

pub(crate) fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = std::fs::read_dir(dir).map_err(|err| format!("{}: {err}", dir.display()))?;
    for entry in entries {
        let path = entry.map_err(|err| err.to_string())?.path();
        if path.is_dir() {
            if path.file_name().is_some_and(|name| name == "target") {
                continue;
            }
            rust_files(&path, out)?;
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
    Ok(())
}

pub(crate) fn name_of(root: &Path, file: &Path) -> String {
    let name = file.strip_prefix(root).unwrap_or(file);
    name.to_string_lossy().replace('\\', "/")
}

pub(crate) fn manifest(dir: &Path) -> Result<DocumentMut, String> {
    let path = dir.join("Cargo.toml");
    let text =
        std::fs::read_to_string(&path).map_err(|err| format!("{}: {err}", path.display()))?;
    text.parse()
        .map_err(|err| format!("{}: {err}", path.display()))
}

pub(crate) fn members(root: &Path) -> Result<Vec<String>, String> {
    let members = manifest(root)?["workspace"]["members"]
        .as_array()
        .map(|members| {
            members
                .iter()
                .filter_map(|member| member.as_str().map(str::to_string))
                .collect()
        });
    members.ok_or_else(|| "Cargo.toml names no workspace members".to_string())
}

pub(crate) fn read(root: &Path, dirs: &[&str]) -> Result<Vec<Source>, String> {
    let mut files = Vec::new();
    for dir in dirs {
        rust_files(&root.join(dir), &mut files)?;
    }
    files.sort();
    files
        .into_iter()
        .map(|file| {
            let name = name_of(root, &file);
            let text = std::fs::read_to_string(&file).map_err(|err| format!("{name}: {err}"))?;
            Ok(Source { name, text })
        })
        .collect()
}

/// As `read`, without the files only tests compile: those named as tests, and the out-of-line modules declared
/// for tests and nowhere else.
pub(crate) fn live(root: &Path, dirs: &[&str]) -> Result<Vec<Parsed>, String> {
    let mut parsed = Vec::new();
    let (mut tests, mut others) = (BTreeSet::new(), BTreeSet::new());
    for Source { name, text } in read(root, dirs)? {
        if is_test_file(&name) {
            continue;
        }
        let syntax = syn::parse_file(&text).map_err(|err| format!("{name}: {err}"))?;
        for (test, module) in modules(&name, &syntax) {
            let declared = if test { &mut tests } else { &mut others };
            declared.insert(module);
        }
        parsed.push(Parsed { name, text, syntax });
    }
    parsed.retain(|file| {
        !tests.difference(&others).any(|module| {
            let rest = file.name.strip_prefix(module.as_str());
            rest.is_some_and(|rest| rest == ".rs" || rest.starts_with('/'))
        })
    });
    Ok(parsed)
}

pub(crate) fn is_test_file(name: &str) -> bool {
    let file = name.rsplit('/').next().unwrap_or_default();
    name.split('/')
        .any(|part| part == "tests" || part == "benches")
        || file == "tests.rs"
        || file.ends_with("_tests.rs")
}

/// The out-of-line modules a file declares, each with whether only tests compile it, by path without `.rs`:
/// `mod testing;` in `crates/tun/src/lib.rs` is `crates/tun/src/testing`.
fn modules(file: &str, syntax: &syn::File) -> Vec<(bool, String)> {
    let (dir, stem) = file.rsplit_once('/').unwrap_or(("", file));
    let stem = stem.strip_suffix(".rs").unwrap_or(stem);
    let own = match stem {
        "lib" | "main" | "mod" => dir.to_string(),
        _ => format!("{dir}/{stem}"),
    };
    let declared = syntax.items.iter().filter_map(|item| match item {
        syn::Item::Mod(module) if module.content.is_none() => Some(module),
        _ => None,
    });
    declared
        .map(|module| {
            let given = module.attrs.iter().find_map(|attr| match &attr.meta {
                syn::Meta::NameValue(pair) if pair.path.is_ident("path") => string(&pair.value),
                _ => None,
            });
            let path = match given {
                Some(path) => format!("{dir}/{}", path.strip_suffix(".rs").unwrap_or(&path)),
                None => format!("{own}/{}", module.ident),
            };
            (test_only(&module.attrs), path)
        })
        .collect()
}

/// A comment or a string or char literal, by the bytes it takes.
pub(crate) struct Quoted {
    pub(crate) whole: Range<usize>,
    /// What stands between the quotes of a string, or all of a comment; a char literal has none.
    pub(crate) text: Option<Range<usize>>,
}

/// The comments and literals of Rust `source`, in order.
pub(crate) fn quoted(source: &str) -> Vec<Quoted> {
    let mut found = Vec::new();
    let (mut at, mut in_word) = (0, false);
    while let Some(c) = source[at..].chars().next() {
        let rest = &source[at..];
        let raw = if in_word { None } else { raw_string(rest) };
        let taken = if rest.starts_with("//") {
            let end = rest.find('\n').unwrap_or(rest.len());
            Some((end, Some(0..end)))
        } else if rest.starts_with("/*") {
            let end = block_comment(rest);
            Some((end, Some(0..end)))
        } else if let Some((open, hashes)) = raw {
            let close = format!("\"{}", "#".repeat(hashes));
            let end = rest[open..].find(&close).map(|n| open + n);
            let whole = end.map_or(rest.len(), |end| end + close.len());
            Some((whole, Some(open..end.unwrap_or(rest.len()))))
        } else if c == '"' {
            let mut end = 1;
            while let Some(&byte) = rest.as_bytes().get(end).filter(|&&byte| byte != b'"') {
                end += if byte == b'\\' { 2 } else { 1 };
            }
            let end = end.min(rest.len());
            Some(((end + 1).min(rest.len()), Some(1..end)))
        } else if c == '\'' {
            char_literal(rest).map(|end| (end, None))
        } else {
            None
        };
        in_word = taken.is_none() && is_ident(c);
        let Some((len, text)) = taken else {
            at += c.len_utf8();
            continue;
        };
        found.push(Quoted {
            whole: at..at + len,
            text: text.map(|text| at + text.start..at + text.end),
        });
        at += len;
    }
    found
}

pub(crate) fn is_ident(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// The length of the block comment `rest` starts with, those nested in it included.
fn block_comment(rest: &str) -> usize {
    let (mut depth, mut at) = (0, 0);
    while let Some(pair) = rest.as_bytes().get(at..at + 2) {
        match pair {
            b"/*" => depth += 1,
            b"*/" => depth -= 1,
            _ => {
                at += 1;
                continue;
            }
        }
        at += 2;
        if depth == 0 {
            return at;
        }
    }
    rest.len()
}

/// Where the text of a raw string at the start of `rest` begins, and its `#`s.
fn raw_string(rest: &str) -> Option<(usize, usize)> {
    let marks = rest
        .strip_prefix(['b', 'c'])
        .unwrap_or(rest)
        .strip_prefix('r')?;
    let text = marks.trim_start_matches('#').strip_prefix('"')?;
    Some((rest.len() - text.len(), marks.len() - text.len() - 1))
}

fn char_literal(rest: &str) -> Option<usize> {
    let body = &rest[1..];
    let len = if let Some(escaped) = body.strip_prefix('\\') {
        let first = escaped.chars().next()?.len_utf8();
        1 + first + escaped[first..].find('\'')?
    } else {
        body.chars().next()?.len_utf8()
    };
    (body.as_bytes().get(len) == Some(&b'\'')).then_some(len + 2)
}

fn string(expr: &syn::Expr) -> Option<String> {
    match expr {
        syn::Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Str(text),
            ..
        }) => Some(text.value()),
        _ => None,
    }
}

/// Whether the attributes leave the item to tests: `#[test]` and its kin, or a `cfg` that holds only in tests.
pub(crate) fn test_only(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        let last = attr.path().segments.last();
        cfg_test_only(attr) || last.is_some_and(|last| last.ident == "test")
    })
}

pub(crate) fn cfg_test_only(attr: &syn::Attribute) -> bool {
    attr.path().is_ident("cfg")
        && attr
            .parse_args::<syn::Meta>()
            .is_ok_and(|meta| holds_only_in_tests(&meta))
}

/// `any(test, windows)` is code a platform runs, so an `any` counts only when each of its branches does.
pub(crate) fn holds_only_in_tests(meta: &syn::Meta) -> bool {
    match meta {
        syn::Meta::Path(path) => path.is_ident("test"),
        syn::Meta::NameValue(pair) => {
            pair.path.is_ident("feature")
                && string(&pair.value).is_some_and(|name| TEST_FEATURES.contains(&name.as_str()))
        }
        syn::Meta::List(list) => {
            let Ok(args) =
                list.parse_args_with(Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated)
            else {
                return false;
            };
            if list.path.is_ident("all") {
                args.iter().any(holds_only_in_tests)
            } else if list.path.is_ident("any") {
                !args.is_empty() && args.iter().all(holds_only_in_tests)
            } else {
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_a_platform_also_runs_is_not_test_only() {
        for (cfg, test) in [
            ("test", true),
            ("all(windows, test)", true),
            ("any(windows, test)", false),
            ("any(test, all(test, unix))", true),
            ("any()", false),
            ("not(test)", false),
        ] {
            let meta = syn::parse_str(cfg).unwrap();
            assert_eq!(holds_only_in_tests(&meta), test, "{cfg}");
        }
    }

    #[test]
    fn quoted_text_ends_where_the_compiler_ends_it() {
        let source = r####"br"\"; c"\""; r##"a"#"## /* x /* y */ z */ 'a '\'' '"' bar"s" // é"####;
        let texts: Vec<_> = quoted(source)
            .into_iter()
            .map(|quoted| quoted.text.map(|text| &source[text]))
            .collect();
        let expected = [
            Some("\\"),
            Some("\\\""),
            Some("a\"#"),
            Some("/* x /* y */ z */"),
            None,
            None,
            Some("s"),
            Some("// é"),
        ];
        assert_eq!(texts, expected);
    }

    #[test]
    fn a_module_declared_for_tests_is_named_by_the_file_it_lives_in() {
        let syntax = syn::parse_file(
            "#[cfg(test)]\nmod serve;\n#[cfg(test)]\n#[path = \"x_tests.rs\"]\nmod x;\n\
             #[cfg(any(test, feature = \"f\"))]\nmod prod_too;\nmod live;\n",
        )
        .unwrap();
        let expected = [
            (true, "src/stack/serve"),
            (true, "src/x_tests"),
            (false, "src/stack/prod_too"),
            (false, "src/stack/live"),
        ]
        .map(|(test, path)| (test, path.to_string()));
        assert_eq!(modules("src/stack.rs", &syntax), expected);
        assert_eq!(modules("src/lib.rs", &syntax)[0].1, "src/serve");
    }
}
