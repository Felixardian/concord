use std::borrow::Cow;

/// Go's `strings.ToLower`, which mihomo lowers names and patterns with: a rune at a time, so a
/// final capital sigma has no form of its own and `İ` becomes a plain `i`.
pub fn lowercase(text: &str) -> Cow<'_, str> {
    if text
        .bytes()
        .all(|byte| byte.is_ascii() && !byte.is_ascii_uppercase())
    {
        return Cow::Borrowed(text);
    }
    if text.is_ascii() {
        return Cow::Owned(text.to_ascii_lowercase());
    }
    Cow::Owned(
        text.chars()
            .flat_map(|c| match c {
                '\u{130}' => 'i'.to_lowercase(),
                c => c.to_lowercase(),
            })
            .collect(),
    )
}

/// Whether `host` is `suffix` or a name under it.
#[inline]
pub fn has_suffix(host: &str, suffix: &str) -> bool {
    if host == suffix {
        return true;
    }
    host.len() > suffix.len()
        && host.ends_with(suffix)
        && host.as_bytes().get(host.len() - suffix.len() - 1) == Some(&b'.')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lowercasing_is_a_rune_at_a_time() {
        assert_eq!(lowercase("ΟΔΟΣ"), "οδοσ");
        assert_eq!(lowercase("İSTANBUL"), "istanbul");
        assert!(matches!(lowercase("a.com"), Cow::Borrowed(_)));
    }

    #[test]
    fn suffix_follows_label_boundaries() {
        assert!(has_suffix("example.com", "example.com"));
        assert!(has_suffix("a.example.com", "example.com"));
        assert!(!has_suffix("badexample.com", "example.com"));
        assert!(!has_suffix("example.com.cn", "example.com"));
        assert!(!has_suffix("", "example.com"));
    }
}
