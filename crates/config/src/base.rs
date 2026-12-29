#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileOutbound {
    pub name: String,
    pub kind: String,
}

pub fn is_match_rule(rule: &str) -> bool {
    let kind = rule.split(',').next().unwrap_or_default();
    kind.trim_matches(|c: char| c.is_whitespace())
        .eq_ignore_ascii_case("MATCH")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::raw::parse_raw_with_key;

    #[test]
    fn a_byte_order_mark_does_not_hide_the_first_key() {
        let profile =
            "\u{feff}proxies:\n  - {name: a, type: socks5, server: 127.0.0.1, port: 1080}\n";
        assert_eq!(
            parse_raw_with_key(profile.as_bytes(), None)
                .unwrap()
                .proxies
                .len(),
            1
        );
    }

    #[test]
    fn match_rules_are_found_by_their_first_field() {
        assert!(is_match_rule(" match ,DIRECT"));
        assert!(!is_match_rule("DOMAIN,match,DIRECT"));
    }
}
