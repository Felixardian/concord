use std::str::Chars;

#[derive(Clone, Copy, Default)]
struct Options {
    insensitive: bool,
    multiline: bool,
    dot_all: bool,
}

impl Options {
    fn group(&mut self, chars: &mut Chars<'_>) -> Option<bool> {
        if !eat(chars, '?') {
            return Some(true);
        }
        let mut on = true;
        let mut has_options = false;
        loop {
            match chars.next()? {
                ':' => return Some(true),
                ')' if has_options => return Some(false),
                '-' => on = false,
                'i' => self.insensitive = on,
                'm' => self.multiline = on,
                's' => self.dot_all = on,
                _ => return None,
            }
            has_options = true;
        }
    }
}

fn eat(chars: &mut Chars<'_>, c: char) -> bool {
    chars.as_str().starts_with(c) && chars.next().is_some()
}

// Only boolean matches may consume the optional final LF. No later atom may observe it.
pub(super) fn for_search(pattern: &str, insensitive: bool) -> Option<regex::Regex> {
    if !pattern.contains('[') {
        return None;
    }
    let mut chars = pattern.chars();
    let mut mode = Options {
        insensitive,
        ..Options::default()
    };
    let mut groups = Vec::new();
    let mut out = String::new();
    let mut quantifiable = false;
    let mut changed = false;
    let mut alternative = false;
    let mut negative = false;
    while let Some(c) = chars.next() {
        match c {
            '[' => changed |= class(&mut chars, &mut out, mode, &mut negative)?,
            '(' => {
                let saved = mode;
                if mode.group(&mut chars)? {
                    groups.push(saved);
                    out.push_str("(?:");
                }
                quantifiable = false;
                continue;
            }
            ')' => {
                mode = groups.pop()?;
                out.push(')');
            }
            '|' => {
                alternative = true;
                quantifiable = false;
                out.push('|');
                continue;
            }
            '*' | '+' | '?' | '{' if quantifiable => {
                out.push(c);
                if c == '{' {
                    counted(&mut chars, &mut out)?;
                }
                if eat(&mut chars, '?') {
                    out.push('?');
                }
                quantifiable = false;
                continue;
            }
            '*' | '+' | '?' | '{' => return None,
            '^' => out.push_str(if mode.multiline { "(?m:^)" } else { r"\A" }),
            '$' if mode.multiline => out.push_str("(?m:$)"),
            '$' if chars.as_str().chars().all(|c| c == ')') => out.push_str(r"\n?\z"),
            '$' => return None,
            '.' => out.push_str(if mode.dot_all { "(?s:.)" } else { "." }),
            _ => {
                out.push('[');
                match item(c, &mut chars)? {
                    Item::Set(set, neg) => {
                        negative |= neg;
                        push_set(&mut out, set, neg)?;
                    }
                    Item::Char(ch) => range(&mut out, ch, ch, mode)?,
                }
                out.push(']');
            }
        }
        quantifiable = true;
    }
    if !changed || !groups.is_empty() || (negative && alternative) {
        return None;
    }
    regex::Regex::new(&out).ok()
}

fn counted(chars: &mut Chars<'_>, out: &mut String) -> Option<()> {
    let (body, tail) = chars.as_str().split_once('}')?;
    let (low, high) = body.split_once(',').unwrap_or((body, body));
    let count = |s: &str| {
        s.bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| s.parse::<i32>().ok())
            .flatten()
    };
    let min = count(low)?;
    // regexp2 uses MaxInt32 as infinity and reduces a loop with that minimum to Nothing.
    if min == i32::MAX || (!high.is_empty() && min > count(high)?) {
        return None;
    }
    out.push_str(body);
    out.push('}');
    *chars = tail.chars();
    Some(())
}

fn class(
    chars: &mut Chars<'_>,
    out: &mut String,
    mode: Options,
    negative: &mut bool,
) -> Option<bool> {
    out.push('[');
    if eat(chars, '^') {
        out.push('^');
    }
    let mut changed = false;
    let mut first = true;
    let mut category = None;
    loop {
        let c = chars.next()?;
        let rest = chars.as_str();
        if c == ']' && !first {
            out.push(']');
            return Some(changed);
        }
        if (c == '[' && rest.starts_with(':')) || (!first && c == '-' && rest.starts_with('[')) {
            return None;
        }
        changed |= matches!(c, '[' | ']' | '-' | '^' | '&' | '~');
        first = false;
        let escaped_dash = c == '\\' && rest.starts_with('-');
        match item(c, chars)? {
            Item::Set(set, neg) => {
                // regexp2 stops at the first negative category, even in sets merged across alternatives.
                if category.is_some_and(|prev| prev || neg) {
                    return None;
                }
                category = Some(neg);
                *negative |= neg;
                push_set(out, set, neg)?;
            }
            Item::Char(lo) => {
                let hi = if !escaped_dash && !chars.as_str().starts_with("-]") && eat(chars, '-') {
                    let end = chars.next()?;
                    if end == '[' || (end == '\\' && chars.as_str().starts_with('-')) {
                        return None;
                    }
                    let Item::Char(hi) = item(end, chars)? else {
                        return None;
                    };
                    hi
                } else {
                    lo
                };
                range(out, lo, hi, mode)?;
            }
        }
    }
}

enum Item {
    Set(char, bool),
    Char(char),
}

fn item(c: char, chars: &mut Chars<'_>) -> Option<Item> {
    if c != '\\' {
        return Some(Item::Char(c));
    }
    let ch = match chars.next()? {
        c @ ('w' | 'W' | 'd' | 'D' | 's' | 'S') => {
            return Some(Item::Set(c.to_ascii_lowercase(), c.is_ascii_uppercase()));
        }
        c @ ('p' | 'P') => {
            let braced = eat(chars, '{');
            let set = match chars.next()? {
                'L' => 'L',
                'N' if braced && eat(chars, 'd') => 'd',
                _ => return None,
            };
            if braced && !eat(chars, '}') {
                return None;
            }
            return Some(Item::Set(set, c == 'P'));
        }
        c @ ('x' | 'u') => {
            let (hex, tail) = if c == 'x' && eat(chars, '{') {
                chars.as_str().split_once('}')?
            } else {
                chars
                    .as_str()
                    .split_at_checked(if c == 'x' { 2 } else { 4 })?
            };
            if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            *chars = tail.chars();
            char::from_u32(u32::from_str_radix(hex, 16).ok()?)?
        }
        'n' => '\n',
        'r' => '\r',
        't' => '\t',
        c if c.is_ascii() && !c.is_ascii_alphanumeric() && c != '_' => c,
        _ => return None,
    };
    Some(Item::Char(ch))
}

fn range(out: &mut String, lo: char, hi: char, mode: Options) -> Option<()> {
    if lo > hi || (mode.insensitive && !hi.is_ascii()) {
        return None;
    }
    let literal = |out: &mut String, c| {
        if regex_syntax::is_meta_character(c) {
            out.push('\\');
        }
        out.push(c);
    };
    literal(out, lo);
    if lo != hi {
        out.push('-');
        literal(out, hi);
    }
    // Go folds both operands with unicode.ToLower, not Unicode simple case folding.
    if mode.insensitive {
        for c in 'a'..='z' {
            let upper = c.to_ascii_uppercase();
            if (lo..=hi).contains(&c) || (lo..=hi).contains(&upper) {
                out.push(if (lo..=hi).contains(&c) { upper } else { c });
                match c {
                    'i' => out.push('İ'),
                    'k' => out.push('K'),
                    _ => {}
                }
            }
        }
    }
    Some(())
}

fn push_set(out: &mut String, set: char, neg: bool) -> Option<()> {
    out.push_str(if neg { "[^" } else { "[" });
    out.push_str(match set {
        // regexp2's IsWordChar excludes spacing marks that Rust's \w includes.
        'w' => r"\p{L}\p{Mn}\p{Nd}\p{Pc}\p{Join_Control}",
        'L' => r"\p{L}",
        'd' => r"\d",
        's' => r"\s",
        _ => return None,
    });
    out.push(']');
    // Property expansion has its own text budget, separate from the compiled regex size limit.
    (out.len() <= 10 << 20).then_some(())
}
