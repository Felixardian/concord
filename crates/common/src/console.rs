//! What a script writes to its console.

const MAX_LOG_LINE: usize = 4096;

/// QuickJS hands over each lone surrogate as three bytes that are not UTF-8; the surrogate becomes
/// one U+FFFD, and one scalar value of the cut.
pub fn console_line(bytes: &[u8]) -> String {
    let mut chars = bytes.utf8_chunks().flat_map(|chunk| {
        let lead = chunk.invalid().first().filter(|byte| *byte & 0xC0 != 0x80);
        let lone = lead.map(|_| char::REPLACEMENT_CHARACTER);
        chunk.valid().chars().chain(lone)
    });
    let mut line: String = chars.by_ref().take(MAX_LOG_LINE).collect();
    if chars.next().is_some() {
        line.push('…');
    }
    line
}
