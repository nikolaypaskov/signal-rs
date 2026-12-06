//! Handling text that comes from the network or from other people.
//!
//! Slicing a `&str` at a byte offset panics when the offset falls inside a
//! multi-byte character, and the release profile aborts on panic. The
//! shortening helpers here only ever cut at character boundaries.
//!
//! Control characters in such text would be interpreted by the terminal:
//! [`sanitize_line`] removes them before the text is shown.

/// The largest index no greater than `index` that is a character boundary
/// of `s`. (`str::floor_char_boundary` needs a newer Rust than our minimum.)
pub fn floor_char_boundary(s: &str, index: usize) -> usize {
    if index >= s.len() {
        return s.len();
    }
    // A boundary is at most three bytes back.
    (0..=index)
        .rev()
        .find(|&i| s.is_char_boundary(i))
        .unwrap_or(0)
}

/// The longest prefix of `s` that is at most `max_bytes` bytes long and
/// ends on a character boundary.
pub fn truncate_bytes(s: &str, max_bytes: usize) -> &str {
    &s[..floor_char_boundary(s, max_bytes)]
}

/// `s` shortened to at most `max_chars` characters, ending in "..." when it
/// was cut.
pub fn ellipsize(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let mut short: String = s.chars().take(max_chars.saturating_sub(3)).collect();
    short.push_str("...");
    short
}

/// `s` made safe to show on one line of a terminal.
///
/// Line breaks and tabs become spaces (CR LF becomes one space). Every other
/// control character is removed: C0, DEL and C1, which includes ESC and CSI,
/// so no escape sequence survives. What follows a removed ESC stays as plain,
/// harmless text.
pub fn sanitize_line(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\r' if chars.peek() == Some(&'\n') => {}
            '\n' | '\r' | '\t' | '\u{0b}' | '\u{0c}' | '\u{85}' | '\u{2028}' | '\u{2029}' => {
                out.push(' ')
            }
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // Two bytes per character, and four.
    const CYRILLIC: &str = "Привет, как дела?";
    const EMOJI: &str = "🙂🙂🙂🙂🙂";

    #[test]
    fn floor_char_boundary_never_lands_inside_a_character() {
        for text in [CYRILLIC, EMOJI, "a🙂b", ""] {
            for index in 0..=text.len() + 2 {
                let boundary = floor_char_boundary(text, index);
                assert!(boundary <= index.min(text.len()));
                assert!(text.is_char_boundary(boundary));
                // It is the closest boundary.
                assert!((boundary + 1..=index.min(text.len())).all(|i| !text.is_char_boundary(i)));
            }
        }
    }

    #[test]
    fn truncate_bytes_cuts_before_a_split_character() {
        // Byte 3 is the middle of "р".
        assert_eq!(truncate_bytes(CYRILLIC, 3), "П");
        // Bytes 5, 6 and 7 are inside the second emoji.
        assert_eq!(truncate_bytes(EMOJI, 7), "🙂");
        assert_eq!(truncate_bytes(EMOJI, 8), "🙂🙂");
        assert_eq!(truncate_bytes("ascii", 3), "asc");
        assert_eq!(truncate_bytes("short", 100), "short");
    }

    #[test]
    fn ellipsize_counts_characters() {
        assert_eq!(ellipsize(CYRILLIC, 9), "Привет...");
        assert_eq!(ellipsize(EMOJI, 4), "🙂...");
        assert_eq!(ellipsize(EMOJI, 5), EMOJI);
        assert_eq!(ellipsize("abcdefghij", 8), "abcde...");
        assert_eq!(ellipsize("abc", 8), "abc");
        assert_eq!(ellipsize("abcdef", 2), "...");
    }

    #[test]
    fn sanitize_line_removes_escape_sequences() {
        // OSC 52 (write the clipboard), CSI (clear the screen), and C1 CSI.
        assert_eq!(
            sanitize_line("a\x1b]52;c;cHduZWQ=\x07b"),
            "a]52;c;cHduZWQ=b"
        );
        assert_eq!(sanitize_line("\x1b[2J\x1b[Hhi"), "[2J[Hhi");
        assert_eq!(sanitize_line("x\u{9b}31my"), "x31my");
        assert_eq!(sanitize_line("nul\0del\x7fbell\x07"), "nuldelbell");
        assert!(
            !sanitize_line(&(0u8..=0x7f).map(char::from).collect::<String>())
                .contains(char::is_control)
        );
    }

    #[test]
    fn sanitize_line_puts_everything_on_one_line() {
        assert_eq!(
            sanitize_line("one\ntwo\r\nthree\rfour\tfive"),
            "one two three four five"
        );
        assert_eq!(sanitize_line("a\u{85}b\u{2028}c\u{2029}d"), "a b c d");
    }

    #[test]
    fn sanitize_line_keeps_ordinary_text() {
        for text in [CYRILLIC, EMOJI, "Zoë 👩‍👩‍👧 مرحبا", ""] {
            assert_eq!(sanitize_line(text), text);
        }
    }
}
