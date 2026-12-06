//! Shortening text that comes from the network or from other people.
//!
//! Slicing a `&str` at a byte offset panics when the offset falls inside a
//! multi-byte character, and the release profile aborts on panic. These
//! helpers only ever cut at character boundaries.

/// The largest index no greater than `index` that is a character boundary
/// of `s`. (`str::floor_char_boundary` needs a newer Rust than 1.88.)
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
}
