use color_eyre::Result;

use super::{GlobalOpts, load_database};

#[derive(clap::Args)]
pub struct SearchArgs {
    /// Search query string
    pub query: String,

    #[arg(
        long,
        help = "Filter by conversation (phone number, UUID, or thread ID)"
    )]
    pub conversation: Option<String>,

    #[arg(long, default_value = "50", help = "Maximum number of results")]
    pub limit: usize,
}

pub async fn execute(args: SearchArgs, global: &GlobalOpts) -> Result<()> {
    let db = load_database(
        global.account.as_deref(),
        global.config.as_deref(),
        global.db_passphrase.as_deref(),
    )?;

    let mut results = db
        .search_messages(&args.query)
        .map_err(|e| color_eyre::eyre::eyre!("search failed: {e}"))?;

    // Optionally filter by conversation / thread
    if let Some(ref conversation) = args.conversation {
        // Try to interpret as thread ID first
        if let Ok(thread_id) = conversation.parse::<i64>() {
            results.retain(|m| m.thread_id == thread_id);
        } else {
            // Try to find the recipient by phone number or ACI
            let recipient = if conversation.starts_with('+') {
                db.get_recipient_by_number(conversation).ok().flatten()
            } else {
                db.get_recipient_by_aci(conversation).ok().flatten()
            };

            if let Some(r) = recipient {
                // Find all threads for this recipient and filter
                if let Ok(thread) = db.get_or_create_thread_for_recipient(r.id) {
                    results.retain(|m| m.thread_id == thread.id);
                }
            } else {
                eprintln!(
                    "Warning: could not find conversation for '{conversation}', showing all results."
                );
            }
        }
    }

    // Limit results
    results.truncate(args.limit);

    if results.is_empty() {
        eprintln!("No messages found matching '{}'.", args.query);
        return Ok(());
    }

    println!("Found {} result(s) for '{}':\n", results.len(), args.query);

    for msg in &results {
        let sender_name = msg
            .sender_id
            .and_then(|sid| db.get_recipient_by_id(sid).ok().flatten())
            .map(|r| r.display_name())
            .unwrap_or_else(|| "You".to_string());

        let ts = format_timestamp_millis(msg.timestamp);
        let body = msg.body.as_deref().unwrap_or("");

        // Highlight the snippet around the match
        let snippet = make_snippet(body, &args.query, 80);

        // Thread info
        let thread_info = get_thread_info(&db, msg.thread_id);

        println!("[{ts}] {sender_name} in {thread_info}:");
        println!("  {snippet}");
        println!();
    }

    Ok(())
}

/// Format a millisecond timestamp into a human-readable string.
fn format_timestamp_millis(ts_millis: i64) -> String {
    use std::time::{Duration, UNIX_EPOCH};
    let d = Duration::from_millis(ts_millis as u64);
    let dt = UNIX_EPOCH + d;
    // Use a simple format: YYYY-MM-DD HH:MM:SS
    let secs = dt.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let days = secs / 86400;
    let time_of_day = secs % 86400;
    let hours = time_of_day / 3600;
    let minutes = (time_of_day % 3600) / 60;
    let seconds = time_of_day % 60;

    // Simple date calculation from days since epoch
    let (year, month, day) = days_to_ymd(days);
    format!("{year:04}-{month:02}-{day:02} {hours:02}:{minutes:02}:{seconds:02}")
}

fn days_to_ymd(days: u64) -> (u64, u64, u64) {
    // Algorithm from http://howardhinnant.github.io/date_algorithms.html
    let z = days + 719468;
    let era = z / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d)
}

/// Make a snippet around the first match of `query` in `text`: the match
/// and up to `max_len / 2` characters either side of it.
fn make_snippet(text: &str, query: &str, max_len: usize) -> String {
    let Some((match_start, match_end)) = find_ignoring_case(text, query) else {
        // Shouldn't happen since we searched, but truncate anyway
        return signal_rs_manager::text::ellipsize(text, max_len);
    };

    let half = max_len / 2;
    // Byte offsets, always at character boundaries.
    let start = text[..match_start]
        .char_indices()
        .rev()
        .take(half)
        .last()
        .map_or(match_start, |(i, _)| i);
    let end = text[match_end..]
        .char_indices()
        .nth(half)
        .map_or(text.len(), |(i, _)| match_end + i);

    let mut snippet = String::new();
    if start > 0 {
        snippet.push_str("...");
    }
    snippet.push_str(&text[start..end]);
    if end < text.len() {
        snippet.push_str("...");
    }
    snippet
}

/// The byte range of the first case-insensitive match of `query` in `text`.
///
/// Searches the original text rather than a lowercased copy: lowercasing can
/// change a character's length in bytes, so an offset found in the copy need
/// not be valid in the original.
fn find_ignoring_case(text: &str, query: &str) -> Option<(usize, usize)> {
    let query = query.to_lowercase();
    if query.is_empty() {
        return None;
    }
    text.char_indices().find_map(|(start, _)| {
        let mut lowered = String::new();
        for (offset, c) in text[start..].char_indices() {
            lowered.extend(c.to_lowercase());
            if !query.starts_with(&lowered) {
                return None;
            }
            if lowered.len() == query.len() {
                return Some((start, start + offset + c.len_utf8()));
            }
        }
        None
    })
}

/// Get a display string for a thread (e.g. contact name or group).
fn get_thread_info(db: &signal_rs_store::Database, thread_id: i64) -> String {
    if let Ok(Some(thread)) = db.get_thread_by_id(thread_id) {
        if let Some(recipient_id) = thread.recipient_id
            && let Ok(Some(r)) = db.get_recipient_by_id(recipient_id)
        {
            return r.display_name();
        }
        if let Some(group_id) = thread.group_id {
            return format!("group #{group_id}");
        }
    }
    format!("thread #{thread_id}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snippets_cut_between_characters() {
        // Matches in Cyrillic and emoji text, with the snippet's edges
        // falling where a byte offset would land inside a character.
        let cyrillic = format!("{}дата{}", "Ж".repeat(40), "Ш".repeat(40));
        assert_eq!(make_snippet(&cyrillic, "ДАТА", 6), "...ЖЖЖдатаШШШ...");
        let emoji = format!("{}match{}", "🙂".repeat(40), "🎉".repeat(40));
        assert_eq!(make_snippet(&emoji, "match", 4), "...🙂🙂match🎉🎉...");
        // Near the start and end there is nothing to elide.
        assert_eq!(make_snippet("Жdata🙂", "data", 10), "Жdata🙂");
    }

    #[test]
    fn snippets_survive_lowercasing_that_changes_length() {
        // "İ" is two bytes and lowercases to three, so offsets in the
        // lowercased text are past the ones in the original.
        let text = format!("{}needle{}", "İ".repeat(30), "x".repeat(30));
        assert_eq!(make_snippet(&text, "needle", 4), "...İİneedlexx...");
        assert_eq!(find_ignoring_case("aİb", "İB"), Some((1, 4)));
    }

    #[test]
    fn snippet_without_a_match_is_truncated_by_characters() {
        assert_eq!(make_snippet(&"Ж".repeat(20), "zz", 8), "ЖЖЖЖЖ...");
        assert_eq!(make_snippet("", "", 8), "");
    }
}
