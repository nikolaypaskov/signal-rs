//! Send helper -- handles message sending orchestration.
//!
//! Responsible for:
//! - Resolving recipients to protocol addresses
//! - Building content protobuf messages
//! - Encrypting for each recipient device
//! - Handling retry logic for stale sessions
//! - Sending sync transcripts to other devices

use tracing::debug;

use signal_rs_service::content::PreviewInfo;

/// Helper for sending messages.
#[derive(Default)]
pub struct SendHelper;

impl SendHelper {
    /// Create a new send helper.
    pub fn new() -> Self {
        Self
    }

    /// Generate a link preview from a message body.
    ///
    /// Extracts the first HTTPS URL from the message, fetches it with a 5-second
    /// timeout, and parses HTML `<title>`, `og:title`, `og:description` meta tags
    /// to build a `PreviewInfo`.
    ///
    /// Returns `None` if no URL is found, the URL is not HTTPS, or fetching fails.
    pub fn generate_link_preview(body: &str) -> Option<PreviewInfo> {
        // Simple URL extraction: find the first https:// URL
        let url = extract_first_https_url(body)?;
        debug!(url = %url, "extracted URL for link preview");

        // Fetch with a 5-second timeout (blocking, but tolerable for CLI usage)
        let html = match fetch_url_with_timeout(&url, std::time::Duration::from_secs(5)) {
            Ok(html) => html,
            Err(e) => {
                debug!(url = %url, error = %e, "failed to fetch URL for link preview");
                return None;
            }
        };

        // Parse metadata from HTML
        let title = extract_meta_content(&html, "og:title").or_else(|| extract_html_title(&html));
        let description = extract_meta_content(&html, "og:description");

        if title.is_none() && description.is_none() {
            return None;
        }

        Some(PreviewInfo {
            url,
            title,
            description,
        })
    }
}

/// Extract the first HTTPS URL from a text body.
fn extract_first_https_url(text: &str) -> Option<String> {
    // Match https://... URLs, stopping at whitespace or common delimiters
    let mut start = 0;
    while start < text.len() {
        let remaining = &text[start..];
        let Some(pos) = remaining.find("https://") else {
            break;
        };
        let abs = start + pos;
        let rest = &text[abs..];
        let end = rest
            .find(|c: char| c.is_whitespace() || c == '>' || c == '"' || c == '\'' || c == ')')
            .unwrap_or(rest.len());
        let url = &rest[..end];
        // Basic validation: must have at least a host with a dot
        if url.len() > "https://x.y".len() && url["https://".len()..].contains('.') {
            return Some(url.to_string());
        }
        start = abs + end;
    }
    None
}

/// Fetch a URL with a timeout. Uses a simple blocking reqwest client.
fn fetch_url_with_timeout(
    url: &str,
    timeout: std::time::Duration,
) -> std::result::Result<String, String> {
    let client = reqwest::blocking::Client::builder()
        .timeout(timeout)
        .user_agent("Signal-RS/0.1")
        .redirect(reqwest::redirect::Policy::limited(3))
        .build()
        .map_err(|e| format!("failed to build HTTP client: {e}"))?;

    let response = client
        .get(url)
        .send()
        .map_err(|e| format!("HTTP request failed: {e}"))?;

    if !response.status().is_success() {
        return Err(format!("HTTP {}", response.status()));
    }

    // Keep at most 256 KB of the page for parsing. (The whole body is still
    // downloaded first.)
    let mut body = response
        .text()
        .map_err(|e| format!("failed to read response body: {e}"))?;
    body.truncate(crate::text::floor_char_boundary(&body, 256 * 1024));
    Ok(body)
}

/// Extract the content of an OpenGraph (or other) meta tag from HTML.
fn extract_meta_content(html: &str, property: &str) -> Option<String> {
    // ASCII lowercasing keeps every byte offset valid in `html`; full
    // Unicode lowercasing can change lengths. The patterns are all ASCII.
    let lower = html.to_ascii_lowercase();
    let property_lower = property.to_ascii_lowercase();

    // Try property="..." first (OpenGraph style), then name="..."
    let patterns = [
        format!("property=\"{property_lower}\""),
        format!("name=\"{property_lower}\""),
    ];

    for pattern in &patterns {
        if let Some(meta_pos) = lower.find(pattern.as_str()) {
            // Search for content="..." near this meta tag
            let search_start = crate::text::floor_char_boundary(html, meta_pos.saturating_sub(200));
            let search_end = crate::text::floor_char_boundary(html, meta_pos + 300);
            let region = &html[search_start..search_end];
            let region_lower = &lower[search_start..search_end];

            if let Some(content_pos) = region_lower.find("content=\"") {
                let value_start = content_pos + "content=\"".len();
                if let Some(value_end) = region[value_start..].find('"') {
                    let value = &region[value_start..value_start + value_end];
                    if !value.is_empty() {
                        return Some(html_decode_basic(value));
                    }
                }
            }
        }
    }

    None
}

/// Extract the `<title>...</title>` content from HTML.
fn extract_html_title(html: &str) -> Option<String> {
    // ASCII lowercasing keeps every byte offset valid in `html`.
    let lower = html.to_ascii_lowercase();
    let start = lower.find("<title")? + "<title".len();
    let tag_close = lower[start..].find('>')? + start + 1;
    let end = lower[tag_close..].find("</title>")? + tag_close;
    let title = html[tag_close..end].trim();
    if title.is_empty() {
        None
    } else {
        Some(html_decode_basic(title))
    }
}

/// Basic HTML entity decoding for common entities.
fn html_decode_basic(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
}

#[cfg(test)]
mod link_preview_text_tests {
    //! Link previews parse pages from arbitrary websites; no offset may land
    //! inside a multi-byte character.

    use super::*;

    #[test]
    fn meta_content_survives_multibyte_text_around_the_tag() {
        let tag = r#"<meta property="og:title" content="Заглавие 🙂">"#;
        // Shift the text by 0 to 3 bytes so that the 200-byte look-back and
        // the 300-byte look-ahead land inside a character at least once.
        for filler in ["Ж", "🙂"] {
            for shift in 0..4 {
                let html = format!(
                    "{}{}{tag}{}",
                    "a".repeat(shift),
                    filler.repeat(200),
                    filler.repeat(200)
                );
                assert_eq!(
                    extract_meta_content(&html, "og:title").as_deref(),
                    Some("Заглавие 🙂"),
                    "{filler} shifted by {shift}"
                );
            }
        }
    }

    #[test]
    fn offsets_survive_lowercasing_that_changes_length() {
        // "İ" is two bytes and lowercases to three.
        let html = format!(
            r#"{}<title>Заглавие</title><meta name="description" content="Описание">"#,
            "İ".repeat(100)
        );
        assert_eq!(extract_html_title(&html).as_deref(), Some("Заглавие"));
        assert_eq!(
            extract_meta_content(&html, "description").as_deref(),
            Some("Описание")
        );
    }

    #[test]
    fn fetched_pages_are_capped_at_a_character_boundary() {
        use std::io::{Read, Write};

        // 1 + 2 × 150,000 bytes: byte 262,144 is inside a character.
        let page = format!("a{}", "Ж".repeat(150_000));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let server = {
            let page = page.clone();
            std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = Vec::new();
                let mut byte = [0u8; 1];
                while !request.ends_with(b"\r\n\r\n") {
                    stream.read_exact(&mut byte).unwrap();
                    request.push(byte[0]);
                }
                let head = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: text/html; charset=utf-8\r\n\
                     content-length: {}\r\nconnection: close\r\n\r\n",
                    page.len()
                );
                stream.write_all(head.as_bytes()).unwrap();
                stream.write_all(page.as_bytes()).unwrap();
            })
        };

        let body = fetch_url_with_timeout(&url, std::time::Duration::from_secs(10)).unwrap();
        server.join().unwrap();
        assert_eq!(body.len(), 256 * 1024 - 1);
        assert!(page.starts_with(&body));
    }
}
