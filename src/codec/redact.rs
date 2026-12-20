//! Unicode NFC normalization and secret/token/URL-query redaction at the ingest boundary.

use unicode_normalization::UnicodeNormalization as _;

const REDACTED_MARKER: &str = "[REDACTED]";

const SENSITIVE_QUERY_KEYS: [&str; 12] = [
    "token",
    "access_token",
    "id_token",
    "refresh_token",
    "api_key",
    "apikey",
    "key",
    "secret",
    "code",
    "sig",
    "signature",
    "auth",
];

/// Normalizes text to Unicode NFC and redacts bearer tokens, long opaque secrets, and sensitive
/// URL query parameters before storing subjects/snippets/bodies locally.
#[must_use]
pub fn redact_text(input: &str) -> String {
    let normalized: String = input.nfc().collect();
    let mut output = String::with_capacity(normalized.len());
    let mut first_line = true;
    for line in normalized.split('\n') {
        if !first_line {
            output.push('\n');
        }
        first_line = false;
        redact_line(line, &mut output);
    }
    output
}

fn redact_line(line: &str, output: &mut String) {
    let mut prev_was_bearer = false;
    let mut index = 0usize;
    let bytes = line.as_bytes();
    while index < bytes.len() {
        let start = index;
        while index < bytes.len() && bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        if index > start {
            output.push_str(&line[start..index]);
            continue;
        }
        let token_start = index;
        while index < bytes.len() && !bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        let word = &line[token_start..index];
        if prev_was_bearer {
            prev_was_bearer = false;
            output.push_str(REDACTED_MARKER);
            continue;
        }
        if word.eq_ignore_ascii_case("bearer") || word.to_ascii_lowercase().ends_with(":bearer") {
            prev_was_bearer = true;
            output.push_str(word);
            continue;
        }
        if let Some(url_offset) = find_http_scheme_ascii_ci(word) {
            let prefix = &word[..url_offset];
            let candidate = &word[url_offset..];
            let trimmed_url = candidate.trim_end_matches(|character: char| {
                matches!(character, '>' | ')' | ']' | ',' | ';' | '"' | '\'')
            });
            let suffix = &candidate[trimmed_url.len()..];
            output.push_str(prefix);
            redact_url(trimmed_url, output);
            output.push_str(suffix);
        } else if let Some((key, value)) = word.split_once('=')
            && (SENSITIVE_QUERY_KEYS.contains(
                &key.trim_matches(|character: char| {
                    !character.is_ascii_alphanumeric() && character != '_'
                })
                .to_ascii_lowercase()
                .as_str(),
            ) || looks_like_secret_token(value))
        {
            output.push_str(key);
            output.push('=');
            output.push_str(REDACTED_MARKER);
        } else if looks_like_secret_token(word) {
            output.push_str(REDACTED_MARKER);
        } else {
            output.push_str(word);
        }
    }
}

const HTTP_SCHEME: &[u8] = b"http://";
const HTTPS_SCHEME: &[u8] = b"https://";

fn find_http_scheme_ascii_ci(word: &str) -> Option<usize> {
    let bytes = word.as_bytes();
    for index in 0..bytes.len() {
        let rest = &bytes[index..];
        let matches_http = rest
            .get(..HTTP_SCHEME.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(HTTP_SCHEME));
        let matches_https = rest
            .get(..HTTPS_SCHEME.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(HTTPS_SCHEME));
        if matches_http || matches_https {
            return Some(index);
        }
    }
    None
}

fn redact_url(url: &str, output: &mut String) {
    let (before_frag, fragment) = match url.split_once('#') {
        Some((head, tail)) => (head, Some(tail)),
        None => (url, None),
    };
    if let Some((base, query)) = before_frag.split_once('?') {
        output.push_str(base);
        output.push('?');
        redact_kv_segment(query, output);
    } else {
        output.push_str(before_frag);
    }
    if let Some(frag) = fragment {
        output.push('#');
        redact_kv_segment(frag, output);
    }
}

fn redact_kv_segment(segment: &str, output: &mut String) {
    let mut first_param = true;
    for pair in segment.split('&') {
        if !first_param {
            output.push('&');
        }
        first_param = false;
        if let Some((key, value)) = pair.split_once('=') {
            let lower_key = key.to_ascii_lowercase();
            let is_sensitive = SENSITIVE_QUERY_KEYS.contains(&lower_key.as_str())
                || looks_like_secret_token(value);
            output.push_str(key);
            output.push('=');
            if is_sensitive {
                output.push_str(REDACTED_MARKER);
            } else {
                output.push_str(value);
            }
        } else if looks_like_secret_token(pair) {
            output.push_str(REDACTED_MARKER);
        } else {
            output.push_str(pair);
        }
    }
}

fn looks_like_secret_token(token: &str) -> bool {
    let trimmed = token.trim_matches(|character: char| {
        matches!(
            character,
            ',' | '.' | ';' | ')' | '(' | '"' | '\'' | '<' | '>'
        )
    });
    if trimmed.starts_with("ghp_")
        || trimmed.starts_with("github_pat_")
        || trimmed.starts_with("ya29.")
        || trimmed.starts_with("AIza")
        || trimmed.starts_with("sk-")
    {
        return trimmed.len() >= 16;
    }
    if trimmed.len() >= 32
        && trimmed
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        let has_digit = trimmed.bytes().any(|byte| byte.is_ascii_digit());
        let has_upper = trimmed.bytes().any(|byte| byte.is_ascii_uppercase());
        let has_lower = trimmed.bytes().any(|byte| byte.is_ascii_lowercase());
        return has_digit && has_upper && has_lower;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_sensitive_url_params_and_bearer_tokens() {
        let input = "Click https://example.com/verify?user=alice&token=abc123&code=999 or Bearer secret_tok_val";
        let redacted = redact_text(input);
        assert_eq!(
            redacted,
            "Click https://example.com/verify?user=alice&token=[REDACTED]&code=[REDACTED] or Bearer [REDACTED]"
        );
    }

    #[test]
    fn normalizes_unicode_to_nfc_and_preserves_plain_prose() {
        let decomposed = "Cafe\u{0301} meeting at 10:00";
        assert_eq!(redact_text(decomposed), "Caf\u{00e9} meeting at 10:00");
    }

    #[test]
    fn redacts_bracketed_urls_markdown_links_and_tab_delimited_bearer() {
        let input = "See <https://example.com/?token=secret1> and [x](https://example.com/?code=99) or\tBearer\tabc123";
        let redacted = redact_text(input);
        assert_eq!(
            redacted,
            "See <https://example.com/?token=[REDACTED]> and [x](https://example.com/?code=[REDACTED]) or\tBearer\t[REDACTED]"
        );
    }
}
