//! Validated regular expression wrapper forbidding unsupported PCRE lookarounds.

use regex::Regex;

use super::error::DomainError;

/// Validated Rust `regex::Regex` that fails fast with an explicit diagnostic on PCRE lookarounds.
#[derive(Debug, Clone)]
pub struct CompiledPattern {
    raw: String,
    regex: Regex,
}

/// Byte span of one regex match inside a string slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MatchSpan {
    /// Start byte offset (inclusive).
    pub start: usize,
    /// End byte offset (exclusive).
    pub end: usize,
}

impl CompiledPattern {
    /// Compiles `pattern` after rejecting PCRE lookahead/lookbehind syntax (`(?=`, `(?!`, `(?<=`, `(?<!`).
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidRegex`] if `pattern` contains PCRE lookarounds or invalid
    /// regular expression syntax.
    pub fn new(pattern: &str) -> Result<Self, DomainError> {
        let regex = Regex::new(pattern).map_err(|error| {
            let reason = if contains_pcre_lookaround(pattern) {
                "PCRE lookarounds (`(?=`, `(?!`, `(?<=`, `(?<!`) are not supported; use explicit boundary checks".to_owned()
            } else {
                error.to_string()
            };
            DomainError::InvalidRegex {
                pattern: pattern.to_owned(),
                reason,
            }
        })?;
        Ok(Self {
            raw: pattern.to_owned(),
            regex,
        })
    }

    /// Returns capture group 1 from the first match in `text`, or the whole match if no group 1 exists.
    #[must_use]
    pub fn capture_first(&self, text: &str) -> Option<String> {
        let captures = self.regex.captures(text)?;
        captures
            .get(1)
            .or_else(|| captures.get(0))
            .map(|matched| matched.as_str().to_owned())
    }

    /// Returns all non-overlapping match byte spans in `text`.
    #[must_use]
    pub fn find_spans(&self, text: &str) -> Vec<MatchSpan> {
        self.regex
            .find_iter(text)
            .map(|matched| MatchSpan {
                start: matched.start(),
                end: matched.end(),
            })
            .collect()
    }
}

/// Checks whether `text` contains `@handle`, `+handle`, or trailing `handle@` bounded by
/// non-identifier ASCII bytes.
#[must_use]
pub fn contains_handle_mention(text: &str, handles: &[String]) -> bool {
    let lower_text = text.to_ascii_lowercase();
    let bytes = lower_text.as_bytes();
    for handle in handles {
        let needle = handle.trim().to_ascii_lowercase();
        if needle.is_empty() {
            continue;
        }
        if contains_prefixed_handle(&lower_text, bytes, &needle)
            || contains_trailing_at_handle(&lower_text, bytes, &needle)
        {
            return true;
        }
    }
    false
}

fn contains_prefixed_handle(lower_text: &str, bytes: &[u8], needle: &str) -> bool {
    for prefix in ['@', '+'] {
        let token = format!("{prefix}{needle}");
        let mut search_from = 0usize;
        while let Some(offset) = lower_text[search_from..].find(&token) {
            let start = search_from + offset;
            let end = start + token.len();
            let before_ok = start == 0 || !is_ident_byte(bytes[start - 1]);
            let after_ok = if end == bytes.len() {
                true
            } else if bytes[end] == b'.' {
                // Allow sentence-ending period (`PTAL @alice.`) while rejecting dotted
                // identifiers or domains (`@alice.smith`, `@alice.com`).
                !bytes.get(end + 1).is_some_and(u8::is_ascii_alphanumeric)
            } else {
                !is_ident_byte(bytes[end])
            };
            if before_ok && after_ok {
                return true;
            }
            search_from = start + 1;
        }
    }
    false
}

fn contains_trailing_at_handle(lower_text: &str, bytes: &[u8], needle: &str) -> bool {
    let token = format!("{needle}@");
    let mut search_from = 0usize;
    while let Some(offset) = lower_text[search_from..].find(&token) {
        let start = search_from + offset;
        let end = start + token.len();
        let before_ok = start == 0 || !is_ident_byte(bytes[start - 1]);
        let after_ok = end == bytes.len()
            || matches!(
                bytes[end],
                b' ' | b'\t' | b'\r' | b'\n' | b'.' | b',' | b':' | b';' | b'!' | b'?' | b')'
            );
        if before_ok && after_ok {
            return true;
        }
        search_from = start + 1;
    }
    false
}

const fn is_ident_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-')
}

impl PartialEq for CompiledPattern {
    fn eq(&self, other: &Self) -> bool {
        self.raw == other.raw
    }
}

impl Eq for CompiledPattern {}

fn contains_pcre_lookaround(pattern: &str) -> bool {
    let bytes = pattern.as_bytes();
    let mut escaped = false;
    let mut in_char_class = false;
    let mut index = 0usize;
    while index < bytes.len() {
        let byte = bytes[index];
        if escaped {
            escaped = false;
            index += 1;
            continue;
        }
        if byte == b'\\' {
            escaped = true;
            index += 1;
            continue;
        }
        if byte == b'[' && !in_char_class {
            in_char_class = true;
            index += 1;
            continue;
        }
        if byte == b']' && in_char_class {
            in_char_class = false;
            index += 1;
            continue;
        }
        if !in_char_class && byte == b'(' && bytes.get(index + 1) == Some(&b'?') {
            match (bytes.get(index + 2), bytes.get(index + 3)) {
                (Some(b'=' | b'!'), _) | (Some(b'<'), Some(b'=' | b'!')) => return true,
                _ => {}
            }
        }
        index += 1;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_pcre_lookarounds() {
        assert!(CompiledPattern::new(r"(?<=foo)bar").is_err());
        assert!(CompiledPattern::new(r"(?!baz)qux").is_err());
    }

    #[test]
    fn accepts_escaped_parens_and_matches_valid_regex() {
        let escaped = CompiledPattern::new(r"\(\?=literal\)");
        let char_class = CompiledPattern::new(r"[(?=]ok");
        let issue_pattern = CompiledPattern::new(r"\bIssue\s+(\d{5,})\b").unwrap();

        assert!(escaped.is_ok());
        assert!(char_class.is_ok());
        assert!(issue_pattern.regex.is_match("Issue 123456 updated"));
        assert!(!issue_pattern.regex.is_match("Issue 123"));
    }

    #[test]
    fn handle_mention_matches_sentence_punctuation_and_rejects_domains() {
        let handles = vec!["alice".to_owned()];
        assert!(contains_handle_mention("PTAL @alice.", &handles));
        assert!(contains_handle_mention("Thanks +alice!", &handles));
        assert!(!contains_handle_mention("Email me@alice.com", &handles));
        assert!(!contains_handle_mention("CC @alice.smith", &handles));
    }

    #[test]
    fn handle_mention_matches_trailing_at_and_rejects_email_addresses() {
        let handles = vec!["alice".to_owned()];
        assert!(contains_handle_mention("PTAL alice@:", &handles));
        assert!(contains_handle_mention("Thanks alice@", &handles));
        assert!(!contains_handle_mention(
            "Sent to alice@example.com",
            &handles
        ));
        assert!(!contains_handle_mention("Not malice@", &handles));
    }
}
