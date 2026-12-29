//! Keep raw evidence separate from text suitable for display.

use super::limits::*;

pub(crate) const REDACTED_MARKER: &str = "[REDACTED]";

fn requires_json_escape(text: &str) -> bool {
    text.contains(['"', '\\']) || text.chars().any(char::is_control)
}

// JSON can encode any character as a Unicode escape and optionally escape slashes.
// Check the full source before literal matching or truncation.
fn may_hide_json_secret(source: &str, secrets: &[&str]) -> bool {
    secrets.iter().any(|key| requires_json_escape(key))
        || (secrets.iter().any(|key| !key.is_empty())
            && (source.contains("\\u") || source.contains("\\/")))
}

// Configuration patches can carry credentials in arbitrary nested extension
// fields. Borrow every string until capture and fail closed on large trees or
// values whose escaped JSON representation could evade literal matching.
pub(crate) fn json_secrets<'a>(body: &'a serde_json::Value, keys: &mut Vec<&'a str>) -> Option<()> {
    use serde_json::Value;
    match body {
        Value::String(text) if !text.is_empty() => {
            if keys.len() >= 256 || requires_json_escape(text) {
                return None;
            }
            keys.push(text);
        }
        Value::Array(values) => {
            for value in values {
                json_secrets(value, keys)?;
            }
        }
        Value::Object(fields) => {
            for value in fields.values() {
                json_secrets(value, keys)?;
            }
        }
        _ => {}
    }
    Some(())
}

// Scan the original input once. Never feed an inserted marker back into matching.
fn redacted_parts<'a>(mut text: &'a str, secrets: &'a [&str]) -> impl Iterator<Item = &'a str> {
    std::iter::from_fn(move || {
        let first = text.chars().next()?;
        let mut end = 0;
        for (offset, _) in text.char_indices() {
            if offset > 0 && offset >= end {
                break;
            }
            for secret in secrets {
                if !secret.is_empty() && text[offset..].starts_with(secret) {
                    end = end.max(offset + secret.len());
                }
            }
        }
        if end == 0 {
            let (part, rest) = text.split_at(first.len_utf8());
            text = rest;
            Some(part)
        } else {
            text = &text[end..];
            Some(REDACTED_MARKER)
        }
    })
}

pub(crate) fn redact_secrets(text: &str, secrets: &[&str]) -> String {
    if may_hide_json_secret(text, secrets) {
        return REDACTED_MARKER.to_owned();
    }
    redacted_parts(text, secrets).collect()
}

pub(crate) fn redact_url_credentials(text: &str) -> &str {
    // Fail closed even for malformed proxy authorities that URL parsing rejects.
    if text.contains('@') {
        REDACTED_MARKER
    } else {
        text
    }
}

pub(crate) fn truncate_utf8_prefix(text: &str, max_bytes: usize) -> (&str, bool) {
    let mut end = max_bytes.min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    (&text[..end], end < text.len())
}

fn needs_escape(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{200e}' | '\u{200f}'
                | '\u{061c}' | '\u{2028}' | '\u{2029}'
        )
}

pub(crate) fn escape_control_and_bidi(text: &str) -> String {
    let mut output = String::new();
    for ch in text.chars() {
        if needs_escape(ch) {
            output.extend(ch.escape_unicode());
        } else {
            output.push(ch);
        }
    }
    output
}

/// Inspect up to 512 bytes of escaped diagnostic text with known secrets masked.
///
/// The SDK checks the full input before shortening the escaped text at a UTF-8
/// boundary. It can replace the entire preview with `[REDACTED]`, for example
/// when a partial stream might split a credential. Unknown private values can
/// remain. Review the text before sharing it or writing it to a log.
///
/// Display appends ` [truncated]` when [`Self::is_truncated`] is true.
/// Debug shows lengths and truncation without the text.
#[derive(Clone, Eq, PartialEq)]
pub struct SafeTextPreview {
    pub(crate) text: String,
    pub(crate) is_truncated: bool,
    pub(crate) captured_bytes: usize,
    pub(crate) original_bytes: Option<u64>,
}

impl std::fmt::Debug for SafeTextPreview {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SafeTextPreview")
            .field("captured_bytes", &self.captured_bytes)
            .field("original_bytes", &self.original_bytes)
            .field("is_truncated", &self.is_truncated)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Display for SafeTextPreview {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)?;
        if self.is_truncated {
            f.write_str(" [truncated]")?;
        }
        Ok(())
    }
}

impl SafeTextPreview {
    /// Inspect the escaped preview without a truncation note.
    pub fn as_str(&self) -> &str {
        &self.text
    }
    /// True for a shortened or fully suppressed preview. Replacing individual
    /// secrets alone need not set this flag.
    pub fn is_truncated(&self) -> bool {
        self.is_truncated
    }
    /// Bytes retained after escaping, excluding the display suffix. A fully
    /// masked preview reports zero even though the marker is visible.
    pub fn captured_bytes(&self) -> usize {
        self.captured_bytes
    }
    /// Source length in bytes before escaping and masking, or `None` if unknown.
    pub fn original_bytes(&self) -> Option<u64> {
        self.original_bytes
    }

    fn masked(original_bytes: Option<u64>) -> Self {
        Self {
            text: REDACTED_MARKER.into(),
            captured_bytes: 0,
            original_bytes,
            is_truncated: true,
        }
    }

    pub(crate) fn new(source: &str, secrets: &[&str]) -> Self {
        // The userinfo delimiter may lie beyond both the preview and raw prefix.
        if may_hide_json_secret(source, secrets) || redact_url_credentials(source) != source {
            return Self::masked(Some(source.len() as u64));
        }
        // Match against the entire source, including secrets crossing the cap.
        let mut text = String::with_capacity(DEFAULT_SAFE_PREVIEW_BYTES);
        let mut is_truncated = false;
        for part in redacted_parts(source, secrets) {
            let escaped;
            let safe = if part.chars().any(needs_escape) {
                escaped = escape_control_and_bidi(part);
                escaped.as_str()
            } else {
                part
            };
            let (prefix, shortened) =
                truncate_utf8_prefix(safe, DEFAULT_SAFE_PREVIEW_BYTES - text.len());
            text.push_str(prefix);
            if shortened {
                is_truncated = true;
                break;
            }
        }
        Self {
            captured_bytes: text.len(),
            original_bytes: Some(source.len() as u64),
            text,
            is_truncated,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Check how much of the original diagnostic payload is available.
///
/// This describes the evidence, independently of the shorter [`SafeTextPreview`].
/// Even a complete payload can contain private data or an error response.
#[non_exhaustive]
pub enum PayloadState {
    /// All payload bytes were retained. Check the operation result separately.
    Complete,
    /// The capture limit cut off the retained bytes. Do not parse them as a full reply.
    Truncated,
    /// The stream stopped before completion. A prefix may still be available.
    Incomplete,
    /// No payload was available. This does not establish an empty reply.
    Unavailable,
    /// The capture withheld private content. Use status and length evidence instead.
    Redacted,
}

#[derive(Clone, Copy)]
pub(crate) enum DiagnosticKind {
    Response,
    Process,
    Version,
}

impl DiagnosticKind {
    fn limit(self) -> usize {
        match self {
            Self::Response => MAX_RESPONSE_DIAGNOSTIC_BYTES,
            Self::Process => MAX_PROCESS_DIAGNOSTIC_BYTES,
            Self::Version => MAX_VERSION_DIAGNOSTIC_BYTES,
        }
    }
}

#[derive(Clone, Eq, PartialEq)]
pub(crate) struct Payload {
    pub(crate) body_bytes: Box<[u8]>,
    pub(crate) state: PayloadState,
    pub(crate) original_len: Option<u64>,
    pub(crate) observed_len: u64,
    pub(crate) preview: SafeTextPreview,
}

impl Payload {
    pub(crate) fn capture(kind: DiagnosticKind, bytes: &[u8], secrets: Option<&[&str]>) -> Self {
        let (prefix, state) = if bytes.len() > kind.limit() {
            (&bytes[..kind.limit()], PayloadState::Truncated)
        } else {
            (bytes, PayloadState::Complete)
        };
        let preview = match (std::str::from_utf8(bytes), secrets) {
            (Ok(text), Some(keys)) => SafeTextPreview::new(text, keys),
            _ => SafeTextPreview::masked(Some(bytes.len() as u64)),
        };
        Self {
            body_bytes: prefix.into(),
            state,
            original_len: Some(bytes.len() as u64),
            observed_len: bytes.len() as u64,
            preview,
        }
    }

    // A missing suffix might finish a credential. Never preview partial input.
    pub(crate) fn partial(
        kind: DiagnosticKind,
        prefix: &[u8],
        observed_len: u64,
        original_len: Option<u64>,
        state: PayloadState,
    ) -> Self {
        let retained = match state {
            PayloadState::Redacted | PayloadState::Unavailable => &[][..],
            _ => &prefix[..prefix.len().min(kind.limit())],
        };
        Self {
            body_bytes: retained.into(),
            state,
            original_len,
            observed_len,
            preview: SafeTextPreview::masked(original_len),
        }
    }

    pub(crate) fn is_truncated(&self) -> bool {
        self.state == PayloadState::Truncated || self.observed_len > self.body_bytes.len() as u64
    }

    pub(crate) fn is_body_complete(&self) -> bool {
        self.state == PayloadState::Complete
    }
}

// Use a fixed representation for types whose fields are all private evidence.
macro_rules! private_debug {
    ($($name:ty),+ $(,)?) => {$(
        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!(stringify!($name), "([REDACTED])"))
            }
        }
    )+};
}
pub(crate) use private_debug;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn optional_json_escapes_mask_only_when_a_secret_is_known() {
        for (secret, encoded) in [
            ("fixture&token", r"fixture\u0026token"),
            ("fixture<token", r"fixture\u003ctoken"),
            ("fixture>token", r"fixture\u003etoken"),
            ("fixtureatoken", r"fixture\u0061token"),
            ("fixture/token", r"fixture\/token"),
        ] {
            let source = format!(r#"{{"error":"{encoded}"}}"#);
            let keys = ["", secret];
            let payload =
                Payload::capture(DiagnosticKind::Response, source.as_bytes(), Some(&keys));
            assert_eq!(payload.body_bytes.as_ref(), source.as_bytes());
            assert_eq!(payload.preview.as_str(), REDACTED_MARKER);
            assert_eq!(redact_secrets(&source, &keys), REDACTED_MARKER);
            assert_eq!(SafeTextPreview::new(&source, &[""]).as_str(), source);
            assert_eq!(redact_secrets(&source, &[]), source);
        }
        let source = r#"{"error":"denied \"fixture&token\"\nretry"}"#;
        let expected = r#"{"error":"denied \"[REDACTED]\"\nretry"}"#;
        let keys = ["fixture&token"];
        assert_eq!(SafeTextPreview::new(source, &keys).as_str(), expected);
        assert_eq!(redact_secrets(source, &keys), expected);
    }

    #[test]
    fn overlapping_matches_merge_without_rescanning_markers() {
        assert_eq!(
            redact_secrets("abcdefabc", &["", "ab", "abc", "bcde", "def", "REDACTED"]),
            REDACTED_MARKER.repeat(2)
        );
        assert_eq!(
            redact_url_credentials("https://user:pw@proxy.invalid"),
            REDACTED_MARKER
        );
        assert_eq!(truncate_utf8_prefix("a\u{754c}", 3), ("a", true));
        assert_eq!(
            truncate_utf8_prefix("\u{754c}", usize::MAX),
            ("\u{754c}", false)
        );
        for c in [
            '\0', '\n', '\t', '\u{7f}', '\u{85}', '\u{202e}', '\u{2066}', '\u{200e}', '\u{200f}',
            '\u{61c}',
        ] {
            assert_eq!(
                escape_control_and_bidi(&c.to_string()),
                c.escape_unicode().to_string()
            );
        }
    }

    #[test]
    fn preview_masks_proxy_credentials_before_any_capture_limit() {
        let response =
            r#"{"userProxyAddress":"user:synthetic-pw@proxy.invalid:1080","key":"fixture-key"}"#;
        let url = format!("{}https://user:synthetic-pw@proxy.invalid", "x".repeat(487));
        assert_eq!(url.find('@'), Some(DEFAULT_SAFE_PREVIEW_BYTES));
        for (kind, source) in [
            (DiagnosticKind::Response, response),
            (DiagnosticKind::Process, url.as_str()),
            (DiagnosticKind::Version, url.as_str()),
        ] {
            let payload = Payload::capture(kind, source.as_bytes(), Some(&["fixture-key"]));
            let retained = source.len().min(kind.limit());
            assert_eq!(payload.body_bytes.as_ref(), &source.as_bytes()[..retained]);
            assert_eq!(payload.body_bytes.into_vec().capacity(), retained);
            assert_eq!(payload.observed_len, source.len() as u64);
            assert_eq!(payload.original_len, Some(payload.observed_len));
            assert_eq!(payload.preview.original_bytes, payload.original_len);
            assert_eq!(payload.preview.text, REDACTED_MARKER);
            assert_eq!(payload.preview.text.capacity(), REDACTED_MARKER.len());
            assert_eq!(payload.preview.captured_bytes, 0);
            assert!(payload.preview.is_truncated);
        }
    }

    #[test]
    fn preview_redacts_before_truncation_and_retains_exact_raw_prefix() {
        let source = format!("{}credential{}", "x".repeat(508), "z".repeat(70_000));
        let payload = Payload::capture(
            DiagnosticKind::Response,
            source.as_bytes(),
            Some(&["cred", "credential"]),
        );
        assert_eq!(payload.body_bytes.as_ref(), &source.as_bytes()[..4096]);
        assert_eq!(payload.body_bytes.into_vec().capacity(), 4096);
        assert_eq!(payload.preview.captured_bytes, 512);
        assert!(payload.preview.is_truncated && payload.preview.text.ends_with("[RED"));
        assert_eq!(payload.observed_len, source.len() as u64);
        assert!(!format!("{:?}", payload.preview).contains("xxxx"));
        assert_eq!(payload.state, PayloadState::Truncated);
        assert_eq!(
            Payload::capture(DiagnosticKind::Process, source.as_bytes(), None)
                .body_bytes
                .len(),
            65536
        );
        assert_eq!(
            Payload::capture(DiagnosticKind::Version, source.as_bytes(), None)
                .body_bytes
                .len(),
            256
        );
        let partial = Payload::partial(
            DiagnosticKind::Response,
            b"cred",
            4,
            None,
            PayloadState::Incomplete,
        );
        assert_eq!(partial.preview.text, REDACTED_MARKER);
        assert!(!partial.is_body_complete());
    }
}
