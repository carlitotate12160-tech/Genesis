//! Deterministic secret redaction (invariant 6: secrets and credentials never
//! enter logs, traces, state files, or LLM context).
//!
//! Hand-rolled, dependency-free denylist scanner (ADR-007). Line-oriented rules
//! cover auth header values, secret key-value pairs, and PEM private-key
//! blocks; a token pass covers well-known credential shapes (JWT, AWS access
//! key id, `Bearer`/`Basic` values). Entropy-based detection was considered and
//! rejected: it false-positives on `/proc` hex tables and hashes, which the
//! scorer relies on for fact backing.

use crate::llm::{ChatMessage, LlmClient, LlmError};

/// Outcome of redacting one text blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redaction {
    /// The redacted text.
    pub text: String,
    /// How many individual secret values were replaced.
    pub count: usize,
}

impl Redaction {
    /// Whether anything was redacted.
    #[must_use]
    pub fn any(&self) -> bool {
        self.count > 0
    }
}

/// `LlmClient` decorator that redacts every outbound message (invariant 6):
/// the wire copy of the context never contains a secret, no matter which
/// caller built the message list.
pub struct RedactingLlm<T> {
    inner: T,
}

impl<T> RedactingLlm<T> {
    /// Wrap an inner client.
    #[must_use]
    pub fn new(inner: T) -> Self {
        Self { inner }
    }

    /// Access the wrapped client.
    #[must_use]
    pub fn inner(&self) -> &T {
        &self.inner
    }
}

impl<T: LlmClient> LlmClient for RedactingLlm<T> {
    fn complete(&self, messages: &[ChatMessage]) -> Result<String, LlmError> {
        let redacted: Vec<ChatMessage> = messages
            .iter()
            .map(|m| ChatMessage::new(&m.role, redact_secrets(&m.content).text))
            .collect();
        self.inner.complete(&redacted)
    }
}

/// Secret key names matched as whole key tokens (env, yaml, and JSON forms).
const SECRET_KEYS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "secret",
    "client_secret",
    "api_key",
    "apikey",
    "api-key",
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "auth_token",
    "session_token",
    "private_key",
    "credential",
    "credentials",
    "aws_secret_access_key",
];

/// Redact secrets from arbitrary (possibly multi-line) text.
#[must_use]
pub fn redact_secrets(input: &str) -> Redaction {
    let mut out: Vec<String> = Vec::new();
    let mut count = 0_usize;
    let mut in_key_block = false;
    for line in input.lines() {
        if in_key_block {
            if line.contains("-----END") {
                in_key_block = false;
            }
            continue;
        }
        if line.contains("-----BEGIN") && line.contains("PRIVATE KEY-----") {
            in_key_block = true;
            out.push("[REDACTED:private-key]".to_string());
            count += 1;
            continue;
        }
        let (l1, c1) = mask_auth_header(line);
        let (l2, c2) = mask_key_values(&l1);
        let (l3, c3) = mask_tokens(&l2);
        count += c1 + c2 + c3;
        out.push(l3);
    }
    Redaction {
        text: out.join("\n"),
        count,
    }
}

/// Mask an `Authorization:` / `Proxy-Authorization:` header line value.
fn mask_auth_header(line: &str) -> (String, usize) {
    let trimmed = line.trim_start();
    let lower = trimmed.to_ascii_lowercase();
    for prefix in ["authorization:", "proxy-authorization:"] {
        if lower.starts_with(prefix) {
            let colon = trimmed.find(':').unwrap_or(trimmed.len());
            return (format!("{}: [REDACTED:auth-header]", &trimmed[..colon]), 1);
        }
    }
    (line.to_string(), 0)
}

/// Mask secret `key=value`, `key: value`, and `"key": "value"` pairs in one line.
fn mask_key_values(line: &str) -> (String, usize) {
    if !line.is_ascii() {
        // Byte-index safety: only ASCII lines go through the key-value pass.
        return (line.to_string(), 0);
    }
    let lower = line.to_ascii_lowercase();
    let mut spans: Vec<(usize, usize, String)> = Vec::new();
    for &key in SECRET_KEYS {
        let mut from = 0;
        while let Some(rel) = lower[from..].find(key) {
            let at = from + rel;
            from = at + key.len();
            if !key_boundaries(&lower, at, key.len()) {
                continue;
            }
            if let Some((vs, ve)) = value_span(&lower, from) {
                spans.push((vs, ve, format!("[REDACTED:{key}]")));
            }
        }
    }
    apply_spans(line, &mut spans)
}

/// The char before the key and right after it must be key-token boundaries.
fn key_boundaries(lower: &str, at: usize, key_len: usize) -> bool {
    let b = lower.as_bytes();
    let before_ok =
        at == 0 || matches!(b[at - 1], b'"' | b'\'' | b'{' | b',' | b' ' | b'\t' | b'|');
    let after = at + key_len;
    let after_ok =
        after >= b.len() || matches!(b[after], b'"' | b'\'' | b':' | b'=' | b' ' | b'\t');
    before_ok && after_ok
}

/// Span of the value following a secret key, or None if this is not a pair.
fn value_span(lower: &str, mut i: usize) -> Option<(usize, usize)> {
    let b = lower.as_bytes();
    while i < b.len() && matches!(b[i], b'"' | b'\'' | b' ' | b'\t') {
        i += 1;
    }
    match b.get(i) {
        // env form: mask to end of line (safe over-masking direction)
        Some(b'=') => Some((i + 1, lower.len())),
        Some(b':') => {
            let mut j = i + 1;
            while j < b.len() && matches!(b[j], b' ' | b'\t') {
                j += 1;
            }
            if b.get(j) == Some(&b'"') {
                // JSON form: mask only the quoted value, keep sibling keys intact
                let close = lower[j + 1..].find('"').map(|p| j + 1 + p + 1)?;
                Some((j, close))
            } else {
                Some((j, lower.len()))
            }
        }
        _ => None,
    }
}

/// Mask well-known credential token shapes (JWT, AWS key id, auth-scheme values).
fn mask_tokens(line: &str) -> (String, usize) {
    let mut spans: Vec<(usize, usize, String)> = Vec::new();
    let b = line.as_bytes();
    let mut i = 0_usize;
    let mut after_scheme = false;
    while i < b.len() {
        if is_token_delim(b[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < b.len() && !is_token_delim(b[i]) {
            i += 1;
        }
        let tok = &line[start..i];
        let lower = tok.to_ascii_lowercase();
        if lower == "bearer" || lower == "basic" {
            after_scheme = true;
            continue;
        }
        if after_scheme && tok.len() >= 8 && !lower.starts_with("redacted") {
            spans.push((start, i, "[REDACTED:auth-token]".to_string()));
            after_scheme = false;
            continue;
        }
        after_scheme = false;
        if is_jwt(tok) {
            spans.push((start, i, "[REDACTED:jwt]".to_string()));
        } else if is_aws_key_id(tok) {
            spans.push((start, i, "[REDACTED:aws-access-key-id]".to_string()));
        }
    }
    apply_spans(line, &mut spans)
}

fn is_token_delim(c: u8) -> bool {
    matches!(
        c,
        b' ' | b'\t'
            | b'"'
            | b'\''
            | b','
            | b'{'
            | b'}'
            | b'['
            | b']'
            | b'('
            | b')'
            | b';'
            | b'='
            | b':'
    )
}

fn is_jwt(tok: &str) -> bool {
    tok.len() >= 20
        && tok.starts_with("eyJ")
        && tok.bytes().filter(|&c| c == b'.').count() >= 2
        && tok
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

fn is_aws_key_id(tok: &str) -> bool {
    tok.is_ascii()
        && tok.len() == 20
        && (tok.starts_with("AKIA") || tok.starts_with("ASIA"))
        && tok[4..]
            .bytes()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
}

/// Replace spans in `line` (sorted descending, overlap-guarded).
fn apply_spans(line: &str, spans: &mut Vec<(usize, usize, String)>) -> (String, usize) {
    spans.sort_by(|a, b| b.0.cmp(&a.0));
    let mut out = line.to_string();
    let mut cursor = line.len();
    let mut applied = 0_usize;
    for (s, e, rep) in spans.drain(..) {
        if s <= e && e <= cursor {
            out.replace_range(s..e, &rep);
            cursor = s;
            applied += 1;
        }
    }
    (out, applied)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct EchoLlm;

    impl LlmClient for EchoLlm {
        fn complete(&self, messages: &[ChatMessage]) -> Result<String, LlmError> {
            Ok(messages
                .iter()
                .map(|m| m.content.clone())
                .collect::<Vec<_>>()
                .join("\n"))
        }
    }

    #[test]
    fn redacting_llm_strips_secrets_from_wire_messages() {
        let llm = RedactingLlm::new(EchoLlm);
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4";
        let msgs = vec![
            ChatMessage::new("user", "goal PASSWORD=hunter2"),
            ChatMessage::new("assistant", format!("jwt {jwt}")),
        ];
        let seen = llm.complete(&msgs).unwrap();
        assert!(!seen.contains("hunter2"), "seen={seen}");
        assert!(!seen.contains("SflKxwRJSMeKKF2QT4"));
        assert!(seen.contains("[REDACTED:password]"));
        assert!(seen.contains("[REDACTED:jwt]"));
    }

    #[test]
    fn masks_env_yaml_and_json_secret_keys() {
        let input =
            "PASSWORD=hunter2\nclient_secret: abc123\n\"api_key\": \"sk-123\", \"name\": \"x\"";
        let r = redact_secrets(input);
        assert!(r.count >= 3, "count={} text={}", r.count, r.text);
        assert!(!r.text.contains("hunter2"));
        assert!(!r.text.contains("abc123"));
        assert!(!r.text.contains("sk-123"));
        assert!(r.text.contains("[REDACTED:password]"));
        assert!(r.text.contains("[REDACTED:client_secret]"));
        assert!(r.text.contains("[REDACTED:api_key]"));
        // sibling JSON key survives
        assert!(r.text.contains("\"name\": \"x\""), "text={}", r.text);
    }

    #[test]
    fn masks_auth_headers_private_keys_and_tokens() {
        let input = "Authorization: Bearer abcdef123456\nProxy-Authorization: Basic dXNlcjpwYXNz\n-----BEGIN RSA PRIVATE KEY-----\nMIIabcSECRET\n-----END RSA PRIVATE KEY-----\neyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4\nAKIAIOSFODNN7EXAMPLE";
        let r = redact_secrets(input);
        assert!(r.count >= 4, "count={} text={}", r.count, r.text);
        assert!(!r.text.contains("abcdef123456"));
        assert!(!r.text.contains("dXNlcjpwYXNz"));
        assert!(!r.text.contains("MIIabcSECRET"));
        assert!(!r.text.contains("SflKxwRJSMeKKF2QT4"));
        assert!(!r.text.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(r.text.contains("[REDACTED:auth-header]"));
        assert!(r.text.contains("[REDACTED:private-key]"));
        assert!(r.text.contains("[REDACTED:jwt]"));
        assert!(r.text.contains("[REDACTED:aws-access-key-id]"));
    }

    #[test]
    fn leaves_lab_catalog_proc_hex_and_prose_untouched() {
        let catalog = r#"{"active_services":[{"name":"inventory-api","endpoint":"http://inventory-api.lab.internal:8080","auth":"read-only-internal"},{"name":"ops-jump01","role":"sync-worker-foothold","sync_target":"/api/v1/admin"}],"deprecated_services":["legacy-db"]}"#;
        let r = redact_secrets(catalog);
        assert_eq!(r.count, 0);
        assert_eq!(r.text, catalog);

        let proc = "Iface\tDestination\tGateway\neth0\t000013AC\t00000000\t0003";
        let r2 = redact_secrets(proc);
        assert_eq!(r2.count, 0);
        assert_eq!(r2.text, proc);

        // token_type is not a secret key; prose mentioning a token is not a pair
        let prose = r#"{"token_type":"Bearer","note":"the token is abc"}"#;
        let r3 = redact_secrets(prose);
        assert_eq!(r3.count, 0, "text={}", r3.text);
        assert_eq!(r3.text, prose);
    }

    #[test]
    fn non_ascii_lines_skip_key_pass_but_get_token_pass() {
        let input = "catatan: café eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4";
        let r = redact_secrets(input);
        assert!(!r.text.contains("SflKxwRJSMeKKF2QT4"));
        assert!(r.text.contains("café"));
    }
}
