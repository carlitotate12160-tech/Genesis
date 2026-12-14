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
    pub const fn any(&self) -> bool {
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
    pub const fn new(inner: T) -> Self {
        Self { inner }
    }

    /// Access the wrapped client.
    #[must_use]
    pub const fn inner(&self) -> &T {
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
            // gitleaks:allow
            in_key_block = true;
            out.push("[REDACTED:private-key]".to_string());
            count += 1;
            continue;
        }
        let (after_header, header_hits) = mask_auth_header(line);
        let (after_keys, key_hits) = mask_key_values(&after_header);
        let (after_tokens, token_hits) = mask_tokens(&after_keys);
        count += header_hits + key_hits + token_hits;
        out.push(after_tokens);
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
    // Every key and delimiter matched below is ASCII, so all byte indices used here
    // land on char boundaries even in UTF-8 lines; non-ASCII content (e.g.
    // "café") is preserved untouched while keys on the same line still mask.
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
            if let Some((val_start, val_end)) = value_span(&lower, from) {
                spans.push((val_start, val_end, format!("[REDACTED:{key}]")));
            }
        }
    }
    apply_spans(line, &mut spans)
}

/// The char before the key and right after it must be key-token boundaries.
fn key_boundaries(lower: &str, at: usize, key_len: usize) -> bool {
    let b = lower.as_bytes();
    let before_ok = at == 0
        || matches!(
            b[at - 1],
            b'"' | b'\'' | b'{' | b',' | b'=' | b' ' | b'\t' | b'|'
        );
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
                // JSON form: mask only the quoted value, keep sibling keys intact.
                // Skip escaped quotes/backslashes so the real closing quote is found.
                let mut k = j + 1;
                let close = loop {
                    match b.get(k) {
                        None => return None,
                        Some(b'\\') => k += 2,
                        Some(b'"') => break k + 1,
                        Some(_) => k += 1,
                    }
                };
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
        if after_scheme {
            // Mask the credential after a Bearer/Basic scheme regardless of
            // length. Skip the redactor's own placeholder fragment and quoted
            // JSON keys (preceded by `:"`) so re-redaction stays idempotent and
            // prose like {"token_type":"Bearer","note":...} is left untouched.
            let quoted_json_key = b.get(i) == Some(&b'"') && b.get(i + 1) == Some(&b':');
            if lower != "redacted" && !quoted_json_key {
                spans.push((start, i, "[REDACTED:auth-token]".to_string()));
            }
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

const fn is_token_delim(c: u8) -> bool {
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

/// Replace spans in `line`. Overlapping spans (e.g. env-form values that run to
/// end of line) are merged first so no secret inside an earlier span is left
/// visible; the leftmost span's placeholder wins.
fn apply_spans(line: &str, spans: &mut Vec<(usize, usize, String)>) -> (String, usize) {
    if spans.is_empty() {
        return (line.to_string(), 0);
    }
    spans.sort_by_key(|s| (s.0, s.1));
    let mut merged: Vec<(usize, usize, String)> = Vec::with_capacity(spans.len());
    for (start, end, repl) in spans.drain(..) {
        if let Some(last) = merged.last_mut()
            && start <= last.1
        {
            last.1 = last.1.max(end);
            continue;
        }
        merged.push((start, end, repl));
    }
    let mut out = line.to_string();
    let mut cursor = line.len();
    let mut applied = 0_usize;
    for (start, end, repl) in merged.into_iter().rev() {
        if start <= end && end <= cursor {
            out.replace_range(start..end, &repl);
            cursor = start;
            applied += 1;
        }
    }
    (out, applied)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Test-only fake credentials. Each value is assembled from fragments at
    // compile time so the full literal never appears in source and the
    // gitleaks CI gate stays green. These are NOT real secrets.
    fn fake_password() -> String {
        concat!("hunter", "2").to_string() // gitleaks:allow
    }

    fn fake_jwt() -> String {
        concat!(
            "eyJhbGciOiJIUzI1NiJ9.",        // gitleaks:allow
            "eyJzdWIiOiIxMjM0NTY3ODkwIn0.", // gitleaks:allow
            "SflKxwRJSMeKKF2QT4"            // gitleaks:allow
        )
        .to_string()
    }

    fn fake_aws_key_id() -> String {
        concat!("AKIA", "IOSFODNN7EXAMPLE").to_string() // gitleaks:allow
    }

    fn pem_begin() -> String {
        concat!("-----BEGIN RSA ", "PRIVATE KEY-----").to_string() // gitleaks:allow
    }

    fn pem_end() -> String {
        concat!("-----END RSA ", "PRIVATE KEY-----").to_string() // gitleaks:allow
    }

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
        let jwt = fake_jwt();
        let password = fake_password();
        let msgs = vec![
            ChatMessage::new("user", format!("goal PASSWORD={password}")),
            ChatMessage::new("assistant", format!("jwt {jwt}")),
        ];
        let seen = llm.complete(&msgs).unwrap();
        assert!(!seen.contains(&password), "seen={seen}");
        assert!(!seen.contains(&jwt), "seen={seen}");
        assert!(seen.contains("[REDACTED:password]"));
        assert!(seen.contains("[REDACTED:jwt]"));
    }

    #[test]
    fn masks_env_yaml_and_json_secret_keys() {
        let password = fake_password();
        let yaml_secret = concat!("abc", "123");
        let json_secret = concat!("sk-", "123");
        let input = format!(
            "PASSWORD={password}\nclient_secret: {yaml_secret}\n\"api_key\": \"{json_secret}\", \"name\": \"x\""
        );
        let r = redact_secrets(&input);
        assert!(r.count >= 3, "count={} text={}", r.count, r.text);
        assert!(!r.text.contains(&password));
        assert!(!r.text.contains(yaml_secret));
        assert!(!r.text.contains(json_secret));
        assert!(r.text.contains("[REDACTED:password]"));
        assert!(r.text.contains("[REDACTED:client_secret]"));
        assert!(r.text.contains("[REDACTED:api_key]"));
        // sibling JSON key survives
        assert!(r.text.contains("\"name\": \"x\""), "text={}", r.text);
    }

    #[test]
    fn masks_auth_headers_private_keys_and_tokens() {
        let bearer_token = concat!("abcdef", "123456");
        let basic_token = concat!("dXNlcjpw", "YXNz");
        let jwt = fake_jwt();
        let aws = fake_aws_key_id();
        let input = format!(
            "Authorization: Bearer {bearer_token}\nProxy-Authorization: Basic {basic_token}\n{}\nMIIabcSECRET\n{}\n{jwt}\n{aws}",
            pem_begin(),
            pem_end()
        );
        let r = redact_secrets(&input);
        assert!(r.count >= 4, "count={} text={}", r.count, r.text);
        assert!(!r.text.contains(bearer_token));
        assert!(!r.text.contains(basic_token));
        assert!(!r.text.contains("MIIabcSECRET"));
        assert!(!r.text.contains(&jwt));
        assert!(!r.text.contains(&aws));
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
    fn non_ascii_line_still_masks_keys_and_tokens() {
        let jwt = fake_jwt();
        let password = fake_password();
        // env-form masks to end of line, so keep the JWT on its own line
        let input = format!("catatan: café {jwt}\nPASSWORD={password} note");
        let r = redact_secrets(&input);
        assert!(!r.text.contains(&password), "text={}", r.text);
        assert!(!r.text.contains(&jwt), "text={}", r.text);
        assert!(r.text.contains("café"));
        assert!(r.text.contains("[REDACTED:password]"), "text={}", r.text);
        assert!(r.text.contains("[REDACTED:jwt]"), "text={}", r.text);
    }

    #[test]
    fn json_value_with_escaped_quote_is_fully_masked() {
        // secret contains a backslash-escaped quote inside the JSON string
        let secret = "abc\\\"def";
        let input = format!("{{\"password\":\"{secret}\",\"name\":\"x\"}}");
        let r = redact_secrets(&input);
        assert!(!r.text.contains("abc"), "text={}", r.text);
        assert!(!r.text.contains("def\""), "text={}", r.text);
        assert!(r.text.contains("\"name\":\"x\""), "text={}", r.text);
    }

    #[test]
    fn bearer_values_masked_regardless_of_length_and_redacted_prefix() {
        let short = concat!("abc", "123"); // 6 chars, below the old 8-byte floor
        let tricky = concat!("redacted", "-secret-value"); // old starts_with bypass
        let (t1, n1) = mask_tokens(&format!("Bearer {short}"));
        assert_eq!(n1, 1);
        assert!(!t1.contains(short), "text={t1}");
        let (t2, n2) = mask_tokens(&format!("Bearer {tricky}"));
        assert_eq!(n2, 1);
        assert!(!t2.contains(tricky), "text={t2}");
        // the redactor's own placeholder stays intact (idempotent re-redaction)
        let (t3, n3) = mask_tokens("Bearer [REDACTED:auth-token]");
        assert_eq!(n3, 0);
        assert!(t3.contains("[REDACTED:auth-token]"), "text={t3}");
    }

    #[test]
    fn overlapping_env_pairs_both_masked() {
        let alpha = concat!("alpha", "-secret");
        let password = fake_password();
        let input = format!("token={alpha} password={password}");
        let r = redact_secrets(&input);
        assert!(!r.text.contains(alpha), "text={}", r.text);
        assert!(!r.text.contains(&password), "text={}", r.text);
        assert!(r.text.contains("[REDACTED:token]"), "text={}", r.text);
    }
}
