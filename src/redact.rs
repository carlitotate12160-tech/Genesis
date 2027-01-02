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
    /// How many individual secret or target-label values were replaced.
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

const TARGET_PLACEHOLDER: &str = "[REDACTED:target]";

const FIXED_PLACEHOLDERS: &[&str] = &[
    "[REDACTED:private-key]",
    "[REDACTED:auth-header]",
    "[REDACTED:cookie]",
    "[REDACTED:auth-token]",
    "[REDACTED:jwt]",
    "[REDACTED:aws-access-key-id]",
    TARGET_PLACEHOLDER,
];

/// Redact scope-declared target labels (case-insensitive literal substrings,
/// longest-first, skipping empty terms) from arbitrary text (ADR-021).
#[must_use]
pub fn redact_terms(terms: &[String], input: &str) -> Redaction {
    let mut active: Vec<String> = terms
        .iter()
        .filter(|t| !t.is_empty())
        .map(|t| t.to_ascii_lowercase())
        .collect();
    if active.is_empty() || input.is_empty() {
        return Redaction {
            text: input.to_string(),
            count: 0,
        };
    }
    // Longest-first ensures compound hostnames/labels match as a unit before
    // any shorter shared prefix or substring.
    active.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    active.dedup();

    // `to_ascii_lowercase` preserves UTF-8 byte offsets 1:1 with `input`.
    let lower = input.to_ascii_lowercase();
    let protected = protected_placeholder_spans(input);
    let mut spans: Vec<(usize, usize, String)> = Vec::new();
    for term in &active {
        let mut from = 0;
        while let Some(rel) = lower[from..].find(term.as_str()) {
            let at = from + rel;
            let end = at + term.len();
            // `protected` is sorted and disjoint, so `partition_point` checks
            // overlap in O(log P) instead of O(P).
            let idx = protected.partition_point(|&(_, pe)| pe <= at);
            if let Some(&(ps, pe)) = protected.get(idx)
                && ps < end
            {
                // Resume right after the protected span so a match straddling
                // its closing `]` cannot skip an adjacent real occurrence.
                from = pe;
                continue;
            }
            from = end;
            spans.push((at, end, TARGET_PLACEHOLDER.to_string()));
        }
    }
    let (text, count) = apply_spans(input, &mut spans);
    Redaction { text, count }
}

/// Redact both secrets and scope-declared target labels (ADR-007 + ADR-021):
/// runs [`redact_secrets`] first, then [`redact_terms`] on the result.
#[must_use]
pub fn redact_with_terms(terms: &[String], input: &str) -> Redaction {
    let secrets = redact_secrets(input);
    let mut combined = redact_terms(terms, &secrets.text);
    combined.count += secrets.count;
    combined
}

fn protected_placeholder_spans(input: &str) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let mut search = 0;
    while let Some(rel) = input[search..].find("[REDACTED:") {
        let start = search + rel;
        if let Some(len) = match_known_placeholder(&input[start..]) {
            let end = start + len;
            spans.push((start, end));
            search = end;
        } else {
            search = start + "[REDACTED:".len();
        }
    }
    spans
}

fn match_known_placeholder(rest: &str) -> Option<usize> {
    for &p in FIXED_PLACEHOLDERS {
        if rest.starts_with(p) {
            return Some(p.len());
        }
    }
    let after = rest.strip_prefix("[REDACTED:")?;
    for &key in SECRET_KEYS {
        if after.strip_prefix(key).is_some_and(|t| t.starts_with(']')) {
            return Some("[REDACTED:".len() + key.len() + 1);
        }
    }
    None
}

/// Masked HTTP auth/session headers: `(lowercase_prefix_with_colon, placeholder)`.
const MASKED_HEADERS: &[(&str, &str)] = &[
    ("authorization:", "[REDACTED:auth-header]"),
    ("proxy-authorization:", "[REDACTED:auth-header]"),
    ("x-api-key:", "[REDACTED:auth-header]"),
    ("x-auth-token:", "[REDACTED:auth-header]"),
    ("x-session-token:", "[REDACTED:auth-header]"),
    ("x-access-token:", "[REDACTED:auth-header]"),
    ("x-csrf-token:", "[REDACTED:auth-header]"),
    ("cookie:", "[REDACTED:cookie]"),
    ("set-cookie:", "[REDACTED:cookie]"),
    ("set-cookie2:", "[REDACTED:cookie]"),
];

/// Structured-effect field prefixes that may immediately precede a compacted header.
const HEADER_FIELD_PREFIXES: &[&str] = &["headers=", "body=", "stdout=", "stderr=", "out="];

/// Mask auth, cookie, and session-token HTTP header values at line start and
/// after single-line effect boundaries (`\n`, `\r\n`, `headers=`, `body=`,
/// `stdout=`, `stderr=`, `out=`).
///
/// Standalone raw headers at column 0 mask through end-of-line so a hostile
/// server cannot cut off redaction with literal `\n` or ` body=` inside a raw
/// header value. Compacted headers (`candidate > 0`) stop before the next
/// case-sensitive literal `\r\n` / `\n` separator, or before the structured
/// ` body=` / ` stderr=` field delimiter on actual effect lines. Stays
/// idempotent (`0` new hits) when the value is already the redaction placeholder.
fn mask_auth_header(line: &str) -> (String, usize) {
    // Every header name and boundary delimiter matched below is pure ASCII, and
    // `to_ascii_lowercase` preserves UTF-8 byte offsets 1:1, so all slice
    // indices land on valid UTF-8 char boundaries even on non-ASCII lines.
    let lower = line.to_ascii_lowercase();
    let mut spans: Vec<(usize, usize, String)> = Vec::new();
    let mut cursor = BoundaryCursor::new(line);

    let mut pos = try_mask_header_at(line, &lower, 0, &mut spans).unwrap_or(0);
    while pos < line.len() {
        let Some(candidate) = cursor.next_after(line, pos) else {
            break;
        };
        pos = try_mask_header_at(line, &lower, candidate, &mut spans).unwrap_or(candidate);
    }

    apply_spans(line, &mut spans)
}

/// If a masked header begins at `candidate` (after optional Unicode whitespace),
/// record its value span (unless already redacted) and return `Some(val_end)`.
fn try_mask_header_at(
    line: &str,
    lower: &str,
    candidate: usize,
    spans: &mut Vec<(usize, usize, String)>,
) -> Option<usize> {
    let header_start = skip_leading_whitespace(line, candidate);
    let (prefix_len, placeholder) = match_header_prefix(&lower[header_start..])?;
    let val_start = header_start + prefix_len;
    if candidate > 0
        && let Some(end) = already_redacted_end(line, val_start, placeholder)
    {
        return Some(end);
    }
    let val_end = if candidate == 0 {
        line.len()
    } else {
        compacted_header_value_end(line, header_start, val_start)
    };
    if line[val_start..val_end].trim() != placeholder {
        spans.push((val_start, val_end, format!(" {placeholder}")));
    }
    Some(val_end)
}

/// Recognize an already-redacted placeholder immediately followed by a valid
/// compacted boundary (`\r\n`, `\n`, EOF, or ` body=`/` stderr=` on matching
/// effect lines) so re-redaction is idempotent and can never swallow a trailing
/// `body=`/`stderr=` even when earlier content mentioned those tokens.
fn already_redacted_end(line: &str, val_start: usize, placeholder: &str) -> Option<usize> {
    let p_start = skip_leading_whitespace(line, val_start);
    let after_p = line.get(p_start..)?.strip_prefix(placeholder)?;
    let p_end = p_start + placeholder.len();
    let after_ws = skip_leading_whitespace(line, p_end);
    let tail = line.get(after_ws..)?;
    if tail.is_empty() || tail.starts_with("\\r\\n") || tail.starts_with("\\n") {
        Some(after_ws)
    } else if (is_connect_effect_line(line) && is_unshadowed_connect_body_delim(after_p))
        || (is_exec_effect_line(line) && is_unshadowed_exec_stderr_delim(after_p))
    {
        Some(p_end)
    } else {
        None
    }
}

fn is_unshadowed_connect_body_delim(after_p: &str) -> bool {
    let Some(after_delim) = after_p.strip_prefix(" body=") else {
        return false;
    };
    !after_delim
        .find("\\n")
        .is_some_and(|nl| tail_has_header_before_body(&after_delim[nl + 2..]))
}

fn is_unshadowed_exec_stderr_delim(after_p: &str) -> bool {
    let Some(after_delim) = after_p.strip_prefix(" stderr=") else {
        return false;
    };
    !after_delim
        .find("\\n")
        .is_some_and(|nl| after_delim[nl..].contains(" stderr="))
}

/// True when `after_nl` (the text immediately following a literal `\n`) starts
/// with HTTP header lines (`Header-Name: value`) before a later ` body=`
/// delimiter, distinguishing a spoofed header value (`body=LEAK\nServer: x body=real`)
/// from a multi-line response body (`body=first\nnext body=tail`).
fn tail_has_header_before_body(after_nl: &str) -> bool {
    let Some(body_pos) = after_nl.rfind(" body=") else {
        return false;
    };
    let between = &after_nl[..body_pos];
    if between.is_empty() {
        return false;
    }
    between
        .split("\\n")
        .map(|seg| seg.strip_suffix("\\r").unwrap_or(seg))
        .all(looks_like_http_header_line)
}

fn looks_like_http_header_line(seg: &str) -> bool {
    let Some((name, _)) = seg.split_once(':') else {
        return false;
    };
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Advance past any leading Unicode whitespace (matching `str::trim_start()`),
/// always returning a valid UTF-8 byte offset in `s`.
fn skip_leading_whitespace(s: &str, start: usize) -> usize {
    let Some(rest) = s.get(start..) else {
        return s.len();
    };
    s.len() - rest.trim_start().len()
}

fn match_header_prefix(lower_rest: &str) -> Option<(usize, &'static str)> {
    for &(prefix, placeholder) in MASKED_HEADERS {
        if lower_rest.starts_with(prefix) {
            return Some((prefix.len(), placeholder));
        }
    }
    None
}

/// Incremental O(N) cursor over start-of-header boundaries (`\n` and
/// structured-effect field prefixes) within a single physical line. Each
/// position advances monotonically and never re-scans once exhausted (`None`).
struct BoundaryCursor {
    nl: Option<usize>,
    fields: [Option<usize>; HEADER_FIELD_PREFIXES.len()],
}

impl BoundaryCursor {
    fn new(line: &str) -> Self {
        let nl = line.find("\\n").map(|rel| rel + 2);
        let mut fields = [None; HEADER_FIELD_PREFIXES.len()];
        for (slot, &field) in fields.iter_mut().zip(HEADER_FIELD_PREFIXES) {
            *slot = find_field_prefix_end(line, 0, field);
        }
        Self { nl, fields }
    }

    fn next_after(&mut self, line: &str, pos: usize) -> Option<usize> {
        if let Some(v) = self.nl
            && v <= pos
        {
            self.nl = line
                .get(pos..)
                .and_then(|rest| rest.find("\\n"))
                .map(|rel| pos + rel + 2);
        }
        let mut best = self.nl;
        for (slot, &field) in self.fields.iter_mut().zip(HEADER_FIELD_PREFIXES) {
            if let Some(v) = *slot
                && v <= pos
            {
                *slot = find_field_prefix_end(line, pos, field);
            }
            if let Some(v) = *slot {
                best = Some(best.map_or(v, |cur| cur.min(v)));
            }
        }
        best
    }
}

/// Locate the first case-sensitive occurrence of `field` at or after `from`
/// that begins at line start or immediately after horizontal whitespace,
/// returning the index right after `field`.
fn find_field_prefix_end(line: &str, from: usize, field: &str) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut search = from;
    while let Some(rel) = line.get(search..)?.find(field) {
        let at = search + rel;
        if at == 0 || matches!(bytes[at - 1], b' ' | b'\t') {
            return Some(at + field.len());
        }
        search = at + 1;
    }
    None
}

fn is_connect_effect_line(line: &str) -> bool {
    line.starts_with("connect origin=")
        || (line.starts_with("connect_bounded ") && line.contains(" connect origin="))
}

fn is_exec_effect_line(line: &str) -> bool {
    line.starts_with("exit=") || (line.starts_with("cmd='") && line.contains("' exit="))
}

/// Exclusive end of a compacted header value starting at `val_start`: stops
/// before the next case-sensitive literal `\r\n` or `\n`, or before the
/// structured ` body=` / ` stderr=` field delimiter when `line` is an actual
/// effect line and the delimiter is not injected before a later header line.
fn compacted_header_value_end(line: &str, header_start: usize, val_start: usize) -> usize {
    let rest = &line[val_start..];
    let mut nl_end = line.len();
    if let Some(rel) = rest.find("\\r\\n") {
        nl_end = nl_end.min(val_start + rel);
    }
    if let Some(rel) = rest.find("\\n") {
        nl_end = nl_end.min(val_start + rel);
    }

    let before = &line[..header_start];
    if is_connect_effect_line(line)
        && in_effect_field(before, "headers=", " body=")
        && let Some(delim) = closing_effect_delim_end(line, val_start, nl_end, " body=", true)
    {
        return delim;
    }
    if is_exec_effect_line(line)
        && in_effect_field(before, "stdout=", " stderr=")
        && let Some(delim) = closing_effect_delim_end(line, val_start, nl_end, " stderr=", false)
    {
        return delim;
    }
    nl_end
}

/// Return the closing field delimiter offset when it precedes `nl_end` AND no
/// later closing delimiter shadows it after `nl_end`. Uses `rfind` within
/// `val_start..nl_end` so delimiter text inside a quoted credential value
/// (e.g. `Authorization: Digest realm=" body=x", response="secret" body=ok`)
/// never cuts redaction short before the real closing field delimiter.
fn closing_effect_delim_end(
    line: &str,
    val_start: usize,
    nl_end: usize,
    closing_delim: &str,
    connect_header_check: bool,
) -> Option<usize> {
    let rel = line[val_start..nl_end].rfind(closing_delim)?;
    if nl_end < line.len() {
        let after_nl = &line[nl_end..];
        let shadowed = if connect_header_check {
            after_nl
                .find("\\n")
                .is_some_and(|off| tail_has_header_before_body(&after_nl[off + 2..]))
        } else {
            after_nl.contains(closing_delim)
        };
        if shadowed {
            return None;
        }
    }
    Some(val_start + rel)
}

fn in_effect_field(before: &str, field_prefix: &str, closing_delim: &str) -> bool {
    find_field_prefix_end(before, 0, field_prefix)
        .is_some_and(|after_prefix| !before[after_prefix..].contains(closing_delim))
}

/// Value span kind following a secret key.
enum ValueSpan {
    /// JSON double-quoted string `"..."` (indices include outer quotes).
    JsonQuoted(usize, usize),
    /// Unquoted env (`=`) or YAML (`:`) value running to end of line.
    Unquoted(usize, usize),
}

/// Mask secret `key=value`, `key: value`, and `"key": "value"` pairs in one line.
///
/// Preserves JSON quotes so first-pass redaction keeps valid JSON and sibling
/// keys intact (`{"password":"[REDACTED:password]","count":0}`), and recognizes
/// exact case-sensitive `[REDACTED:<key>]` placeholders in valid context so
/// re-redaction is idempotent (`0` hits) while wrong-case, wrong-label, or
/// residual-text bypass attempts are fully redacted (ADR-030, B6).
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
            let Some(val_span) = value_span(&lower, from) else {
                continue;
            };
            let placeholder = format!("[REDACTED:{key}]");
            match val_span {
                ValueSpan::JsonQuoted(val_start, val_end) => {
                    // Exact case-sensitive inner match inside quotes -> intact (0 hits).
                    if line.get(val_start + 1..val_end - 1) == Some(placeholder.as_str()) {
                        continue;
                    }
                    spans.push((val_start, val_end, format!("\"{placeholder}\"")));
                }
                ValueSpan::Unquoted(val_start, val_end) => {
                    if unquoted_key_value_is_intact(line, val_start, val_end, &placeholder) {
                        continue;
                    }
                    spans.push((val_start, val_end, placeholder));
                }
            }
        }
    }
    apply_spans(line, &mut spans)
}

fn unquoted_key_value_is_intact(
    line: &str,
    val_start: usize,
    val_end: usize,
    placeholder: &str,
) -> bool {
    if line
        .get(val_start..val_end)
        .is_some_and(|v| v.trim() == placeholder)
    {
        return true;
    }
    (is_exec_effect_line(line) || is_connect_effect_line(line))
        && already_redacted_end(line, val_start, placeholder).is_some()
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
fn value_span(lower: &str, mut i: usize) -> Option<ValueSpan> {
    let b = lower.as_bytes();
    while i < b.len() && matches!(b[i], b'"' | b'\'' | b' ' | b'\t') {
        i += 1;
    }
    match b.get(i) {
        // env form: mask to end of line (safe over-masking direction)
        Some(b'=') => Some(ValueSpan::Unquoted(i + 1, lower.len())),
        Some(b':') => {
            let mut j = i + 1;
            while j < b.len() && matches!(b[j], b' ' | b'\t') {
                j += 1;
            }
            if b.get(j) == Some(&b'"') {
                // JSON form: mask only the quoted value (keeping quotes), keep sibling keys intact.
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
                Some(ValueSpan::JsonQuoted(j, close))
            } else {
                Some(ValueSpan::Unquoted(j, lower.len()))
            }
        }
        _ => None,
    }
}

/// Mask well-known credential token shapes (JWT, AWS key id, auth-scheme values).
fn mask_tokens(line: &str) -> (String, usize) {
    const AUTH_TOKEN_PLACEHOLDER: &str = "[REDACTED:auth-token]";
    let mut spans: Vec<(usize, usize, String)> = Vec::new();
    let b = line.as_bytes();
    let mut i = 0_usize;
    let mut after_scheme = false;
    while i < b.len() {
        if after_scheme {
            let mut ws = i;
            while ws < b.len() && matches!(b[ws], b' ' | b'\t') {
                ws += 1;
            }
            if let Some(rest) = line.get(ws..)
                && rest.starts_with(AUTH_TOKEN_PLACEHOLDER)
            {
                let p_end = ws + AUTH_TOKEN_PLACEHOLDER.len();
                if p_end == b.len() || is_token_delim(b[p_end]) {
                    i = p_end;
                    after_scheme = false;
                    continue;
                }
                let mut end = p_end;
                while end < b.len()
                    && !matches!(
                        b[end],
                        b' ' | b'\t' | b'"' | b'\'' | b',' | b'}' | b')' | b';'
                    )
                {
                    end += 1;
                }
                spans.push((ws, end, AUTH_TOKEN_PLACEHOLDER.to_string()));
                i = end;
                after_scheme = false;
                continue;
            }
            if line.get(ws..).is_some_and(|r| r.starts_with("[REDACTED:")) {
                let mut end = ws;
                while end < b.len()
                    && !matches!(
                        b[end],
                        b' ' | b'\t' | b'"' | b'\'' | b',' | b'}' | b')' | b';'
                    )
                {
                    end += 1;
                }
                spans.push((ws, end, AUTH_TOKEN_PLACEHOLDER.to_string()));
                i = end;
                after_scheme = false;
                continue;
            }
        }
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
            // length. Preserve quoted JSON keys (`"note":...`) so prose like
            // `{"token_type":"Bearer","note":...}` is left untouched.
            let quoted_json_key = b.get(i) == Some(&b'"') && b.get(i + 1) == Some(&b':');
            if !quoted_json_key {
                spans.push((start, i, AUTH_TOKEN_PLACEHOLDER.to_string()));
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

    fn fake_cookie_val() -> String {
        concat!("0123456789abcdef", "0123456789abcdef").to_string()
    }

    #[test]
    fn masks_set_cookie_and_cookie_headers_at_line_start_and_mid_line() {
        let cookie = fake_cookie_val();
        // (1) Set-Cookie at real line start, including attributes and comma continuation.
        let line_start = format!("Set-Cookie: PHPSESSID={cookie}; Path=/; HttpOnly, alt=val");
        let r1 = redact_secrets(&line_start);
        assert_eq!(r1.count, 1);
        assert_eq!(r1.text, "Set-Cookie: [REDACTED:cookie]");
        assert!(!r1.text.contains(&cookie));

        // (2) Single-line connect effect with literal \n header separators.
        let effect = format!(
            "connect origin=https://example.invalid:443 status=200 dry_run=false truncated=false headers=Date: Wed, 16 Dec 2026 04:19:37 GMT\\nSet-Cookie: PHPSESSID={cookie}; path=/; secure\\nServer: edge body=hello"
        );
        let r2 = redact_secrets(&effect);
        assert_eq!(r2.count, 1, "text={}", r2.text);
        assert!(!r2.text.contains(&cookie), "text={}", r2.text);
        assert!(
            r2.text
                .contains("Date: Wed, 16 Dec 2026 04:19:37 GMT\\nSet-Cookie: [REDACTED:cookie]\\nServer: edge body=hello"),
            "text={}",
            r2.text
        );

        // (3) Cookie request header + Set-Cookie2 + session-token headers.
        let req_headers = format!(
            "Cookie: sid={cookie}; theme=dark\nSet-Cookie2: s={cookie}\nX-API-Key: {cookie}\nX-Auth-Token: {cookie}\nX-Session-Token: {cookie}\nX-Access-Token: {cookie}\nX-CSRF-Token: {cookie}"
        );
        let r3 = redact_secrets(&req_headers);
        assert_eq!(r3.count, 7, "text={}", r3.text);
        assert!(!r3.text.contains(&cookie), "text={}", r3.text);
        assert!(r3.text.contains("Cookie: [REDACTED:cookie]"));
        assert!(r3.text.contains("Set-Cookie2: [REDACTED:cookie]"));
        assert!(r3.text.contains("X-API-Key: [REDACTED:auth-header]"));
        assert!(r3.text.contains("X-Auth-Token: [REDACTED:auth-header]"));
        assert!(r3.text.contains("X-Session-Token: [REDACTED:auth-header]"));
        assert!(r3.text.contains("X-Access-Token: [REDACTED:auth-header]"));
        assert!(r3.text.contains("X-CSRF-Token: [REDACTED:auth-header]"));
    }

    #[test]
    fn masks_auth_headers_mid_line_and_preserves_effect_field_delimiters() {
        let cookie = fake_cookie_val();
        let bearer = concat!("abcdef", "987654");

        // Mid-line Authorization and Proxy-Authorization after literal \n.
        let mid_auth = format!(
            "connect origin=https://example.invalid:443 status=200 dry_run=false truncated=false headers=Date: x\\nAuthorization: Bearer {bearer}\\nProxy-Authorization: Basic {bearer}\\nServer: y body=ok"
        );
        let ra = redact_secrets(&mid_auth);
        assert_eq!(ra.count, 2, "text={}", ra.text);
        assert!(!ra.text.contains(bearer), "text={}", ra.text);
        assert!(
            ra.text
                .contains("Authorization: [REDACTED:auth-header]\\nProxy-Authorization: [REDACTED:auth-header]\\nServer: y body=ok"),
            "text={}",
            ra.text
        );

        // Set-Cookie as FIRST header right after headers= AND as LAST header right before ` body=`.
        let first_and_last = format!(
            "connect origin=https://example.invalid:443 status=200 dry_run=false truncated=false headers=Set-Cookie: first={cookie}; Path=/\\nServer: edge\\nSet-Cookie: last={cookie}; HttpOnly body=public_body_preserved"
        );
        let rfl = redact_secrets(&first_and_last);
        assert_eq!(rfl.count, 2, "text={}", rfl.text);
        assert!(!rfl.text.contains(&cookie), "text={}", rfl.text);
        assert!(
            rfl.text
                .ends_with("Set-Cookie: [REDACTED:cookie] body=public_body_preserved"),
            "body must survive when Set-Cookie is last header: {}",
            rfl.text
        );
        assert!(
            rfl.text
                .contains("headers=Set-Cookie: [REDACTED:cookie]\\nServer: edge\\n"),
            "first header right after headers= must be masked: {}",
            rfl.text
        );

        // Second pass (re-redaction in State::add / AuditLog::append_full) is idempotent and preserves body.
        let second = redact_secrets(&rfl.text);
        assert_eq!(
            second.count, 0,
            "re-redaction must be idempotent: {}",
            second.text
        );
        assert_eq!(second.text, rfl.text);

        // Exec single-line effect: header at stdout= stops before ` stderr=`.
        let exec_line = format!(
            "exit=0 dry_run=false timed_out=false truncated=false stdout=Authorization: Bearer {bearer} stderr=err_preserved"
        );
        let re = redact_secrets(&exec_line);
        assert_eq!(re.count, 1, "text={}", re.text);
        assert!(!re.text.contains(bearer));
        assert!(
            re.text
                .ends_with("stdout=Authorization: [REDACTED:auth-header] stderr=err_preserved"),
            "text={}",
            re.text
        );
    }

    #[test]
    fn non_boundary_cookie_words_and_clean_effects_are_untouched() {
        let prose = "This site uses cookie: policy and set-cookie: docs; about=Cookie: yum";
        let rp = redact_secrets(prose);
        assert_eq!(rp.count, 0, "text={}", rp.text);
        assert_eq!(rp.text, prose);

        let clean_effect = "connect origin=https://example.invalid:443 status=200 dry_run=false truncated=false headers=Date: Wed, 16 Dec 2026 04:19:37 GMT\\nContent-Type: text/plain\\nServer: edge body=User-agent: *\\nAllow: /";
        let rc = redact_secrets(clean_effect);
        assert_eq!(rc.count, 0, "text={}", rc.text);
        assert_eq!(rc.text, clean_effect);
    }

    #[test]
    fn header_redaction_resists_spoofing_and_handles_unicode_and_malformed_bounds() {
        let cookie = fake_cookie_val();

        // Placeholder prefix followed by real secret must NOT bypass redaction.
        let spoof = format!("Set-Cookie: [REDACTED:cookie] PHPSESSID={cookie}");
        let rs = redact_secrets(&spoof);
        assert_eq!(rs.count, 1, "text={}", rs.text);
        assert!(!rs.text.contains(&cookie));
        assert_eq!(rs.text, "Set-Cookie: [REDACTED:cookie]");

        // Outside a structured `headers=` effect field, ` body=` cannot cut off redaction.
        let escape_try = format!("Set-Cookie: a={cookie} body=still_secret_{cookie}");
        let rt = redact_secrets(&escape_try);
        assert_eq!(rt.count, 1, "text={}", rt.text);
        assert!(!rt.text.contains(&cookie));
        assert_eq!(rt.text, "Set-Cookie: [REDACTED:cookie]");

        // Inside `body=` of an effect line, another ` body=` cannot cut off redaction either.
        let in_body = format!(
            "connect origin=https://example.invalid:443 status=200 dry_run=false truncated=false headers=Server: edge body=line1\\nSet-Cookie: leak={cookie} body=extra_{cookie}"
        );
        let rb = redact_secrets(&in_body);
        assert_eq!(rb.count, 1, "text={}", rb.text);
        assert!(!rb.text.contains(&cookie), "text={}", rb.text);

        // Non-ASCII UTF-8 around and inside header values + trailing literal \n + empty value.
        let unicode = format!(
            "catatan: café\\nSet-Cookie: café={cookie}; Path=/\\r\\nServer: naïve\\nSet-Cookie:\\n"
        );
        let ru = redact_secrets(&unicode);
        assert_eq!(ru.count, 2, "text={}", ru.text);
        assert!(!ru.text.contains(&cookie), "text={}", ru.text);
        assert!(
            ru.text
                .contains("catatan: café\\nSet-Cookie: [REDACTED:cookie]\\r\\nServer: naïve")
        );
    }

    #[test]
    fn adversarial_regressions_raw_backslash_n_case_sensitivity_and_effect_delims() {
        let cookie = fake_cookie_val();
        let secret = concat!("Nick_", "Secret_Blob");

        // MUST-FIX #1a: standalone raw header at col 0 cannot be cut off by literal `\n`.
        let raw_cookie_nl = format!("Set-Cookie: a=1\\nPHPSESSID={cookie}; Path=/");
        let r1 = redact_secrets(&raw_cookie_nl);
        assert_eq!(r1.count, 1, "text={}", r1.text);
        assert_eq!(r1.text, "Set-Cookie: [REDACTED:cookie]");
        assert!(!r1.text.contains(&cookie));

        // MUST-FIX #1b: uppercase `\N` must never terminate redaction (both raw and mid-line).
        let ntlm_raw = format!("Authorization: NTLM CORP\\{secret}");
        let r2 = redact_secrets(&ntlm_raw);
        assert_eq!(r2.count, 1, "text={}", r2.text);
        assert_eq!(r2.text, "Authorization: [REDACTED:auth-header]");
        assert!(!r2.text.contains(secret));

        let ntlm_mid = format!(
            "connect origin=https://example.invalid:443 status=200 dry_run=false truncated=false headers=Date: x\\nAuthorization: NTLM CORP\\{secret}\\nServer: edge body=ok"
        );
        let r2b = redact_secrets(&ntlm_mid);
        assert_eq!(r2b.count, 1, "text={}", r2b.text);
        assert!(!r2b.text.contains(secret), "text={}", r2b.text);
        assert!(
            r2b.text
                .contains("Authorization: [REDACTED:auth-header]\\nServer: edge body=ok"),
            "text={}",
            r2b.text
        );

        // MUST-FIX #2a: re-redaction never wipes ` stderr=` / ` body=` when earlier lines mention them.
        let exec_reredact = "exit=1 dry_run=false timed_out=false truncated=false stdout=note: stderr=0\\nAuthorization: [REDACTED:auth-header] stderr=Permission denied";
        let r3 = redact_secrets(exec_reredact);
        assert_eq!(r3.count, 0, "text={}", r3.text);
        assert_eq!(r3.text, exec_reredact);

        let conn_reredact = "connect origin=https://example.invalid:443 status=200 dry_run=false truncated=false headers=X-Note: see body=1\\nSet-Cookie: [REDACTED:cookie] body=public_important_body";
        let r4 = redact_secrets(conn_reredact);
        assert_eq!(r4.count, 0, "text={}", r4.text);
        assert_eq!(r4.text, conn_reredact);

        // MUST-FIX #2b: non-effect line with `headers=` cannot use ` body=` to leak a cookie.
        let non_effect = format!("X-Echo: headers=Set-Cookie: a=1 body=LEAK_{cookie}");
        let r5 = redact_secrets(&non_effect);
        assert_eq!(r5.count, 1, "text={}", r5.text);
        assert!(!r5.text.contains(&cookie), "text={}", r5.text);

        // MUST-FIX #2b: hostile cookie injecting ` body=` before `\nServer: edge body=real_body`.
        let injected_body = format!(
            "connect origin=https://example.invalid:443 status=200 dry_run=false truncated=false headers=Set-Cookie: a=1 body=LEAK_{cookie}\\nServer: edge body=real_body"
        );
        let r6 = redact_secrets(&injected_body);
        assert_eq!(r6.count, 1, "text={}", r6.text);
        assert!(!r6.text.contains(&cookie), "text={}", r6.text);
        assert!(
            r6.text
                .contains("headers=Set-Cookie: [REDACTED:cookie]\\nServer: edge body=real_body"),
            "text={}",
            r6.text
        );

        // MUST-FIX #3: masked header right at start of `body=` in a compacted connect effect.
        let at_body_start = format!(
            "connect origin=https://example.invalid:443 status=200 dry_run=false truncated=false headers=Server: edge body=Set-Cookie: PHPSESSID={cookie}; Path=/"
        );
        let r7 = redact_secrets(&at_body_start);
        assert_eq!(r7.count, 1, "text={}", r7.text);
        assert!(!r7.text.contains(&cookie), "text={}", r7.text);
        assert!(
            r7.text.ends_with("body=Set-Cookie: [REDACTED:cookie]"),
            "text={}",
            r7.text
        );

        // Adversarial follow-up: spoofed placeholder followed by injected ` body=` / ` stderr=`
        // before `\n... body=` / `\n... stderr=` must NOT bypass redaction.
        let spoof_connect = format!(
            "connect origin=https://example.invalid:443 status=200 dry_run=false truncated=false headers=Set-Cookie: [REDACTED:cookie] body=LEAK_{cookie}\\nServer: edge body=real_body"
        );
        let r8 = redact_secrets(&spoof_connect);
        assert_eq!(r8.count, 1, "text={}", r8.text);
        assert!(!r8.text.contains(&cookie), "text={}", r8.text);
        assert!(
            r8.text
                .contains("headers=Set-Cookie: [REDACTED:cookie]\\nServer: edge body=real_body"),
            "text={}",
            r8.text
        );

        let spoof_exec = format!(
            "exit=0 dry_run=false timed_out=false truncated=false stdout=Authorization: [REDACTED:auth-header] stderr=LEAK_{cookie}\\nline2 stderr=real_err"
        );
        let r9 = redact_secrets(&spoof_exec);
        assert_eq!(r9.count, 1, "text={}", r9.text);
        assert!(!r9.text.contains(&cookie), "text={}", r9.text);
        assert!(
            r9.text
                .contains("stdout=Authorization: [REDACTED:auth-header]\\nline2 stderr=real_err"),
            "text={}",
            r9.text
        );
    }

    #[test]
    fn coderabbit_pr48_unicode_ws_body_preservation_digest_and_linear_scan() {
        let cookie = fake_cookie_val();
        let opaque = concat!("opaque", "CredentialValue");

        // PR #48 Inline #1: multi-line public body containing `\n... body=` survives re-redaction.
        let body_with_later_body = "connect origin=https://example.invalid:443 status=200 dry_run=false truncated=false headers=Set-Cookie: [REDACTED:cookie] body=first\\nnext body=tail";
        let r1 = redact_secrets(body_with_later_body);
        assert_eq!(r1.count, 0, "text={}", r1.text);
        assert_eq!(r1.text, body_with_later_body);

        // Same body shape on first pass (unredacted Set-Cookie) also keeps `body=first\nnext body=tail`.
        let body_first_pass = format!(
            "connect origin=https://example.invalid:443 status=200 dry_run=false truncated=false headers=Set-Cookie: PHPSESSID={cookie}; Path=/ body=first\\nnext body=tail"
        );
        let r1b = redact_secrets(&body_first_pass);
        assert_eq!(r1b.count, 1, "text={}", r1b.text);
        assert!(!r1b.text.contains(&cookie), "text={}", r1b.text);
        assert!(
            r1b.text
                .ends_with("Set-Cookie: [REDACTED:cookie] body=first\\nnext body=tail"),
            "text={}",
            r1b.text
        );

        // PR #48 Inline #2: Unicode whitespace (NBSP, ideographic space) before auth header.
        let nbsp_raw = format!("heading\n\u{00a0}Authorization: Digest {opaque}\nend");
        let r2 = redact_secrets(&nbsp_raw);
        assert_eq!(r2.count, 1, "text={}", r2.text);
        assert!(!r2.text.contains(opaque), "text={}", r2.text);
        assert!(
            r2.text.contains("Authorization: [REDACTED:auth-header]"),
            "text={}",
            r2.text
        );

        let nbsp_compacted = format!(
            "exit=0 dry_run=false timed_out=false truncated=false stdout=heading\\n\u{00a0}Authorization: Digest {opaque}\\n\u{3000}Cookie: sid={cookie} stderr="
        );
        let r2b = redact_secrets(&nbsp_compacted);
        assert_eq!(r2b.count, 2, "text={}", r2b.text);
        assert!(!r2b.text.contains(opaque), "text={}", r2b.text);
        assert!(!r2b.text.contains(&cookie), "text={}", r2b.text);

        // PR #48 Inline #4: quoted ` body=` inside Digest credential never truncates redaction early.
        let digest_body = format!(
            "connect origin=https://example.invalid:443 status=200 dry_run=false truncated=false headers=Authorization: Digest realm=\" body=x\", response=\"{opaque}\" body=ok"
        );
        let r4 = redact_secrets(&digest_body);
        assert_eq!(r4.count, 1, "text={}", r4.text);
        assert!(!r4.text.contains(opaque), "text={}", r4.text);
        assert!(
            r4.text
                .ends_with("headers=Authorization: [REDACTED:auth-header] body=ok"),
            "text={}",
            r4.text
        );

        // PR #48 Inline #3: large compacted line with thousands of literal `\n` stays linear O(N).
        let mut big = String::from(
            "connect origin=https://example.invalid:443 status=200 dry_run=false truncated=false headers=Date: x",
        );
        for _ in 0..10_000 {
            big.push_str("\\nX-Pad: v");
        }
        big.push_str("\\nSet-Cookie: PHPSESSID=");
        big.push_str(&cookie);
        big.push_str(" body=ok");
        let r3 = redact_secrets(&big);
        assert_eq!(r3.count, 1);
        assert!(!r3.text.contains(&cookie));
        assert!(
            r3.text
                .ends_with("\\nSet-Cookie: [REDACTED:cookie] body=ok")
        );
    }

    #[test]
    fn redact_terms_scrubs_exact_subdomain_mixed_case_and_longest_first() {
        let terms = vec![
            String::new(),
            "example-invalid".to_string(),
            "sub.example-invalid.tld".to_string(),
        ];

        // Exact label, subdomain, and mixed-case variants.
        let exact = redact_terms(&terms, "target=Example-Invalid and EXAMPLE-INVALID");
        assert_eq!(exact.count, 2);
        assert_eq!(exact.text, "target=[REDACTED:target] and [REDACTED:target]");

        // Longest-first: compound subdomain matches as one unit rather than leaving `sub.` / `.tld` fragments around a shorter match.
        let sub = redact_terms(
            &terms,
            "probing SUB.Example-Invalid.TLD and host.example-invalid.tld",
        );
        assert_eq!(sub.count, 2);
        assert_eq!(
            sub.text,
            "probing [REDACTED:target] and host.[REDACTED:target].tld"
        );
        assert!(!sub.text.to_ascii_lowercase().contains("example-invalid"));

        // Non-ASCII UTF-8 around matched spans preserves byte alignment.
        let utf8 = redact_terms(&terms, "catatan: café Example-Invalid naïve");
        assert_eq!(utf8.count, 1);
        assert_eq!(utf8.text, "catatan: café [REDACTED:target] naïve");

        // Empty terms (or only empty strings) is a strict no-op.
        let raw = "Example-Invalid stays intact";
        assert_eq!(
            redact_terms(&[], raw),
            Redaction {
                text: raw.to_string(),
                count: 0
            }
        );
        assert_eq!(
            redact_terms(&[String::new()], raw),
            Redaction {
                text: raw.to_string(),
                count: 0
            }
        );
    }

    #[test]
    fn redact_terms_handles_overlapping_terms_and_is_idempotent_with_secrets() {
        // Overlapping shorter + longer terms collapse cleanly to one span.
        let terms = vec!["example".to_string(), "example-invalid".to_string()];
        let r = redact_terms(&terms, "host=example-invalid.tld");
        assert_eq!(r.count, 1);
        assert_eq!(r.text, "host=[REDACTED:target].tld");

        // Combined pass scrubs both secrets and target labels, accumulating count.
        let password = fake_password();
        let combined = redact_with_terms(
            &["example-invalid".to_string(), "token".to_string()],
            &format!("Authorization: Bearer {password}\nurl=https://sub.Example-Invalid.tld/api"),
        );
        assert_eq!(combined.count, 2, "text={}", combined.text);
        assert!(!combined.text.contains(&password));
        assert!(
            !combined
                .text
                .to_ascii_lowercase()
                .contains("example-invalid")
        );
        // Secret placeholder `[REDACTED:auth-token]` is protected, while
        // `[REDACTED:target]` is idempotent even if `target` is a term.
        let reredact = redact_with_terms(
            &["target".to_string(), "token".to_string()],
            "Bearer [REDACTED:auth-token] target-host [REDACTED:example-invalid]",
        );
        assert_eq!(reredact.count, 1, "text={}", reredact.text);
        assert!(reredact.text.contains("[REDACTED:auth-token]"));
        assert!(!reredact.text.contains("target-host"));

        // Spoofed `[REDACTED:<target>]` is NOT protected, so the label is still scrubbed.
        let spoof = redact_terms(
            &["example-invalid".to_string()],
            "smuggled=[REDACTED:example-invalid]",
        );
        assert_eq!(spoof.count, 1);
        assert!(!spoof.text.contains("example-invalid"));

        // A match straddling the closing `]` of a protected placeholder must
        // resume scanning at `pe`, not `end`, so an adjacent occurrence still scrubs.
        let straddle = redact_terms(&["target]t".to_string()], "[REDACTED:target]target]t");
        assert_eq!(straddle.count, 1, "text={}", straddle.text);
        assert_eq!(straddle.text, "[REDACTED:target][REDACTED:target]");
    }

    fn assert_b6_anti_bypass_controls() {
        let leaked = concat!("leaked_", "secret_42");
        for bypass in [
            format!("PASSWORD=[REDACTED:password] {leaked}"),
            "PASSWORD=[REDACTED:PASSWORD]".to_string(),
            "PASSWORD=[REDACTED:secret]".to_string(),
            "PASSWORD=[REDACTED:fake]".to_string(),
            "PASSWORD=[REDACTED:target]".to_string(),
            format!(r#"{{"password":"[REDACTED:password] {leaked}","count":0}}"#),
            r#"{"password":"[REDACTED:PASSWORD]","count":0}"#.to_string(),
            r#"{"password":"[REDACTED:secret]","count":0}"#.to_string(),
            format!("client_secret: [REDACTED:client_secret] {leaked}"),
            "client_secret: [REDACTED:CLIENT_SECRET]".to_string(),
        ] {
            let r = redact_secrets(&bypass);
            assert!(r.count >= 1, "bypass must not be intact: {bypass}");
            assert!(!r.text.contains(leaked), "leaked residual in: {}", r.text);
            assert!(
                !r.text.contains("[REDACTED:PASSWORD]"),
                "wrong case survived: {}",
                r.text
            );
            assert!(
                !r.text.contains("[REDACTED:fake]"),
                "fake label survived: {}",
                r.text
            );
        }

        for bearer_bypass in [
            format!("Bearer [REDACTED:auth-token]{leaked}"),
            "Bearer [REDACTED:AUTH-TOKEN]".to_string(),
            "Bearer [REDACTED:password]".to_string(),
            "Bearer [REDACTED:fake]".to_string(),
        ] {
            let (out, hits) = mask_tokens(&bearer_bypass);
            assert_eq!(
                hits, 1,
                "bearer bypass must redact: {bearer_bypass} -> {out}"
            );
            assert_eq!(out, "Bearer [REDACTED:auth-token]");
        }
        let (ok_bearer, ok_hits) = mask_tokens("Bearer [REDACTED:auth-token]");
        assert_eq!(ok_hits, 0);
        assert_eq!(ok_bearer, "Bearer [REDACTED:auth-token]");
    }

    #[test]
    fn contract_ab_fix_b6_secret_keys_table_case_json_idempotence_and_anti_bypass() {
        const EXPECTED_KEYS: &[&str] = &[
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
        assert_eq!(SECRET_KEYS, EXPECTED_KEYS);

        let val = concat!("sec", "ret_val_99");
        for &key in SECRET_KEYS {
            let expected_ph = format!("[REDACTED:{key}]");
            let upper = key.to_ascii_uppercase();
            let mixed: String = key
                .chars()
                .enumerate()
                .map(|(i, c)| {
                    if i % 2 == 0 {
                        c.to_ascii_uppercase()
                    } else {
                        c
                    }
                })
                .collect();

            for variant in [upper.as_str(), mixed.as_str()] {
                let env_r1 = redact_secrets(&format!("{variant}={val}"));
                assert_eq!(env_r1.count, 1, "env key={variant}");
                assert_eq!(env_r1.text, format!("{variant}={expected_ph}"));
                let env_r2 = redact_secrets(&env_r1.text);
                assert_eq!(env_r2.count, 0, "env second pass: {variant}");
                assert_eq!(env_r2.text, env_r1.text);

                let yaml_r1 = redact_secrets(&format!("{variant}: {val}"));
                assert_eq!(yaml_r1.count, 1, "yaml key={variant}");
                assert_eq!(yaml_r1.text, format!("{variant}: {expected_ph}"));
                let yaml_r2 = redact_secrets(&yaml_r1.text);
                assert_eq!(yaml_r2.count, 0, "yaml second pass: {variant}");
                assert_eq!(yaml_r2.text, yaml_r1.text);

                let json_r1 = redact_secrets(&format!(r#"{{"{variant}":"{val}","count":0}}"#));
                assert_eq!(json_r1.count, 1, "json key={variant}");
                assert_eq!(
                    json_r1.text,
                    format!(r#"{{"{variant}":"{expected_ph}","count":0}}"#)
                );
                let parsed: serde_json::Value = serde_json::from_str(&json_r1.text)
                    .unwrap_or_else(|e| panic!("first pass invalid JSON for {variant}: {e}"));
                assert_eq!(parsed["count"], 0);
                let json_r2 = redact_secrets(&json_r1.text);
                assert_eq!(json_r2.count, 0, "json second pass: {variant}");
                assert_eq!(json_r2.text, json_r1.text);
            }
        }
        assert_b6_anti_bypass_controls();
    }
}
