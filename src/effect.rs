//! Canonical single-line observed-effect payload (ADR-012, ADR-030).
//!
//! One implementation shared by the reasoner loop (`src/reasoner.rs`),
//! `connect_bounded` hop auditing (`src/connect.rs`), and the CLI
//! (`src/main.rs`), so LLM observations, state entries, audit `Effect` events,
//! and CLI output embed the exact same redacted, newline-compacted, byte-capped
//! payload: redaction always happens BEFORE compaction (invariant 6), the `...`
//! cut marker is reserved inside the cap, `truncated=true` stays truthful on
//! raw or canonical truncation, and exec budgeting reserves the FULL stderr
//! tail plus the longest header before budgeting stdout (PR #36 review).

use crate::connect::{
    ConnectOutcome, has_url_query, query_keys, redacted_url_display, strip_url_query,
};
use crate::exec::ExecOutcome;
use crate::redact::redact_secrets;
use crate::url::parse_http_url;

/// Format the shared audit `Action` line for one `connect_bounded` dispatch
/// using an already-stripped URL and optional pre-sanitized query keys.
#[must_use]
pub fn connect_action_line_with_keys(base_url: &str, keys: Option<&[String]>) -> String {
    match keys {
        Some(k) => format!("connect_bounded {base_url} query_keys=[{}]", k.join(",")),
        None => format!("connect_bounded {base_url}"),
    }
}

/// Format the shared audit `Action` line for one `connect_bounded` dispatch.
///
/// Strips `?query` and `#fragment` from the URL and appends sanitized
/// `query_keys=[k1,k2]` whenever a non-empty query was present (never query
/// values; S16 / ADR-018).
#[must_use]
pub fn connect_action_line(url: &str) -> String {
    let base = strip_url_query(url);
    let keys = has_url_query(url).then(|| query_keys(url));
    connect_action_line_with_keys(base, keys.as_deref())
}

/// Format the leading prefix of a `state.jsonl` connect observation using an
/// already-redacted display URL and optional pre-sanitized query keys.
#[must_use]
pub fn connect_state_prefix_with_keys(display_url: &str, keys: Option<&[String]>) -> String {
    match keys {
        Some(k) => format!("connect_bounded {display_url} query_keys=[{}]", k.join(",")),
        None => format!("connect_bounded {display_url}"),
    }
}

/// Format the leading prefix of a `state.jsonl` connect observation using the
/// `?[query-redacted]` URL marker and sanitized `query_keys=[...]` when a
/// non-empty query was present (never query values; S16 / ADR-018).
#[must_use]
pub fn connect_state_prefix(url: &str) -> String {
    let display = redacted_url_display(url);
    let keys = has_url_query(url).then(|| query_keys(url));
    connect_state_prefix_with_keys(&display, keys.as_deref())
}

/// Compact one output stream for the single-line structured effect: newlines
/// become a literal `\n` so the effect stays one line in audit.jsonl.
#[must_use]
pub fn compact_effect_text(text: &str) -> String {
    text.trim().replace('\n', "\\n")
}

/// Cap a structured effect string at `cap` bytes on a char boundary. The
/// `...` marker is reserved WITHIN the cap, so the result never exceeds `cap`
/// bytes (PR #36 review); caps below 3 bytes cut without the marker.
/// Returns the capped text and whether truncation happened.
#[must_use]
pub fn cap_effect(text: &str, cap: usize) -> (String, bool) {
    if text.len() <= cap {
        return (text.to_string(), false);
    }
    if cap >= 3 {
        let budget = cap - 3;
        let mut cut = budget;
        while cut > 0 && !text.is_char_boundary(cut) {
            cut -= 1;
        }
        (format!("{}...", &text[..cut]), true)
    } else {
        let mut cut = cap;
        while cut > 0 && !text.is_char_boundary(cut) {
            cut -= 1;
        }
        (text[..cut].to_string(), true)
    }
}

/// The one exec effect line format: all metadata fields, always, on both paths.
fn exec_effect_line(outcome: &ExecOutcome, truncated: bool, stdout: &str, stderr: &str) -> String {
    format!(
        "exit={} dry_run={} timed_out={} truncated={truncated} stdout={stdout} stderr={stderr}",
        outcome.exit_code, outcome.dry_run, outcome.timed_out
    )
}

/// The one connect effect line format: all metadata fields, always, on both paths.
fn connect_effect_line(
    outcome: &ConnectOutcome,
    truncated: bool,
    headers: &str,
    body: &str,
) -> String {
    let peer = outcome
        .peer_addr
        .as_deref()
        .filter(|s| !s.is_empty())
        .map_or_else(String::new, |p| format!(" {p}"));
    format!(
        "connect origin={} status={} dry_run={} truncated={truncated}{peer} headers={headers} body={body}",
        outcome.origin, outcome.status, outcome.dry_run
    )
}

/// Canonical redacted, newline-compacted, byte-capped observed-effect payload.
///
/// Constructed once per exec/connect outcome or observed error and embedded
/// verbatim via [`Self::as_str`] across LLM observations, state entries, audit
/// `Effect` events, and CLI output so no consumer can drift or double-cap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalEffect {
    text: String,
    truncated: bool,
}

impl CanonicalEffect {
    /// Build the canonical single-line payload for one `exec` outcome.
    ///
    /// Redacts raw stdout and stderr before newline compaction, reserves the
    /// full stderr tail plus longest metadata header before budgeting stdout,
    /// applies the single presentation cap, and sets both `truncated=` and
    /// [`Self::is_truncated`] truthfully when raw input was truncated or the
    /// presentation cap cut content.
    #[must_use]
    pub fn from_exec(outcome: &ExecOutcome, cap: usize) -> Self {
        let stdout_c = compact_effect_text(&redact_secrets(&outcome.stdout).text);
        let stderr_c = compact_effect_text(&redact_secrets(&outcome.stderr).text);
        exec_effect_capped(outcome, &stdout_c, &stderr_c, cap)
    }

    /// Build the canonical single-line payload for one `connect_bounded` outcome.
    ///
    /// Redacts raw headers and body before newline compaction, applies the
    /// single presentation cap, and sets both `truncated=` and
    /// [`Self::is_truncated`] truthfully when raw wire/framing was incomplete
    /// or the presentation cap cut content.
    #[must_use]
    pub fn from_connect(outcome: &ConnectOutcome, cap: usize) -> Self {
        let headers_c = compact_effect_text(&redact_secrets(&outcome.headers).text);
        let body_c = compact_effect_text(&redact_secrets(&outcome.body).text);
        connect_effect_capped(outcome, &headers_c, &body_c, cap)
    }

    /// Build the canonical single-line payload for an already-sanitized
    /// observed `exec_error` or `connect_error` line.
    #[must_use]
    pub(crate) fn from_observed_error(sanitized_line: &str, cap: usize) -> Self {
        let compacted = compact_effect_text(&redact_secrets(sanitized_line).text);
        let (text, truncated) = cap_effect(&compacted, cap);
        Self { text, truncated }
    }

    /// The exact canonical payload string to embed across LLM, state, audit,
    /// and CLI consumers without reformatting.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// Whether the canonical payload reflects raw or presentation truncation.
    #[must_use]
    pub const fn is_truncated(&self) -> bool {
        self.truncated
    }
}

/// Core exec effect: reserve the FULL stderr plus the longest header before
/// budgeting stdout (PR #36 review), then apply the hard safety-net cap
/// (`Scope::load` clamps the cap to `MIN_EFFECT_CAP_BYTES` so the metadata
/// fields always fit).
fn exec_effect_capped(
    outcome: &ExecOutcome,
    stdout_c: &str,
    stderr_c: &str,
    cap: usize,
) -> CanonicalEffect {
    // `truncated=false` is the longest flag value.
    let head_long = format!(
        "exit={} dry_run={} timed_out={} truncated=false stdout=",
        outcome.exit_code, outcome.dry_run, outcome.timed_out
    );
    let suffix = format!(" stderr={stderr_c}");
    let budget = cap.saturating_sub(head_long.len() + suffix.len());
    let (stdout_fit, cut) = cap_effect(stdout_c, budget);
    let truncated = outcome.truncated || cut;
    let full = exec_effect_line(outcome, truncated, &stdout_fit, stderr_c);
    let (text, capped) = cap_effect(&full, cap);
    if capped {
        // The safety-net cap removed content: rebuild with `truncated=true` so
        // the flag stays truthful (CodeRabbit PR #39, mirrors the connect path).
        let (text, _) = cap_effect(&exec_effect_line(outcome, true, &stdout_fit, stderr_c), cap);
        return CanonicalEffect {
            text,
            truncated: true,
        };
    }
    CanonicalEffect { text, truncated }
}

/// Core connect effect: cap the full line; when capped, rebuild with
/// `truncated=true` so the flag stays truthful (ADR-012).
fn connect_effect_capped(
    outcome: &ConnectOutcome,
    headers_c: &str,
    body_c: &str,
    cap: usize,
) -> CanonicalEffect {
    let full = connect_effect_line(outcome, outcome.truncated, headers_c, body_c);
    let (text, capped) = cap_effect(&full, cap);
    if capped {
        let (text, _) = cap_effect(&connect_effect_line(outcome, true, headers_c, body_c), cap);
        return CanonicalEffect {
            text,
            truncated: true,
        };
    }
    CanonicalEffect {
        text,
        truncated: outcome.truncated,
    }
}

/// Return the leading metadata, excluding the untrusted payload fields.
#[doc(hidden)]
#[must_use]
pub fn leading_metadata(effect: &str) -> &str {
    if let Some(rest) = effect.strip_prefix("connect ") {
        connect_metadata(rest)
    } else if effect.starts_with("exit=") {
        let before_stdout = effect.split(" stdout=").next().unwrap_or(effect);
        before_stdout
            .split(" stderr=")
            .next()
            .unwrap_or(before_stdout)
    } else {
        effect
    }
}

fn connect_metadata(rest: &str) -> &str {
    if rest.starts_with("headers=") || rest.starts_with("body=") {
        return "";
    }
    let before_headers = rest.split(" headers=").next().unwrap_or(rest);
    before_headers
        .split(" body=")
        .next()
        .unwrap_or(before_headers)
}

/// Fields from a connect effect, including partial metadata left by capping.
#[doc(hidden)]
pub struct ConnectEffectFields<'a> {
    pub first_origin: Option<&'a str>,
    pub origin: Option<&'a str>,
    pub final_url: Option<&'a str>,
    pub url: Option<&'a str>,
    pub status: Option<u16>,
    pub dry_run: Option<bool>,
    pub truncated_before_dry_run: bool,
    pub location: Option<&'a str>,
}

/// Read connect metadata without interpreting origins or accounting for the event.
#[doc(hidden)]
#[must_use]
pub fn connect_effect_fields(detail: &str) -> Option<ConnectEffectFields<'_>> {
    let rest = detail.strip_prefix("connect ")?;
    let metadata = connect_metadata(rest);
    let mut fields = ConnectEffectFields {
        first_origin: None,
        origin: None,
        final_url: None,
        url: None,
        status: None,
        dry_run: None,
        truncated_before_dry_run: false,
        location: None,
    };
    let mut has_status_key = false;
    for tok in metadata.split_whitespace() {
        if let Some(v) = tok.strip_prefix("origin=") {
            fields.first_origin.get_or_insert(v);
            fields.origin = Some(v);
        } else if let Some(v) = tok.strip_prefix("final_url=") {
            fields.final_url = Some(v);
        } else if let Some(v) = tok.strip_prefix("url=") {
            fields.url = Some(v);
        } else if let Some(v) = tok.strip_prefix("status=") {
            has_status_key = true;
            fields.status = v.parse::<u16>().ok();
        } else if tok == "dry_run=true" {
            fields.dry_run = Some(true);
        } else if tok == "dry_run=false" {
            fields.dry_run = Some(false);
        }
    }
    if fields.origin.is_none()
        && fields.final_url.is_none()
        && fields.url.is_none()
        && !has_status_key
    {
        return None;
    }
    fields.truncated_before_dry_run =
        fields.dry_run.is_none() && metadata.trim_end().ends_with("...");
    fields.location = connect_location(rest);
    Some(fields)
}

fn connect_location(rest: &str) -> Option<&str> {
    let after_headers = rest.split_once(" headers=")?.1;
    let headers_block = after_headers
        .split(" body=")
        .next()
        .unwrap_or(after_headers);
    for chunk in headers_block.split("\\n") {
        for line in chunk.lines() {
            let trimmed = line.trim();
            if let Some((name, value)) = trimmed.split_once(':')
                && name.trim().eq_ignore_ascii_case("location")
            {
                return Some(value.trim());
            }
        }
    }
    None
}

/// Return ordered diagnostic tokens for URL attribution. Retain non-URL words
/// so a consumer can require a URL in the first position. For legacy lines
/// without the exact prefix separator, that first token retains the prefix.
#[doc(hidden)]
#[must_use]
pub fn connect_error_url_tokens(detail: &str) -> Vec<String> {
    if !detail.starts_with("connect_error:") {
        return Vec::new();
    }
    detail
        .strip_prefix("connect_error: ")
        .unwrap_or(detail)
        .split_whitespace()
        .map(|token| token.trim_end_matches(':').to_owned())
        .collect()
}

pub(crate) fn parse_connect_action_origin(detail: &str) -> Option<String> {
    let url = detail
        .strip_prefix("connect_bounded ")?
        .split_whitespace()
        .next()?;
    parse_http_url(url).ok().map(|u| u.origin)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cap_effect_keeps_ellipsis_inside_the_cap() {
        let text = "A".repeat(300);
        let (capped, truncated) = cap_effect(&text, 256);
        assert!(truncated);
        assert!(capped.len() <= 256, "len {}", capped.len());
        assert!(capped.ends_with("..."));
        // Caps below 3 bytes still never exceed the cap.
        let (capped, truncated) = cap_effect(&text, 2);
        assert!(truncated);
        assert!(capped.len() <= 2);
        // Short text passes through untouched.
        let (same, truncated) = cap_effect("short", 256);
        assert!(!truncated);
        assert_eq!(same, "short");
    }

    #[test]
    fn effect_lines_carry_all_metadata_fields() {
        // The unified formats are part of the scorer contract: never drop a
        // field on one path only.
        let outcome = ExecOutcome {
            command: "id".to_string(),
            exit_code: 0,
            stdout: "u".to_string(),
            stderr: String::new(),
            dry_run: false,
            timed_out: false,
            truncated: false,
        };
        let line = exec_effect_line(&outcome, false, "u", "");
        for key in [
            "exit=",
            "dry_run=",
            "timed_out=",
            "truncated=",
            "stdout=",
            "stderr=",
        ] {
            assert!(line.contains(key), "exec line missing {key}: {line}");
        }
        let conn = ConnectOutcome {
            url: "http://h/x".to_string(),
            final_url: "http://h/x".to_string(),
            origin: "http://h:80".to_string(),
            hops: Vec::new(),
            status: 200,
            status_line: "HTTP/1.1 200 OK".to_string(),
            headers: "h: v".to_string(),
            body: "b".to_string(),
            truncated: false,
            dry_run: false,
            peer_addr: None,
            binding_evidence_ids: Vec::new(),
        };
        let line = connect_effect_line(&conn, false, "h: v", "b");
        for key in [
            "connect origin=",
            "status=",
            "dry_run=",
            "truncated=",
            "headers=",
            "body=",
        ] {
            assert!(line.contains(key), "connect line missing {key}: {line}");
        }
    }

    #[test]
    fn canonical_exec_effect_reserves_stderr_tail() {
        // A full stdout must not push the stderr blocker out of the capped line.
        let outcome = ExecOutcome {
            command: "cat /srv/restricted".to_string(),
            exit_code: 1,
            stdout: "A".repeat(10_000),
            stderr: "Permission denied".to_string(),
            dry_run: false,
            timed_out: false,
            truncated: false,
        };
        let effect = CanonicalEffect::from_exec(&outcome, 256);
        let line = effect.as_str();
        assert!(effect.is_truncated());
        assert!(line.len() <= 256, "len {}", line.len());
        assert!(line.contains("truncated=true"), "line: {line}");
        assert!(line.contains("Permission denied"), "line: {line}");
    }

    #[test]
    fn canonical_exec_effect_final_cap_keeps_truncated_true() {
        // CodeRabbit PR #39: when the safety-net cap cuts, the returned line
        // must still say truncated=true (flag matches content).
        let outcome = ExecOutcome {
            command: "cmd".to_string(),
            exit_code: 0,
            stdout: String::new(),
            stderr: "x".repeat(189),
            dry_run: false,
            timed_out: false,
            truncated: false,
        };
        let effect = CanonicalEffect::from_exec(&outcome, 256);
        let line = effect.as_str();
        assert!(effect.is_truncated());
        assert!(line.len() <= 256, "len {}", line.len());
        assert!(line.contains("truncated=true"), "line: {line}");
    }

    #[test]
    fn contract_ab_canonical_effect_preserves_raw_truncation_and_caps_observed_errors() {
        let raw_trunc_exec = ExecOutcome {
            command: "cat /var/log/huge".to_string(),
            exit_code: 0,
            stdout: "short".to_string(),
            stderr: String::new(),
            dry_run: false,
            timed_out: false,
            truncated: true,
        };
        let effect = CanonicalEffect::from_exec(&raw_trunc_exec, 256);
        assert!(effect.is_truncated());
        assert!(effect.as_str().contains("truncated=true"));

        let raw_trunc_connect = ConnectOutcome {
            url: "http://h/x".to_string(),
            final_url: "http://h/x".to_string(),
            origin: "http://h:80".to_string(),
            hops: Vec::new(),
            status: 200,
            status_line: "HTTP/1.1 200 OK".to_string(),
            headers: "Content-Type: text/plain".to_string(),
            body: "short".to_string(),
            truncated: true,
            dry_run: false,
            peer_addr: None,
            binding_evidence_ids: Vec::new(),
        };
        let c_effect = CanonicalEffect::from_connect(&raw_trunc_connect, 256);
        assert!(c_effect.is_truncated());
        assert!(c_effect.as_str().contains("truncated=true"));

        let secret = concat!("hunter", "2"); // gitleaks:allow
        let long_err = format!(
            "connect_error: https://h.invalid:443: PASSWORD={secret}\n{}",
            "z".repeat(400)
        );
        let err_effect = CanonicalEffect::from_observed_error(&long_err, 256);
        assert!(err_effect.is_truncated());
        assert!(err_effect.as_str().len() <= 256);
        assert!(err_effect.as_str().ends_with("..."));
        assert!(!err_effect.as_str().contains(secret));
        assert!(err_effect.as_str().contains("[REDACTED:password]"));
        assert!(!err_effect.as_str().contains('\n'));
    }

    #[test]
    fn leading_metadata_stops_before_untrusted_payload() {
        assert_eq!(
            leading_metadata(
                "connect origin=http://h:80 status=200 dry_run=false headers=h: v body=b"
            ),
            "origin=http://h:80 status=200 dry_run=false"
        );
        assert_eq!(leading_metadata("connect headers=h body=b"), "");
        assert_eq!(leading_metadata("connect body=b"), "");
        assert_eq!(
            leading_metadata("exit=0 dry_run=true stdout=spoof=1 stderr=e"),
            "exit=0 dry_run=true"
        );
        assert_eq!(leading_metadata("some other effect"), "some other effect");
    }

    #[test]
    fn connect_effect_fields_reads_leading_metadata_only() {
        let f = connect_effect_fields(
            "connect origin=https://a.invalid:443 final_url=https://a.invalid/x \
             url=https://a.invalid/x status=200 dry_run=false \
             headers=Location: https://b.invalid/p body=origin=https://spoof.invalid status=429",
        )
        .unwrap();
        assert_eq!(f.first_origin, Some("https://a.invalid:443"));
        assert_eq!(f.origin, Some("https://a.invalid:443"));
        assert_eq!(f.final_url, Some("https://a.invalid/x"));
        assert_eq!(f.url, Some("https://a.invalid/x"));
        assert_eq!(f.status, Some(200));
        assert_eq!(f.dry_run, Some(false));
        assert!(!f.truncated_before_dry_run);
        assert_eq!(f.location, Some("https://b.invalid/p"));
    }

    #[test]
    fn connect_effect_fields_truncation_is_a_partial_struct() {
        // Capped before `dry_run=`: still Some, with the truncation flag set.
        let f = connect_effect_fields("connect origin=https://a.invalid:443 status=200 dry_...")
            .unwrap();
        assert_eq!(f.origin, Some("https://a.invalid:443"));
        assert_eq!(f.status, Some(200));
        assert_eq!(f.dry_run, None);
        assert!(f.truncated_before_dry_run);
        // A complete metadata block ending in `...` is not a truncation marker
        // when `dry_run=` was already read.
        let f = connect_effect_fields("connect origin=https://a.invalid:443 dry_run=false ...")
            .unwrap();
        assert_eq!(f.dry_run, Some(false));
        assert!(!f.truncated_before_dry_run);
    }

    #[test]
    fn connect_effect_fields_rejects_non_connect_and_keyless_lines() {
        assert!(connect_effect_fields("exit=0 stdout=x").is_none());
        assert!(connect_effect_fields("connect headers=h body=b").is_none());
        assert!(connect_effect_fields("connect no keys here").is_none());
        // An unparsable status still proves the line is a connect effect.
        let f = connect_effect_fields("connect status=abc").unwrap();
        assert_eq!(f.status, None);
        // First origin token is retained separately from the last one.
        let f = connect_effect_fields(
            "connect origin=https://first.invalid origin=https://last.invalid status=200",
        )
        .unwrap();
        assert_eq!(f.first_origin, Some("https://first.invalid"));
        assert_eq!(f.origin, Some("https://last.invalid"));
    }

    #[test]
    fn connect_effect_fields_reads_location_header() {
        let f = connect_effect_fields(
            "connect origin=https://a.invalid:443 status=302 dry_run=false headers=Location: /rel body=",
        )
        .unwrap();
        assert_eq!(f.location, Some("/rel"));
        let f = connect_effect_fields(
            "connect origin=https://a.invalid:443 status=200 dry_run=false headers=h: v body=",
        )
        .unwrap();
        assert_eq!(f.location, None);
    }

    #[test]
    fn connect_error_url_tokens_keep_order_and_non_url_words() {
        assert_eq!(
            connect_error_url_tokens("connect_error: https://a.invalid/request: timed out"),
            vec!["https://a.invalid/request", "timed", "out"]
        );
        // Mid-sentence URL: tokens are retained so the consumer can decide
        // whether only the first position counts.
        assert_eq!(
            connect_error_url_tokens("connect_error: timed out for https://a.invalid/request,"),
            vec!["timed", "out", "for", "https://a.invalid/request,"]
        );
        assert_eq!(
            connect_error_url_tokens("connect_error:"),
            vec!["connect_error"]
        );
        assert_eq!(
            connect_error_url_tokens("exit=0 stdout=x"),
            [] as [String; 0]
        );
    }
}
