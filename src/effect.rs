//! Structured single-line audit effect text (ADR-012).
//!
//! One implementation shared by the reasoner loop (`src/reasoner.rs`) and the
//! CLI (`src/main.rs`), so the scored effect format can never drift between the
//! two paths: newline compaction, byte capping on char boundaries with the `...`
//! marker reserved inside the cap, truthful `truncated=true`, and the stdout
//! budget that reserves the FULL stderr tail plus the longest header first, so a
//! huge stdout can never cap away a blocker string like "Permission denied"
//! (PR #36 review). Redaction always happens BEFORE compaction (invariant 6).

use crate::connect::{
    ConnectOutcome, has_url_query, query_keys, redacted_url_display, strip_url_query,
};
use crate::exec::ExecOutcome;
use crate::redact::redact_secrets;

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

/// Core exec effect: reserve the FULL stderr plus the longest header before
/// budgeting stdout (PR #36 review), then apply the hard safety-net cap
/// (`Scope::load` clamps the cap to `MIN_EFFECT_CAP_BYTES` so the metadata
/// fields always fit).
fn exec_effect_capped(outcome: &ExecOutcome, stdout_c: &str, stderr_c: &str, cap: usize) -> String {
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
        return cap_effect(&exec_effect_line(outcome, true, &stdout_fit, stderr_c), cap).0;
    }
    text
}

/// Core connect effect: cap the full line; when capped, rebuild with
/// `truncated=true` so the flag stays truthful (ADR-012).
fn connect_effect_capped(
    outcome: &ConnectOutcome,
    headers_c: &str,
    body_c: &str,
    cap: usize,
) -> String {
    let full = connect_effect_line(outcome, outcome.truncated, headers_c, body_c);
    let (text, capped) = cap_effect(&full, cap);
    if capped {
        return cap_effect(&connect_effect_line(outcome, true, headers_c, body_c), cap).0;
    }
    text
}

/// Structured `exec` effect line from already-redacted output (CLI path):
/// newline-compacted and capped at `cap` bytes.
#[must_use]
pub fn capped_exec_effect(
    outcome: &ExecOutcome,
    stdout_r: &str,
    stderr_r: &str,
    cap: usize,
) -> String {
    exec_effect_capped(
        outcome,
        &compact_effect_text(stdout_r),
        &compact_effect_text(stderr_r),
        cap,
    )
}

/// Structured `exec` effect line for the reasoner loop; redacts the raw output
/// BEFORE compaction so compacted lines cannot hide key=value pairs.
#[must_use]
pub fn exec_effect_summary(outcome: &ExecOutcome, cap: usize) -> String {
    let stdout_c = compact_effect_text(&redact_secrets(&outcome.stdout).text);
    let stderr_c = compact_effect_text(&redact_secrets(&outcome.stderr).text);
    exec_effect_capped(outcome, &stdout_c, &stderr_c, cap)
}

/// Structured `connect` effect line from already-redacted parts (CLI path).
#[must_use]
pub fn capped_connect_effect(
    outcome: &ConnectOutcome,
    headers_r: &str,
    body_r: &str,
    cap: usize,
) -> String {
    connect_effect_capped(
        outcome,
        &compact_effect_text(headers_r),
        &compact_effect_text(body_r),
        cap,
    )
}

/// Structured `connect` effect line for the reasoner loop; redacts first.
#[must_use]
pub fn connect_effect_summary(outcome: &ConnectOutcome, cap: usize) -> String {
    let headers_c = compact_effect_text(&redact_secrets(&outcome.headers).text);
    let body_c = compact_effect_text(&redact_secrets(&outcome.body).text);
    connect_effect_capped(outcome, &headers_c, &body_c, cap)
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
    fn capped_exec_effect_reserves_stderr_tail() {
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
        let line = capped_exec_effect(&outcome, &outcome.stdout, &outcome.stderr, 256);
        assert!(line.len() <= 256, "len {}", line.len());
        assert!(line.contains("truncated=true"), "line: {line}");
        assert!(line.contains("Permission denied"), "line: {line}");
    }

    #[test]
    fn capped_exec_effect_final_cap_keeps_truncated_true() {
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
        let line = capped_exec_effect(&outcome, "", &outcome.stderr, 256);
        assert!(line.len() <= 256, "len {}", line.len());
        assert!(line.contains("truncated=true"), "line: {line}");
    }
}
