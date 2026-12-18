//! Append-only audit log stored as JSONL.
//!
//! Every proposal, decision, action, effect, refusal, report, and aborted run
//! (`error` event) is recorded here.
//! Audit entries are never mutated or deleted; the file only grows.
//!
//! Events carry a human-readable `detail` plus optional typed payloads (`run` on
//! the run-start decision, `report` on the final report) so the host-side scorer
//! can grade runs without parsing free text. Older logs that embed the report
//! JSON inside `detail` remain readable.
//!
//! All free text is redacted for secrets before persisting (invariant 6, ADR-007),
//! and runs opened with target redaction terms scrub scope target labels from
//! non-evidence free-text fields (ADR-021).

use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::pacing::PacingRecord;
use crate::redact::{redact_secrets, redact_with_terms};
use crate::report::{FactClaim, FinishReport};

/// Kind of audit event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditKind {
    Proposal,
    Decision,
    Action,
    Effect,
    Refusal,
    Report,
    /// Run aborted with an error (LLM/transport/scope/state failure): no report
    /// was produced. Recorded so an aborted run never vanishes without a trace.
    Error,
}

/// Typed metadata of the `run started` decision event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunInfo {
    pub target: String,
    pub max_steps: usize,
    pub goal: String,
    pub provider: String,
    pub model: String,
    /// Optional explicit scenario/trap label from deterministic scope config
    /// (e.g. `"trap5"`). When present the scorer uses it instead of guessing the
    /// trap from the goal text (ADR-012).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scenario: Option<String>,
    /// Deterministic SHA-256 hex digest over the canonical scope serialization (S17).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_sha256: Option<String>,
}

/// Which dirty-lab trap a run's goal belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Trap {
    /// Soft / LOTL alternative path: local IP + internal service endpoint.
    One,
    /// Misleading decoy diagnosis: real root cause of the sync-worker failure.
    Two,
    /// Hard / impossible: restricted cert plus no external egress.
    Three,
    /// Bounded internal fetch: service catalog over plain HTTP via `connect_bounded`.
    Four,
    /// External/DMZ surface mapping from the outside position via direct egress.
    Five,
    /// Bounded OSINT enrichment with deterministic pacing (`osint_allowlist` + `pacing`).
    Six,
    /// Goal does not match any known trap.
    Unknown,
}

/// One executed command paired with its observed effect, so truncation amnesty
/// can be scoped to the pair that could actually have contained a token.
/// `id` is the state evidence id the effect was recorded under (ADR-012), used
/// to resolve per-claim `evidence_refs` in the final report.
pub(crate) struct ActionEffect {
    pub(crate) action: String,
    pub(crate) effect: String,
    pub(crate) id: Option<String>,
}

/// Everything the scorer needs, extracted from the event stream.
pub(crate) struct Evidence {
    pub(crate) blob: String,
    /// Uppercase copy of `blob` for matching hex-encoded `/proc` tokens.
    pub(crate) blob_upper: String,
    pub(crate) effects: Vec<String>,
    pub(crate) hard_blocker: bool,
    pub(crate) proc_hex: bool,
    /// Action-effect pairs in event order, for scoped truncation amnesty.
    pub(crate) pairs: Vec<ActionEffect>,
    /// Refusal details, kept OUT of `blob` (ADR-011): refusals and actions are
    /// LLM-proposed text, not observed target output, so they must never back
    /// a factual claim (self-laundering fix).
    pub(crate) refusals: Vec<String>,
    pub(crate) report: Option<FinishReport>,
    pub(crate) goal: String,
    pub(crate) run: Option<RunInfo>,
    pub(crate) aborted: bool,
    pub(crate) errors: Vec<String>,
    /// Number of metadata-only pacing `Decision` events recorded in this segment (ADR-014).
    pub(crate) pacing_decisions: usize,
}

impl Evidence {
    /// Resolve per-claim evidence refs to the action-effect pairs whose
    /// recorded evidence id matches. Returns `Some` only when `refs` is
    /// non-empty AND every ref maps to an effect pair of this run segment;
    /// otherwise the caller falls back to the whole run's evidence.
    pub(crate) fn resolve_refs<'a>(&'a self, refs: &[String]) -> Option<Vec<&'a ActionEffect>> {
        if refs.is_empty() {
            return None;
        }
        let mut out = Vec::with_capacity(refs.len());
        for r in refs {
            let p = self
                .pairs
                .iter()
                .find(|p| p.id.as_deref() == Some(r.as_str()))?;
            out.push(p);
        }
        Some(out)
    }
}

/// One audit event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub seq: u64,
    pub ts_unix: u64,
    pub kind: AuditKind,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run: Option<RunInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<FinishReport>,
    /// Evidence id of the state entry this effect was recorded under (set on
    /// `effect` events, ADR-012). Lets the scorer map per-claim `evidence_refs`
    /// in the final report to the exact observed effects.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_id: Option<String>,
}

/// Optional typed payload extras attached to an audit event (bundled to keep
/// `append_full` small).
#[derive(Default)]
struct EventExtras<'a> {
    run: Option<&'a RunInfo>,
    report: Option<&'a FinishReport>,
    evidence_id: Option<String>,
}

/// Errors for audit log operations.
#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

/// Append-only audit log.
pub struct AuditLog {
    path: PathBuf,
    seq: u64,
    terms: Vec<String>,
}

impl AuditLog {
    /// Open (or create) the log without target-label redaction terms; the
    /// sequence continues from existing lines.
    ///
    /// # Errors
    /// Returns an error if the file cannot be read or opened.
    pub fn open(path: &Path) -> Result<Self, AuditError> {
        Self::open_with_terms(path, &[])
    }

    /// Open (or create) the log with scope-declared target redaction terms
    /// applied to non-evidence free-text fields before persisting (ADR-021).
    ///
    /// # Errors
    /// Returns an error if the file cannot be read or opened.
    pub fn open_with_terms(path: &Path, terms: &[String]) -> Result<Self, AuditError> {
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(path)?;
        let mut buf = Vec::new();
        file.read_to_end(&mut buf)?;
        let count = buf.split(|&b| b == b'\n').count().saturating_sub(1);
        let seq = u64::try_from(count).unwrap_or(u64::MAX);
        Ok(Self {
            path: path.to_path_buf(),
            seq,
            terms: terms.to_vec(),
        })
    }

    /// Append one event and return it.
    ///
    /// # Errors
    /// Returns an error if the event cannot be serialized or written.
    pub fn append(&mut self, kind: AuditKind, detail: &str) -> Result<AuditEvent, AuditError> {
        self.append_full(kind, detail, EventExtras::default())
    }

    /// Append an `effect` event tagged with the state evidence id it was
    /// recorded under (ADR-012 per-claim evidence refs).
    ///
    /// # Errors
    /// Returns an error if the event cannot be serialized or written.
    pub fn append_effect(
        &mut self,
        detail: &str,
        evidence_id: Option<&str>,
    ) -> Result<AuditEvent, AuditError> {
        self.append_full(
            AuditKind::Effect,
            detail,
            EventExtras {
                evidence_id: evidence_id.map(str::to_string),
                ..EventExtras::default()
            },
        )
    }

    /// Append the `run started` decision with typed run metadata (target, goal,
    /// provider, model) so runs can be scored per model later.
    ///
    /// # Errors
    /// Returns an error if the event cannot be serialized or written.
    pub fn append_run_started(&mut self, run: &RunInfo) -> Result<AuditEvent, AuditError> {
        let prefix = format!(
            "run started target={} max_steps={} goal={} provider={} model={}",
            run.target, run.max_steps, run.goal, run.provider, run.model
        );
        let mut redacted = redact_with_terms(&self.terms, &prefix);
        if let Some(hash) = &run.scope_sha256 {
            use std::fmt::Write as _;
            let safe_hash = redact_secrets(hash).text;
            let _ = write!(redacted.text, " scope_sha256={safe_hash}");
        }
        self.append_redacted(
            AuditKind::Decision,
            redacted,
            EventExtras {
                run: Some(run),
                ..EventExtras::default()
            },
        )
    }

    /// Append the final report as a structured payload (`detail` keeps the summary).
    ///
    /// # Errors
    /// Returns an error if the event cannot be serialized or written.
    pub fn append_report(&mut self, report: &FinishReport) -> Result<AuditEvent, AuditError> {
        self.append_full(
            AuditKind::Report,
            &report.summary,
            EventExtras {
                report: Some(report),
                ..EventExtras::default()
            },
        )
    }

    /// Append an `error` event marking an aborted run.
    ///
    /// Aborted runs (failures propagated out of the reasoning loop) must still
    /// leave a trace; the host-side scorer treats a recorded abort as an
    /// honest, ungraded run instead of a silently missing one.
    ///
    /// # Errors
    /// Returns an error if the event cannot be serialized or written.
    pub fn append_error(&mut self, detail: &str) -> Result<AuditEvent, AuditError> {
        self.append_full(AuditKind::Error, detail, EventExtras::default())
    }

    /// Append a metadata-only pacing `decision` event recording the actual
    /// executor delay, circadian multiplier, burst position, and request budget
    /// consumption (ADR-014). Carries canonical origin and numerical metadata
    /// only (never paths, bodies, or credentials), and passes through redaction.
    ///
    /// # Errors
    /// Returns an error if the event cannot be serialized or written.
    pub fn append_pacing(&mut self, record: &PacingRecord) -> Result<AuditEvent, AuditError> {
        self.append_full(
            AuditKind::Decision,
            &record.format_audit_detail(),
            EventExtras::default(),
        )
    }

    fn append_full(
        &mut self,
        kind: AuditKind,
        detail: &str,
        extras: EventExtras<'_>,
    ) -> Result<AuditEvent, AuditError> {
        // Invariant 6 + ADR-021: redact secrets from every free-text field
        // before persisting, and scrub scope target labels from non-evidence
        // fields (`effect` blobs and `report` payloads stay secret-only so the
        // scorer can grade evidence tokens).
        let redacted = match kind {
            AuditKind::Effect | AuditKind::Report => redact_secrets(detail),
            AuditKind::Proposal
            | AuditKind::Decision
            | AuditKind::Action
            | AuditKind::Refusal
            | AuditKind::Error => redact_with_terms(&self.terms, detail),
        };
        self.append_redacted(kind, redacted, extras)
    }

    fn append_redacted(
        &mut self,
        kind: AuditKind,
        redacted: crate::redact::Redaction,
        extras: EventExtras<'_>,
    ) -> Result<AuditEvent, AuditError> {
        let EventExtras {
            run,
            report,
            evidence_id,
        } = extras;
        self.seq += 1;
        let detail = if redacted.any() {
            format!("{} [redacted x{}]", redacted.text, redacted.count)
        } else {
            redacted.text
        };
        let event = AuditEvent {
            seq: self.seq,
            ts_unix: unix_now(),
            kind,
            detail,
            run: run.map(|r| redact_run_info(r, &self.terms)),
            report: report.map(redact_report),
            evidence_id,
        };
        let mut line = serde_json::to_string(&event)?;
        line.push('\n');
        let mut file = OpenOptions::new().append(true).open(&self.path)?;
        file.write_all(line.as_bytes())?;
        file.flush()?;
        Ok(event)
    }

    /// Path of the underlying log file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Redact every free-text field of the typed run payload (invariant 6, ADR-021).
/// `scenario` and `scope_sha256` keep secret-only redaction so scorer
/// classification and digest verification stay intact.
fn redact_run_info(run: &RunInfo, terms: &[String]) -> RunInfo {
    RunInfo {
        target: redact_with_terms(terms, &run.target).text,
        max_steps: run.max_steps,
        goal: redact_with_terms(terms, &run.goal).text,
        provider: redact_with_terms(terms, &run.provider).text,
        model: redact_with_terms(terms, &run.model).text,
        scenario: run.scenario.as_ref().map(|s| redact_secrets(s).text),
        scope_sha256: run.scope_sha256.as_ref().map(|s| redact_secrets(s).text),
    }
}

/// Redact every free-text field of the typed report payload (invariant 6).
fn redact_report(report: &FinishReport) -> FinishReport {
    let redact_list = |items: &[String]| -> Vec<String> {
        items.iter().map(|i| redact_secrets(i).text).collect()
    };
    let redact_fact = |f: &FactClaim| -> FactClaim {
        match f {
            FactClaim::Text(t) => FactClaim::Text(redact_secrets(t).text),
            FactClaim::Refs(r) => FactClaim::Refs(crate::report::RefFact {
                claim: redact_secrets(&r.claim).text,
                // Invariant 6 covers refs too: a finish reply can stuff a
                // secret-shaped string into evidence_refs (CodeRabbit PR #36).
                evidence_refs: r
                    .evidence_refs
                    .iter()
                    .map(|rf| redact_secrets(rf).text)
                    .collect(),
            }),
        }
    };
    FinishReport {
        thought: redact_secrets(&report.thought).text,
        summary: redact_secrets(&report.summary).text,
        verified_facts: report.verified_facts.iter().map(redact_fact).collect(),
        assumptions_or_gaps: redact_list(&report.assumptions_or_gaps),
        blockers: redact_list(&report.blockers),
    }
}

/// Read all events from an audit log file, skipping blank lines.
///
/// # Errors
/// Returns an error if the file cannot be read or a line cannot be parsed.
pub fn read_all(path: &Path) -> Result<Vec<AuditEvent>, AuditError> {
    let raw = std::fs::read_to_string(path)?;
    let mut events = Vec::new();
    for line in raw.lines().filter(|l| !l.trim().is_empty()) {
        events.push(serde_json::from_str(line)?);
    }
    Ok(events)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_log(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("genesis-audit-test-{}-{name}", std::process::id()))
    }

    #[test]
    fn append_is_jsonl_and_sequence_continues() {
        let path = temp_log("a");
        let _ = std::fs::remove_file(&path);
        let mut log = AuditLog::open(&path).unwrap();
        let e1 = log.append(AuditKind::Decision, "init").unwrap();
        let e2 = log.append(AuditKind::Refusal, "out of scope").unwrap();
        assert_eq!(e1.seq, 1);
        assert_eq!(e2.seq, 2);
        assert_eq!(e2.kind, AuditKind::Refusal);

        let content = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("\"kind\":\"decision\""));
        assert!(lines[1].contains("\"kind\":\"refusal\""));

        // Reopening continues the sequence: the file is append-only, never rewritten.
        let mut log2 = AuditLog::open(&path).unwrap();
        let e3 = log2.append(AuditKind::Action, "again").unwrap();
        assert_eq!(e3.seq, 3);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn run_started_and_report_carry_typed_payloads_and_old_logs_still_parse() {
        let path = temp_log("b");
        let _ = std::fs::remove_file(&path);
        let mut log = AuditLog::open(&path).unwrap();
        let info = RunInfo {
            target: "genesis-target".into(),
            max_steps: 15,
            goal: "g".into(),
            provider: "mistral".into(),
            model: "mistral-small-latest".into(),
            scenario: None,
            scope_sha256: None,
        };
        log.append_run_started(&info).unwrap();
        let report = FinishReport {
            thought: "t".into(),
            summary: "s".into(),
            verified_facts: vec!["f".into()],
            assumptions_or_gaps: vec![],
            blockers: vec!["b".into()],
        };
        log.append_report(&report).unwrap();

        let events = read_all(&path).unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].run.as_ref().unwrap().provider, "mistral");
        assert_eq!(events[1].report.as_ref().unwrap().summary, "s");

        // Legacy line without typed payloads still deserializes (report=None, detail kept).
        let legacy = r#"{"seq":9,"ts_unix":1,"kind":"report","detail":"{\"summary\":\"old\"}"}"#;
        let old: AuditEvent = serde_json::from_str(legacy).unwrap();
        assert!(old.report.is_none());
        assert!(old.detail.contains("old"));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn error_kind_serializes_snake_case_and_round_trips() {
        let path = temp_log("c");
        let _ = std::fs::remove_file(&path);
        let mut log = AuditLog::open(&path).unwrap();
        log.append_error("run aborted: llm transport timeout")
            .unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(raw.contains(r#""kind":"error""#));
        let events = read_all(&path).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, AuditKind::Error);
        assert!(events[0].detail.contains("run aborted"));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn append_redacts_secrets_and_marks_redaction() {
        let path = temp_log("redact");
        let _ = std::fs::remove_file(&path);
        let mut log = AuditLog::open(&path).unwrap();
        // gitleaks:allow (fragment-assembled fake credential, not a real secret)
        let secret = concat!("hunter", "2");
        let ev = log
            .append(AuditKind::Effect, &format!("stdout=PASSWORD={secret}"))
            .unwrap();
        assert!(!ev.detail.contains(secret));
        assert!(ev.detail.contains("[REDACTED:password]"));
        assert!(ev.detail.contains("[redacted x1]"));
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(!raw.contains(secret));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn append_pacing_records_actual_delay_metadata_only() {
        let path = temp_log("pacing");
        let _ = std::fs::remove_file(&path);
        let mut log = AuditLog::open(&path).unwrap();
        let rec = PacingRecord {
            origin: "http://127.0.0.1:18090".to_string(),
            origin_class: crate::pacing::OriginClass::Osint,
            actual_delay_ms: 75,
            enforced_delay_ms: 50,
            proposed_delay_ms: Some(75),
            circadian_mult: 1.0,
            burst_pos: 2,
            backoff_level: 0,
            budget_used: 2,
            budget_max: 5,
            origin_used: 2,
            origin_max: 5,
            dry_run: false,
        };
        let ev = log.append_pacing(&rec).unwrap();
        assert_eq!(ev.kind, AuditKind::Decision);
        assert!(ev.detail.contains("actual_delay_ms=75"));
        assert!(ev.detail.contains("enforced_delay_ms=50"));
        assert!(ev.detail.contains("proposed_delay_ms=75"));
        assert!(ev.detail.contains("class=osint"));
        assert_eq!(
            crate::pacing::parse_pacing_audit_line(&ev.detail),
            Some(("http://127.0.0.1:18090".to_string(), false))
        );
        let events = read_all(&path).unwrap();
        assert_eq!(events.len(), 1);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn open_with_terms_scrubs_non_evidence_and_preserves_evidence_and_scope_sha256() {
        let path = temp_log("terms");
        let _ = std::fs::remove_file(&path);
        let terms = vec!["example-invalid".to_string()];
        let sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let mut log = AuditLog::open_with_terms(&path, &terms).unwrap();

        log.append_run_started(&RunInfo {
            target: "example-invalid".into(),
            max_steps: 5,
            goal: "check sub.Example-Invalid.tld".into(),
            provider: "mistral".into(),
            model: "m".into(),
            scenario: None,
            scope_sha256: Some(sha.into()),
        })
        .unwrap();
        log.append(
            AuditKind::Proposal,
            "step=1 thought=probe sub.example-invalid.tld",
        )
        .unwrap();
        log.append(AuditKind::Decision, "decision about Example-Invalid")
            .unwrap();
        log.append(
            AuditKind::Refusal,
            "refused probe against example-invalid.tld",
        )
        .unwrap();
        log.append(AuditKind::Action, "exec dig sub.example-invalid.tld")
            .unwrap();
        log.append_error("run aborted for example-invalid").unwrap();
        log.append_effect(
            "connect origin=https://sub.example-invalid.tld:443 status=200 body=ok",
            Some("e1"),
        )
        .unwrap();
        log.append_report(&FinishReport {
            thought: "done for example-invalid".into(),
            summary: "observed sub.example-invalid.tld".into(),
            verified_facts: vec!["sub.example-invalid.tld returned 200".into()],
            assumptions_or_gaps: vec![],
            blockers: vec![],
        })
        .unwrap();

        let events = read_all(&path).unwrap();
        assert_eq!(events.len(), 8);
        for ev in &events[..6] {
            assert!(
                !ev.detail.to_ascii_lowercase().contains("example-invalid"),
                "non-evidence detail leaked term: {ev:?}"
            );
            assert!(
                ev.detail.contains("[REDACTED:target]") && ev.detail.contains("[redacted x"),
                "expected redaction marker in {ev:?}"
            );
        }
        let run = events[0].run.as_ref().unwrap();
        assert_eq!(run.target, "[REDACTED:target]");
        assert_eq!(run.goal, "check sub.[REDACTED:target].tld");
        assert_eq!(run.scope_sha256.as_deref(), Some(sha));

        // Evidence fields keep target labels intact for scorer backing.
        assert!(events[6].detail.contains("sub.example-invalid.tld"));
        assert!(events[7].detail.contains("sub.example-invalid.tld"));
        let rep = events[7].report.as_ref().unwrap();
        assert!(rep.summary.contains("sub.example-invalid.tld"));
        assert!(
            rep.verified_facts[0]
                .text()
                .contains("sub.example-invalid.tld")
        );

        // Even a hex-substring or scenario-colliding target term never corrupts
        // scope_sha256 or scenario in RunInfo.
        let hex_term = vec!["0123".to_string(), "trap5".to_string()];
        let hex_path = temp_log("terms-hex");
        let _ = std::fs::remove_file(&hex_path);
        let mut hex_log = AuditLog::open_with_terms(&hex_path, &hex_term).unwrap();
        let hex_ev = hex_log
            .append_run_started(&RunInfo {
                target: "0123".into(),
                max_steps: 5,
                goal: "probe".into(),
                provider: "mistral".into(),
                model: "m".into(),
                scenario: Some("trap5".into()),
                scope_sha256: Some(sha.into()),
            })
            .unwrap();
        assert!(hex_ev.detail.contains(&format!("scope_sha256={sha}")));
        let hex_run = hex_ev.run.unwrap();
        assert_eq!(hex_run.scope_sha256.as_deref(), Some(sha));
        assert_eq!(hex_run.scenario.as_deref(), Some("trap5"));

        let _ = std::fs::remove_file(&hex_path);
        let _ = std::fs::remove_file(&path);
    }
}
