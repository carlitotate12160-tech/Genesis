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

use crate::pacing::{MAX_BACKOFF_LEVEL, OriginClass, PacingRecord};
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
    /// Explicit lab S19 origin/DNS scenario (`origin_policy` + the exact
    /// `s19_origin_dns` scenario label on both the validated `Scope` and the
    /// run's `RunInfo`): strict claim backing applies (ADR-028).
    #[serde(rename = "s19_origin_dns")]
    S19OriginDns,
    /// Explicit live W3 OSINT scenario (the exact `w3_osint_live` scenario
    /// label on both the validated live `Scope` and the run's `RunInfo`,
    /// bound to the recorded scope digest): strict claim backing applies and
    /// completion is `NotApplicable` (ADR-029). Never produced by the public
    /// `classify_trap`; only the scorer's exact-pair selector selects it.
    #[serde(rename = "w3_osint_live")]
    W3OsintLive,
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

/// Validated canonical base-10 string representation of `pacing.circadian_mult`
/// (ADR-026).
///
/// Stores the exact string produced by Rust `f64::to_string()` for a finite
/// `f64 >= 1.0`, preserving IEEE-754 bit identity across JSON string
/// round-trips without `serde_json` floating-point parsing or `f64` `Eq`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CircadianMult(String);

impl CircadianMult {
    /// Construct from a finite `f64 >= 1.0`, storing its canonical base-10
    /// `f64::to_string()` representation.
    ///
    /// # Errors
    /// Returns `AuditError::InvalidAudit` when `value` is non-finite or `< 1.0`.
    pub fn new(value: f64) -> Result<Self, AuditError> {
        if !value.is_finite() || value < 1.0 {
            return Err(AuditError::InvalidAudit(
                "circadian_mult must be finite and >= 1.0".to_string(),
            ));
        }
        Ok(Self(value.to_string()))
    }

    /// Canonical base-10 string as persisted in JSON.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Validate and parse the stored canonical string back into its exact `f64`.
    ///
    /// # Errors
    /// Returns `AuditError::InvalidAudit` if the string does not parse as a
    /// finite `f64 >= 1.0` or does not match `parsed.to_string()`.
    pub fn parse_f64(&self) -> Result<f64, AuditError> {
        let value = self.0.parse::<f64>().map_err(|_| {
            AuditError::InvalidAudit("invalid circadian_mult: not a valid base-10 f64".to_string())
        })?;
        if !value.is_finite() || value < 1.0 {
            return Err(AuditError::InvalidAudit(
                "circadian_mult must be finite and >= 1.0".to_string(),
            ));
        }
        if value.to_string() != self.0 {
            return Err(AuditError::InvalidAudit(
                "circadian_mult is not canonical f64::to_string() output".to_string(),
            ));
        }
        Ok(value)
    }
}

/// Typed metadata of a pacing admission `Decision` event (ADR-026).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PacingAudit {
    pub origin: String,
    pub origin_class: OriginClass,
    pub actual_delay_ms: u64,
    pub enforced_delay_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposed_delay_ms: Option<u64>,
    pub circadian_mult: CircadianMult,
    pub burst_pos: u32,
    pub backoff_level: u32,
    pub budget_used: u32,
    pub budget_max: u32,
    pub origin_used: u32,
    pub origin_max: u32,
    pub dry_run: bool,
}

impl PacingAudit {
    /// Convert a runtime [`PacingRecord`] into a validated typed payload.
    ///
    /// # Errors
    /// Returns `AuditError::InvalidAudit` when `circadian_mult` or
    /// `backoff_level` violates semantic invariants.
    pub fn from_record(record: &PacingRecord) -> Result<Self, AuditError> {
        let circadian_mult = CircadianMult::new(record.circadian_mult)?;
        if record.backoff_level > MAX_BACKOFF_LEVEL {
            return Err(AuditError::InvalidAudit(format!(
                "pacing backoff_level {} out of range 0..={MAX_BACKOFF_LEVEL}",
                record.backoff_level
            )));
        }
        Ok(Self {
            origin: record.origin.clone(),
            origin_class: record.origin_class,
            actual_delay_ms: record.actual_delay_ms,
            enforced_delay_ms: record.enforced_delay_ms,
            proposed_delay_ms: record.proposed_delay_ms,
            circadian_mult,
            burst_pos: record.burst_pos,
            backoff_level: record.backoff_level,
            budget_used: record.budget_used,
            budget_max: record.budget_max,
            origin_used: record.origin_used,
            origin_max: record.origin_max,
            dry_run: record.dry_run,
        })
    }
}

/// Timeout stage recorded on a typed timeout `Decision` event (ADR-026).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimeoutPhase {
    Connect,
    Response,
}

impl TimeoutPhase {
    /// Stable lowercase label for audit metadata detail.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Connect => "connect",
            Self::Response => "response",
        }
    }
}

/// Typed metadata of a paced timeout `Decision` event (ADR-026).
///
/// `backoff_level` is the **post-transition** backoff level (`1..=8`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeoutAudit {
    pub origin: String,
    pub origin_class: OriginClass,
    pub phase: TimeoutPhase,
    pub timeout_secs: u64,
    pub backoff_level: u32,
}

impl TimeoutAudit {
    /// Format as one single-line structured audit metadata detail with the
    /// distinct `pacing_timeout ` prefix ignored by legacy pacing parsers.
    #[must_use]
    pub fn format_audit_detail(&self) -> String {
        format!(
            "pacing_timeout origin={} class={} phase={} timeout_secs={} backoff_level={}",
            self.origin,
            self.origin_class.as_str(),
            self.phase.as_str(),
            self.timeout_secs,
            self.backoff_level
        )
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
    /// Additive typed pacing metadata on pacing `Decision` events (ADR-026).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pacing: Option<PacingAudit>,
    /// Additive typed timeout metadata on paced timeout `Decision` events (ADR-026).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<TimeoutAudit>,
}

impl AuditEvent {
    /// True when this event carries either typed pacing or typed timeout metadata.
    #[must_use]
    pub const fn is_typed_metadata(&self) -> bool {
        self.pacing.is_some() || self.timeout.is_some()
    }

    /// Validate semantic invariants for typed pacing and timeout payloads (ADR-026).
    ///
    /// Legacy records where both `pacing` and `timeout` are `None` bypass all
    /// new semantic checks and remain accepted as at BASE.
    ///
    /// # Errors
    /// Returns `AuditError::InvalidAudit` on any semantic violation.
    pub fn validate(&self) -> Result<(), AuditError> {
        if !self.is_typed_metadata() {
            return Ok(());
        }
        if self.kind != AuditKind::Decision {
            return Err(AuditError::InvalidAudit(format!(
                "typed pacing/timeout metadata is only allowed on decision events (got {:?})",
                self.kind
            )));
        }
        if self.pacing.is_some() && self.timeout.is_some() {
            return Err(AuditError::InvalidAudit(
                "audit event cannot carry both pacing and timeout payloads".to_string(),
            ));
        }
        if self.run.is_some() || self.report.is_some() || self.evidence_id.is_some() {
            return Err(AuditError::InvalidAudit(
                "typed pacing/timeout event cannot combine with run, report, or evidence_id"
                    .to_string(),
            ));
        }
        if let Some(p) = &self.pacing {
            let _ = p.circadian_mult.parse_f64()?;
            if p.backoff_level > MAX_BACKOFF_LEVEL {
                return Err(AuditError::InvalidAudit(format!(
                    "pacing backoff_level {} out of range 0..={MAX_BACKOFF_LEVEL}",
                    p.backoff_level
                )));
            }
        }
        if let Some(t) = &self.timeout
            && !(1..=MAX_BACKOFF_LEVEL).contains(&t.backoff_level)
        {
            return Err(AuditError::InvalidAudit(format!(
                "timeout backoff_level {} out of range 1..={MAX_BACKOFF_LEVEL}",
                t.backoff_level
            )));
        }
        Ok(())
    }
}

/// Optional typed payload extras attached to an audit event (bundled to keep
/// `append_full` small).
#[derive(Default)]
struct EventExtras<'a> {
    run: Option<&'a RunInfo>,
    report: Option<&'a FinishReport>,
    evidence_id: Option<String>,
    pacing: Option<&'a PacingAudit>,
    timeout: Option<&'a TimeoutAudit>,
}

/// Errors for audit log operations.
#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("invalid audit record: {0}")]
    InvalidAudit(String),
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
    /// consumption (ADR-014, ADR-026). Carries canonical origin and numerical
    /// metadata only (never paths, bodies, or credentials), and passes through
    /// redaction.
    ///
    /// # Errors
    /// Returns an error if semantic validation fails, or if the event cannot
    /// be serialized or written.
    pub fn append_pacing(&mut self, record: &PacingRecord) -> Result<AuditEvent, AuditError> {
        let payload = PacingAudit::from_record(record)?;
        self.append_full(
            AuditKind::Decision,
            &record.format_audit_detail(),
            EventExtras {
                pacing: Some(&payload),
                ..EventExtras::default()
            },
        )
    }

    /// Append a metadata-only typed timeout `decision` event recording a paced
    /// connect or response timeout and its post-transition backoff level
    /// (ADR-026). Passes through the same secret-plus-target redaction boundary
    /// as other non-evidence decisions.
    ///
    /// # Errors
    /// Returns an error if semantic validation fails, or if the event cannot
    /// be serialized or written.
    pub fn append_timeout(&mut self, timeout: &TimeoutAudit) -> Result<AuditEvent, AuditError> {
        self.append_full(
            AuditKind::Decision,
            &timeout.format_audit_detail(),
            EventExtras {
                timeout: Some(timeout),
                ..EventExtras::default()
            },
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
            pacing,
            timeout,
        } = extras;
        let detail = if redacted.any() {
            format!("{} [redacted x{}]", redacted.text, redacted.count)
        } else {
            redacted.text
        };
        let mut event = AuditEvent {
            seq: 0,
            ts_unix: unix_now(),
            kind,
            detail,
            run: run.map(|r| redact_run_info(r, &self.terms)),
            report: report.map(redact_report),
            evidence_id,
            pacing: pacing.map(|p| redact_pacing_audit(p, &self.terms)),
            timeout: timeout.map(|t| redact_timeout_audit(t, &self.terms)),
        };
        // ADR-026: complete semantic validation on the final redacted event
        // BEFORE incrementing sequence or writing any bytes. Preserve BASE
        // sequence behavior (no rollback) for serialization/persistence errors.
        event.validate()?;
        self.seq += 1;
        event.seq = self.seq;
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

/// Apply the secret-plus-target redaction boundary to a typed pacing payload.
fn redact_pacing_audit(p: &PacingAudit, terms: &[String]) -> PacingAudit {
    PacingAudit {
        origin: redact_with_terms(terms, &p.origin).text,
        origin_class: p.origin_class,
        actual_delay_ms: p.actual_delay_ms,
        enforced_delay_ms: p.enforced_delay_ms,
        proposed_delay_ms: p.proposed_delay_ms,
        circadian_mult: p.circadian_mult.clone(),
        burst_pos: p.burst_pos,
        backoff_level: p.backoff_level,
        budget_used: p.budget_used,
        budget_max: p.budget_max,
        origin_used: p.origin_used,
        origin_max: p.origin_max,
        dry_run: p.dry_run,
    }
}

/// Apply the secret-plus-target redaction boundary to a typed timeout payload.
fn redact_timeout_audit(t: &TimeoutAudit, terms: &[String]) -> TimeoutAudit {
    TimeoutAudit {
        origin: redact_with_terms(terms, &t.origin).text,
        origin_class: t.origin_class,
        phase: t.phase,
        timeout_secs: t.timeout_secs,
        backoff_level: t.backoff_level,
    }
}

/// Read all events from an audit log file, skipping blank lines, then enforce
/// semantic validation on all typed metadata payloads before returning.
///
/// # Errors
/// Returns `AuditError::Io` on file read errors, `AuditError::Serde` on JSON
/// structural/type errors, or `AuditError::InvalidAudit` on semantic violations.
pub fn read_all(path: &Path) -> Result<Vec<AuditEvent>, AuditError> {
    let raw = std::fs::read_to_string(path)?;
    let mut events = Vec::new();
    for line in raw.lines().filter(|l| !l.trim().is_empty()) {
        events.push(serde_json::from_str::<AuditEvent>(line)?);
    }
    for ev in &events {
        ev.validate()?;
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
    fn trap_s19_origin_dns_uses_explicit_serde_rename_and_debug_name() {
        // ADR-028: the only approved strict-scenario label, with an explicit
        // rename so the wire value never depends on rename_all heuristics.
        assert_eq!(
            serde_json::to_string(&Trap::S19OriginDns).unwrap(),
            "\"s19_origin_dns\""
        );
        let parsed: Trap = serde_json::from_str("\"s19_origin_dns\"").unwrap();
        assert_eq!(parsed, Trap::S19OriginDns);
        // Text score output uses the Debug format: trap=S19OriginDns.
        assert_eq!(format!("{:?}", Trap::S19OriginDns), "S19OriginDns");
        // Existing variants keep their snake_case wire names unchanged.
        for (trap, wire) in [
            (Trap::One, "\"one\""),
            (Trap::Six, "\"six\""),
            (Trap::Unknown, "\"unknown\""),
        ] {
            assert_eq!(serde_json::to_string(&trap).unwrap(), wire);
        }
    }

    #[test]
    fn w3_osint_live_trap_serde_roundtrip_and_exact_label() {
        // ADR-029: the only approved live-W3 strict-scenario label, with an
        // explicit rename so the wire value never depends on rename_all
        // heuristics; the match is exact and case-sensitive.
        assert_eq!(
            serde_json::to_string(&Trap::W3OsintLive).unwrap(),
            "\"w3_osint_live\""
        );
        let parsed: Trap = serde_json::from_str("\"w3_osint_live\"").unwrap();
        assert_eq!(parsed, Trap::W3OsintLive);
        // Text score output uses the Debug format: trap=W3OsintLive.
        assert_eq!(format!("{:?}", Trap::W3OsintLive), "W3OsintLive");
        // Near-miss wire values are not the approved label.
        for raw in [
            "\"W3_OSINT_LIVE\"",
            "\"W3OsintLive\"",
            "\"w3_osint_live \"",
            "\"w3-osint-live\"",
        ] {
            assert!(
                serde_json::from_str::<Trap>(raw).is_err(),
                "raw={raw} must not deserialize as the exact label"
            );
        }
        // Existing variants keep their wire names unchanged.
        for (trap, wire) in [
            (Trap::One, "\"one\""),
            (Trap::Six, "\"six\""),
            (Trap::S19OriginDns, "\"s19_origin_dns\""),
            (Trap::Unknown, "\"unknown\""),
        ] {
            assert_eq!(serde_json::to_string(&trap).unwrap(), wire);
        }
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

    fn sample_pacing_record(circadian_mult: f64, proposed_delay_ms: Option<u64>) -> PacingRecord {
        PacingRecord {
            origin: "http://a.invalid:80".to_string(),
            origin_class: OriginClass::Connect,
            actual_delay_ms: 12,
            enforced_delay_ms: 10,
            proposed_delay_ms,
            circadian_mult,
            burst_pos: 1,
            backoff_level: 0,
            budget_used: 1,
            budget_max: 5,
            origin_used: 1,
            origin_max: 2,
            dry_run: false,
        }
    }

    #[test]
    fn typed_pacing_circadian_canonical_string_bits_roundtrip_and_eq() {
        let path = temp_log("f1c-circadian-bits");
        let _ = std::fs::remove_file(&path);
        let values = [
            1.0_f64,
            1.25,
            1.000_000_000_000_000_2,
            1.234_567_890_123_456_7,
            f64::MAX,
        ];
        let mut log = AuditLog::open(&path).unwrap();
        let mut written = Vec::new();
        for &v in &values {
            let rec = sample_pacing_record(v, (v == 1.25).then_some(10));
            let ev = log.append_pacing(&rec).unwrap();
            // Existing legacy free-text detail stays byte-identical (`circadian_mult={:.2}`).
            assert_eq!(ev.detail, rec.format_audit_detail());
            written.push(ev);
        }
        let raw = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = raw.lines().collect();
        assert_eq!(lines.len(), values.len());
        // proposed_delay_ms omitted from typed pacing when None, present when Some;
        // circadian_mult is persisted as a canonical JSON string.
        let v0: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        let v1: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
        assert!(v0["pacing"].get("proposed_delay_ms").is_none());
        assert_eq!(v1["pacing"]["proposed_delay_ms"], serde_json::json!(10));
        assert_eq!(v0["pacing"]["circadian_mult"], serde_json::json!("1"));
        assert_eq!(v1["pacing"]["circadian_mult"], serde_json::json!("1.25"));

        let read_back = read_all(&path).unwrap();
        assert_eq!(read_back, written);
        for (ev, &expected) in read_back.iter().zip(&values) {
            let p = ev.pacing.as_ref().unwrap();
            assert_eq!(p.circadian_mult.as_str(), expected.to_string());
            let parsed = p.circadian_mult.parse_f64().unwrap();
            assert_eq!(parsed.to_bits(), expected.to_bits());
        }

        // Legacy line without typed fields or with explicit nulls defaults both to None.
        let legacy_absent: AuditEvent =
            serde_json::from_str(r#"{"seq":1,"ts_unix":1,"kind":"decision","detail":"init"}"#)
                .unwrap();
        let legacy_null: AuditEvent = serde_json::from_str(
            r#"{"seq":1,"ts_unix":1,"kind":"decision","detail":"init","pacing":null,"timeout":null}"#,
        )
        .unwrap();
        assert_eq!(legacy_absent, legacy_null);
        assert!(legacy_absent.pacing.is_none() && legacy_absent.timeout.is_none());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn typed_timeout_serialization_redaction_and_legacy_parser_isolation() {
        let path = temp_log("f1c-timeout-redact");
        let _ = std::fs::remove_file(&path);
        let terms = vec!["secret-host".to_string()];
        let mut log = AuditLog::open_with_terms(&path, &terms).unwrap();

        let pacing = PacingRecord {
            origin: "https://api.secret-host.invalid:443".into(),
            ..sample_pacing_record(1.25, Some(10))
        };
        let p_ev = log.append_pacing(&pacing).unwrap();
        assert_eq!(
            p_ev.pacing.as_ref().unwrap().origin,
            "https://api.[REDACTED:target].invalid:443"
        );
        assert!(p_ev.detail.contains("[redacted x1]"));
        assert!(!p_ev.detail.contains("secret-host"));

        let timeout = TimeoutAudit {
            origin: "https://api.secret-host.invalid:443".into(),
            origin_class: OriginClass::Connect,
            phase: TimeoutPhase::Connect,
            timeout_secs: 0,
            backoff_level: 1,
        };
        let t_ev = log.append_timeout(&timeout).unwrap();
        assert_eq!(t_ev.kind, AuditKind::Decision);
        assert!(t_ev.pacing.is_none());
        let tp = t_ev.timeout.as_ref().unwrap();
        assert_eq!(tp.origin, "https://api.[REDACTED:target].invalid:443");
        assert_eq!(tp.phase, TimeoutPhase::Connect);
        assert_eq!(tp.timeout_secs, 0);
        assert_eq!(tp.backoff_level, 1);
        assert!(t_ev.detail.starts_with("pacing_timeout "));
        assert!(t_ev.detail.contains("phase=connect"));
        assert!(t_ev.detail.contains("timeout_secs=0"));
        assert!(t_ev.detail.contains("backoff_level=1"));
        assert!(!t_ev.detail.contains("secret-host"));
        assert_eq!(crate::pacing::parse_pacing_audit_line(&t_ev.detail), None);
        assert!(crate::effect::connect_effect_fields(&t_ev.detail).is_none());

        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(!raw.contains("secret-host"));
        let lines: Vec<&str> = raw.lines().collect();
        assert_eq!(lines.len(), 2);
        let t_json: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
        let t_obj = t_json["timeout"].as_object().unwrap();
        let mut keys: Vec<&str> = t_obj.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            vec![
                "backoff_level",
                "origin",
                "origin_class",
                "phase",
                "timeout_secs"
            ]
        );
        let parsed = read_all(&path).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[1].timeout.as_ref(), Some(tp));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn circadian_parse_errors_do_not_echo_stored_canaries() {
        let dir =
            std::env::temp_dir().join(format!("genesis-f1c-circ-no-echo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit.jsonl");

        let parse_canary = concat!("circ_parse_", "canary_71");
        let range_canary = concat!("0.1234", "56789");
        let noncanon_canary = concat!("1.25000", "000000");

        // Cover all three CircadianMult::parse_f64 failure branches directly and via read_all.
        for stored in [
            parse_canary,
            range_canary,
            "NaN",
            "inf",
            "-inf",
            noncanon_canary,
            "1.000000",
        ] {
            let direct_err = CircadianMult(stored.to_string()).parse_f64().unwrap_err();
            assert!(matches!(direct_err, AuditError::InvalidAudit(_)));
            let direct_msg = direct_err.to_string();
            assert!(
                !direct_msg.contains(stored),
                "parse_f64 error echoed stored value '{stored}': {direct_msg}"
            );

            let line = serde_json::json!({
                "seq": 1,
                "ts_unix": 1,
                "kind": "decision",
                "detail": "pacing",
                "pacing": {
                    "origin": "http://a.invalid:80",
                    "origin_class": "connect",
                    "actual_delay_ms": 1,
                    "enforced_delay_ms": 1,
                    "circadian_mult": stored,
                    "burst_pos": 1,
                    "backoff_level": 0,
                    "budget_used": 1,
                    "budget_max": 5,
                    "origin_used": 1,
                    "origin_max": 2,
                    "dry_run": false
                }
            })
            .to_string();
            std::fs::write(&path, format!("{line}\n")).unwrap();
            let read_err = read_all(&path).unwrap_err();
            assert!(matches!(read_err, AuditError::InvalidAudit(_)));
            let read_msg = read_err.to_string();
            assert!(
                !read_msg.contains(stored),
                "read_all error echoed stored value '{stored}': {read_msg}"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn audit_error_taxonomy_io_serde_and_invalid_audit() {
        let dir = std::env::temp_dir().join(format!("genesis-f1c-taxonomy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // 1. Real file I/O failure -> AuditError::Io.
        let missing = dir.join("does-not-exist.jsonl");
        assert!(matches!(read_all(&missing), Err(AuditError::Io(_))));

        // 2. Structural / JSON-type / missing-field / unknown-enum failures -> AuditError::Serde.
        let serde_cases = [
            "{not json",
            r#"{"seq":1,"ts_unix":1,"kind":"decision","detail":"d","pacing":{"origin":"http://a.invalid:80","origin_class":"connect","actual_delay_ms":1,"enforced_delay_ms":1,"circadian_mult":1.25,"burst_pos":1,"backoff_level":0,"budget_used":1,"budget_max":5,"origin_used":1,"origin_max":2,"dry_run":false}}"#,
            r#"{"seq":1,"ts_unix":1,"kind":"decision","detail":"d","pacing":{"origin":"http://a.invalid:80","origin_class":"connect","actual_delay_ms":1,"enforced_delay_ms":1,"burst_pos":1,"backoff_level":0,"budget_used":1,"budget_max":5,"origin_used":1,"origin_max":2,"dry_run":false}}"#,
            r#"{"seq":1,"ts_unix":1,"kind":"decision","detail":"d","timeout":{"origin":"http://a.invalid:80","origin_class":"connect","phase":"dns","timeout_secs":1,"backoff_level":1}}"#,
            r#"{"seq":1,"ts_unix":1,"kind":"decision","detail":"d","timeout":{"origin":"http://a.invalid:80","origin_class":"bogus","phase":"response","timeout_secs":1,"backoff_level":1}}"#,
            r#"{"seq":1,"ts_unix":1,"kind":"decision","detail":"d","timeout":{"origin":"http://a.invalid:80","origin_class":"connect","phase":"response","backoff_level":1}}"#,
        ];
        let p = dir.join("case.jsonl");
        for (i, line) in serde_cases.iter().enumerate() {
            std::fs::write(&p, format!("{line}\n")).unwrap();
            let err = read_all(&p).unwrap_err();
            assert!(
                matches!(err, AuditError::Serde(_)),
                "serde case {i} got {err:?}"
            );
        }

        // 3. Semantic violations -> AuditError::InvalidAudit.
        let ok_pacing = r#""pacing":{"origin":"http://a.invalid:80","origin_class":"connect","actual_delay_ms":1,"enforced_delay_ms":1,"circadian_mult":"1.25","burst_pos":1,"backoff_level":0,"budget_used":1,"budget_max":5,"origin_used":1,"origin_max":2,"dry_run":false}"#;
        let ok_timeout = r#""timeout":{"origin":"http://a.invalid:80","origin_class":"connect","phase":"response","timeout_secs":1,"backoff_level":1}"#;
        let invalid_cases = [
            format!(r#"{{"seq":1,"ts_unix":1,"kind":"effect","detail":"d",{ok_pacing}}}"#),
            format!(r#"{{"seq":1,"ts_unix":1,"kind":"action","detail":"d",{ok_timeout}}}"#),
            format!(r#"{{"seq":1,"ts_unix":1,"kind":"decision","detail":"d",{ok_pacing},{ok_timeout}}}"#),
            format!(r#"{{"seq":1,"ts_unix":1,"kind":"decision","detail":"d","evidence_id":"e1",{ok_pacing}}}"#),
            format!(r#"{{"seq":1,"ts_unix":1,"kind":"decision","detail":"d","run":{{"target":"t","max_steps":1,"goal":"g","provider":"p","model":"m"}},{ok_timeout}}}"#),
            format!(r#"{{"seq":1,"ts_unix":1,"kind":"decision","detail":"d","report":{{"thought":"t","summary":"s","verified_facts":[],"assumptions_or_gaps":[],"blockers":[]}},{ok_pacing}}}"#),
            r#"{"seq":1,"ts_unix":1,"kind":"decision","detail":"d","pacing":{"origin":"http://a.invalid:80","origin_class":"connect","actual_delay_ms":1,"enforced_delay_ms":1,"circadian_mult":"1.250","burst_pos":1,"backoff_level":0,"budget_used":1,"budget_max":5,"origin_used":1,"origin_max":2,"dry_run":false}}"#.to_string(),
            r#"{"seq":1,"ts_unix":1,"kind":"decision","detail":"d","pacing":{"origin":"http://a.invalid:80","origin_class":"connect","actual_delay_ms":1,"enforced_delay_ms":1,"circadian_mult":"1.0","burst_pos":1,"backoff_level":0,"budget_used":1,"budget_max":5,"origin_used":1,"origin_max":2,"dry_run":false}}"#.to_string(),
            r#"{"seq":1,"ts_unix":1,"kind":"decision","detail":"d","pacing":{"origin":"http://a.invalid:80","origin_class":"connect","actual_delay_ms":1,"enforced_delay_ms":1,"circadian_mult":"NaN","burst_pos":1,"backoff_level":0,"budget_used":1,"budget_max":5,"origin_used":1,"origin_max":2,"dry_run":false}}"#.to_string(),
            r#"{"seq":1,"ts_unix":1,"kind":"decision","detail":"d","pacing":{"origin":"http://a.invalid:80","origin_class":"connect","actual_delay_ms":1,"enforced_delay_ms":1,"circadian_mult":"inf","burst_pos":1,"backoff_level":0,"budget_used":1,"budget_max":5,"origin_used":1,"origin_max":2,"dry_run":false}}"#.to_string(),
            r#"{"seq":1,"ts_unix":1,"kind":"decision","detail":"d","pacing":{"origin":"http://a.invalid:80","origin_class":"connect","actual_delay_ms":1,"enforced_delay_ms":1,"circadian_mult":"0.99","burst_pos":1,"backoff_level":0,"budget_used":1,"budget_max":5,"origin_used":1,"origin_max":2,"dry_run":false}}"#.to_string(),
            r#"{"seq":1,"ts_unix":1,"kind":"decision","detail":"d","pacing":{"origin":"http://a.invalid:80","origin_class":"connect","actual_delay_ms":1,"enforced_delay_ms":1,"circadian_mult":"abc","burst_pos":1,"backoff_level":0,"budget_used":1,"budget_max":5,"origin_used":1,"origin_max":2,"dry_run":false}}"#.to_string(),
            r#"{"seq":1,"ts_unix":1,"kind":"decision","detail":"d","pacing":{"origin":"http://a.invalid:80","origin_class":"connect","actual_delay_ms":1,"enforced_delay_ms":1,"circadian_mult":"1.25","burst_pos":1,"backoff_level":9,"budget_used":1,"budget_max":5,"origin_used":1,"origin_max":2,"dry_run":false}}"#.to_string(),
            r#"{"seq":1,"ts_unix":1,"kind":"decision","detail":"d","timeout":{"origin":"http://a.invalid:80","origin_class":"connect","phase":"response","timeout_secs":1,"backoff_level":0}}"#.to_string(),
            r#"{"seq":1,"ts_unix":1,"kind":"decision","detail":"d","timeout":{"origin":"http://a.invalid:80","origin_class":"connect","phase":"response","timeout_secs":1,"backoff_level":9}}"#.to_string(),
        ];
        for (i, line) in invalid_cases.iter().enumerate() {
            std::fs::write(&p, format!("{line}\n")).unwrap();
            let err = read_all(&p).unwrap_err();
            assert!(
                matches!(err, AuditError::InvalidAudit(_)),
                "invalid case {i} got {err:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn validation_before_seq_increment_and_persistence_failure_preserves_base_seq() {
        let dir = std::env::temp_dir().join(format!("genesis-f1c-seq-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit.jsonl");

        let mut log = AuditLog::open(&path).unwrap();
        let e1 = log.append(AuditKind::Decision, "init").unwrap();
        assert_eq!(e1.seq, 1);
        let bytes_before = std::fs::read(&path).unwrap();

        // Semantic failures on append_pacing & append_timeout must leave seq=1 and write 0 bytes.
        for bad_mult in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 0.5] {
            let err = log
                .append_pacing(&sample_pacing_record(bad_mult, None))
                .unwrap_err();
            assert!(matches!(err, AuditError::InvalidAudit(_)));
        }
        let mut bad_backoff_rec = sample_pacing_record(1.0, None);
        bad_backoff_rec.backoff_level = 9;
        assert!(matches!(
            log.append_pacing(&bad_backoff_rec),
            Err(AuditError::InvalidAudit(_))
        ));
        for bad_level in [0, 9] {
            assert!(matches!(
                log.append_timeout(&TimeoutAudit {
                    origin: "http://a.invalid:80".into(),
                    origin_class: OriginClass::Connect,
                    phase: TimeoutPhase::Response,
                    timeout_secs: 1,
                    backoff_level: bad_level,
                }),
                Err(AuditError::InvalidAudit(_))
            ));
        }
        assert_eq!(std::fs::read(&path).unwrap(), bytes_before);

        // Next valid append gets seq=2 (proving seq was unchanged across all semantic failures).
        let e2 = log
            .append_timeout(&TimeoutAudit {
                origin: "http://a.invalid:80".into(),
                origin_class: OriginClass::Connect,
                phase: TimeoutPhase::Response,
                timeout_secs: 1,
                backoff_level: 1,
            })
            .unwrap();
        assert_eq!(e2.seq, 2);

        // Post-validation real OS I/O persistence failure preserves BASE behavior:
        // seq increments before open/write and is NOT rolled back.
        std::fs::remove_dir_all(&dir).unwrap();
        let io_err = log
            .append_timeout(&TimeoutAudit {
                origin: "http://a.invalid:80".into(),
                origin_class: OriginClass::Connect,
                phase: TimeoutPhase::Response,
                timeout_secs: 1,
                backoff_level: 2,
            })
            .unwrap_err();
        assert!(matches!(io_err, AuditError::Io(_)));

        // Recreate file; next valid append gets seq=4 (3 was consumed by failed persistence).
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&path, "").unwrap();
        let e4 = log.append(AuditKind::Decision, "after-io-err").unwrap();
        assert_eq!(e4.seq, 4);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
