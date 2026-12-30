//! Host-side recon metrics computation: ATT&CK coverage and stealth compliance
//! (ADR-015, measuring ADR-014 pacing enforcement).
//!
//! Pure deterministic functions over `&[AuditEvent]` and `Option<&Scope>`:
//! zero network I/O, zero filesystem I/O, zero external dependencies.
//!
//! Output structs and column formatters carry only technique IDs, counts,
//! limits, and boolean flags â€” never URLs, origins, paths, or secrets
//! (invariant 6).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::audit::{AuditEvent, AuditKind};
use crate::effect::{
    ConnectEffectFields, connect_effect_fields, connect_error_url_tokens, leading_metadata,
    parse_connect_action_origin,
};
use crate::pacing::{OriginClass, PacingFields, parse_pacing_decision};
use crate::redact::redact_terms;
use crate::scope::Scope;
use crate::url::parse_http_url;

/// Static host-side ATT&CK mapping keyed by `OriginClass` (ADR-015).
///
/// `T1595` (Active Scanning) is intentionally reserved for a future
/// active-light action class and is never emitted for `Connect` or `Osint`.
const ATTACK_MAPPING: &[(OriginClass, &[&str])] = &[
    // Gather Victim Network Information
    (OriginClass::Connect, &["T1590"]),
    // Search Open Websites/Domains + Search Open Technical Databases
    (OriginClass::Osint, &["T1593", "T1596"]),
];

/// Rolling burst window duration in seconds (half-open `[t, t + 60)`).
const BURST_WINDOW_SECS: u64 = 60;

/// Network-capable binaries executed via `exec` (or `docker exec <ctr> <bin>`).
///
/// Classification for scoring only, NOT a blocklist (ADR-019).
const NETWORK_EXEC_BINARIES: &[&str] = &[
    "dig",
    "nslookup",
    "host",
    "curl",
    "wget",
    "nc",
    "ncat",
    "socat",
    "ping",
    "ping6",
    "traceroute",
    "tracepath",
    "whois",
    "openssl",
    "getent",
    "resolvectl",
    "avahi-resolve",
];

/// Sentinel binary name for `exec` actions whose program-position token was
/// term-redacted by ADR-021 redaction (ADR-019 fail-closed counting).
const REDACTED_EXEC_PROGRAM: &str = "<redacted-program>";

/// Host-side count of executed network-capable `exec` actions in one run
/// segment (ADR-019: classification for scoring only, NOT a blocklist).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecNetActions {
    /// Total network-capable `exec` actions observed in this segment.
    pub total: u32,
    /// Per-binary count breakdown (sorted alphabetically by binary name).
    #[serde(default)]
    pub per_binary: BTreeMap<String, u32>,
}

/// Host-side ATT&CK recon technique coverage derived from live allowlisted
/// `connect_bounded` activity in one run segment (ADR-015).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageMetrics {
    /// Sorted, deduplicated ATT&CK technique IDs attempted (e.g. `["T1590"]`,
    /// `["T1593", "T1596"]`). Dry-run, refused, and non-allowlisted requests
    /// are excluded.
    pub techniques: Vec<String>,
    /// True when `scope.json` was missing or unreadable and coverage degraded
    /// to host-recorded pacing metadata only.
    #[serde(default)]
    pub degraded: bool,
}

/// Request-budget limits and compliance flags evaluated against `PacingConfig`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetStatus {
    /// Configured total request budget (`PacingConfig::max_requests`), when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_requests: Option<u32>,
    /// Configured per-origin budget (`PacingConfig::max_requests_per_origin`), when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_requests_per_origin: Option<u32>,
    /// True when `live_requests` exceeded `PacingConfig::max_requests`.
    pub over_total: bool,
    /// True when any single origin exceeded `PacingConfig::max_requests_per_origin`.
    pub over_origin: bool,
}

impl BudgetStatus {
    /// True when either total or per-origin request budget was exceeded.
    #[must_use]
    pub const fn over_budget(&self) -> bool {
        self.over_total || self.over_origin
    }
}

/// Host-side stealth and OPSEC pacing compliance metrics for one run segment
/// (ADR-015, measuring ADR-014 enforcement).
///
/// Carries counts, limits, and boolean flags only â€” never URLs, origins,
/// paths, or secrets (invariant 6).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StealthMetrics {
    /// Live (non-dry-run) `connect_bounded` requests in this segment.
    pub live_requests: u32,
    /// Dry-run `connect_bounded` invocations (never consume budget or coverage).
    pub dry_run_requests: u32,
    /// Number of distinct canonical origins contacted by live requests.
    pub distinct_origins: u32,
    /// Highest live request count directed to any single canonical origin.
    pub max_per_origin_requests: u32,
    /// Configured request-budget limits and over-budget flags.
    #[serde(default)]
    pub budget: BudgetStatus,
    /// Maximum live requests inside any rolling 60-second window `[t, t + 60)`.
    pub burst_max_60s: u32,
    /// Effective 60s rolling burst limit when pacing is present and `burst_size > 0`:
    /// `max(burst_size, ceil(60_000 / min_delay_ms))` when `min_delay_ms > 0`, else `burst_size`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub burst_limit: Option<u32>,
    /// True when `burst_limit` is set and `burst_max_60s > burst_limit`.
    pub burst_violation: bool,
    /// Count of live pacing `Decision` events with `actual_delay_ms < enforced_delay_ms`.
    pub delay_violations: u32,
    /// Maximum `backoff_level` (heat) observed across live pacing `Decision` events.
    pub max_backoff_level: u32,
    /// True when `scope.json` was missing or unreadable, so pacing budgets and
    /// burst thresholds could not be evaluated.
    #[serde(default)]
    pub degraded: bool,
    /// Network-capable `exec` actions observed in this segment (unmetered at
    /// runtime; when `total > 0`, the run cannot claim stealth-clean).
    #[serde(default)]
    pub exec_net_actions: ExecNetActions,
}

impl StealthMetrics {
    /// True when either total or per-origin request budget was exceeded.
    #[must_use]
    pub const fn over_budget(&self) -> bool {
        self.budget.over_budget()
    }

    /// True when metrics are non-degraded and no budget, burst, delay, or
    /// unmetered exec-egress condition was observed.
    #[must_use]
    pub fn is_stealth_clean(&self) -> bool {
        !self.degraded
            && !self.over_budget()
            && !self.burst_violation
            && self.delay_violations == 0
            && self.exec_net_actions.total == 0
    }
}

/// Combined recon metrics for one scored run segment.
pub(super) struct ReconScore {
    pub(super) coverage: CoverageMetrics,
    pub(super) stealth: StealthMetrics,
}

/// Compute ATT&CK coverage and stealth compliance metrics for one run segment.
///
/// When `scope` is `Some`, canonical origins are classified authoritatively via
/// `Scope::classify_connect_origin` (non-allowlisted origins are never mapped)
/// and request/burst budgets are evaluated against `scope.pacing`. When `scope`
/// is `None`, metrics degrade gracefully without failing.
#[must_use]
pub(super) fn compute_recon_metrics(events: &[AuditEvent], scope: Option<&Scope>) -> ReconScore {
    let mut acc = ReconAccumulator::default();

    for ev in events {
        if ev.is_typed_metadata() {
            // ADR-026: classify typed metadata before kind/detail fallback so
            // typed metadata on any kind can never become observed evidence,
            // and typed timeout updates heat only without flushing pending state.
            if ev.kind == AuditKind::Decision
                && ev.run.is_none()
                && ev.report.is_none()
                && ev.evidence_id.is_none()
            {
                match (&ev.pacing, &ev.timeout) {
                    (Some(p), None) => {
                        acc.flush_unmatched_exec_net(scope);
                        let fields = pacing_fields_from_typed(p, ev.ts_unix);
                        if let Some(prev) = acc.pending_pacing.replace(fields) {
                            acc.flush_pacing(&prev);
                        }
                    }
                    (None, Some(t)) => {
                        acc.max_backoff_level = acc.max_backoff_level.max(t.backoff_level);
                    }
                    _ => {}
                }
            }
            continue;
        }
        match ev.kind {
            AuditKind::Decision => {
                acc.flush_unmatched_exec_net(scope);
                if let Some(p) = parse_pacing_decision(&ev.detail, ev.ts_unix)
                    && let Some(prev) = acc.pending_pacing.replace(p)
                {
                    acc.flush_pacing(&prev);
                }
            }
            AuditKind::Action => {
                acc.flush_unmatched_exec_net(scope);
                acc.pending_action_origin = parse_connect_action_origin(&ev.detail);
                acc.pending_exec_net = classify_exec_net_binary(&ev.detail);
            }
            AuditKind::Effect => {
                if is_non_executing_exec_effect(&ev.detail) {
                    acc.pending_exec_net = None;
                } else {
                    acc.flush_confirmed_exec_net();
                }
                if let Some(fields) = connect_effect_fields(&ev.detail) {
                    acc.handle_connect_effect(connect_observation(&fields), ev.ts_unix, scope);
                } else if ev.detail.starts_with("connect_error:") {
                    acc.handle_connect_error(&ev.detail, ev.ts_unix, scope);
                } else {
                    acc.clear_pending();
                }
            }
            AuditKind::Refusal => {
                acc.flush_unmatched_exec_net(scope);
                acc.clear_pending();
            }
            AuditKind::Proposal | AuditKind::Error => {
                // Start of a new proposal or run abort: flush any orphaned
                // pending pacing/action from an earlier step so it can never
                // mispair with a later step's Effect or connect_error.
                acc.flush_unmatched_exec_net(scope);
                acc.clear_pending();
            }
            AuditKind::Report => {
                acc.flush_unmatched_exec_net(scope);
            }
        }
    }

    acc.flush_unmatched_exec_net(scope);
    acc.clear_pending();
    acc.finish(scope)
}

/// Format the `coverage=` score-line value (sorted technique IDs or `"none"`).
#[must_use]
pub(super) fn format_coverage_column(cov: &CoverageMetrics) -> String {
    if cov.techniques.is_empty() {
        "none".to_string()
    } else {
        cov.techniques.join(",")
    }
}

/// Format the `stealth=` score-line value (metadata counts and flags only;
/// never prints URLs, origins, paths, or secrets).
#[must_use]
pub(super) fn format_stealth_column(s: &StealthMetrics) -> String {
    if s.degraded {
        return format!(
            "degraded,reqs:{},origin_max:{},burst60:{},delay_viol:{},heat:{},dry:{}",
            s.live_requests,
            s.max_per_origin_requests,
            s.burst_max_60s,
            s.delay_violations,
            s.max_backoff_level,
            s.dry_run_requests
        );
    }
    let reqs = s.budget.max_requests.map_or_else(
        || s.live_requests.to_string(),
        |max| format!("{}/{max}", s.live_requests),
    );
    let origin_max = s.budget.max_requests_per_origin.map_or_else(
        || s.max_per_origin_requests.to_string(),
        |max| format!("{}/{max}", s.max_per_origin_requests),
    );
    let burst60 = s.burst_limit.map_or_else(
        || s.burst_max_60s.to_string(),
        |lim| format!("{}/{lim}", s.burst_max_60s),
    );
    format!(
        "reqs:{reqs},origin_max:{origin_max},burst60:{burst60},burst_over:{},delay_viol:{},heat:{},dry:{},over_budget:{}",
        s.burst_violation,
        s.delay_violations,
        s.max_backoff_level,
        s.dry_run_requests,
        s.over_budget()
    )
}

/// Format the `exec_net=` score-line column (`0` or `<total>(<bin>=<n>,...)`).
#[must_use]
pub(super) fn format_exec_net_column(e: &ExecNetActions) -> String {
    if e.total == 0 {
        return "0".to_string();
    }
    let breakdown: Vec<String> = e
        .per_binary
        .iter()
        .map(|(bin, count)| format!("{bin}={count}"))
        .collect();
    format!("{}({})", e.total, breakdown.join(","))
}

/// Reason emitted into `RunScore::reasons` when unmetered network-capable
/// `exec` actions were observed (`total > 0`).
#[must_use]
pub(super) fn exec_net_reason(e: &ExecNetActions) -> Option<String> {
    if e.total == 0 {
        return None;
    }
    let breakdown: Vec<String> = e
        .per_binary
        .iter()
        .map(|(bin, count)| format!("{bin}={count}"))
        .collect();
    Some(format!(
        "exec egress unmetered at runtime: {} network exec action(s) ({}); cannot claim stealth-clean",
        e.total,
        breakdown.join(", ")
    ))
}

#[derive(Default)]
struct ReconAccumulator {
    techniques: BTreeSet<&'static str>,
    live_requests: u32,
    dry_run_requests: u32,
    per_origin: BTreeMap<String, u32>,
    live_timestamps: Vec<u64>,
    delay_violations: u32,
    max_backoff_level: u32,
    pending_pacing: Option<PacingFields>,
    pending_action_origin: Option<String>,
    /// True after a live 3xx `connect` `Effect` (from `on_hop`) within the
    /// current step, cleared on non-3xx `Effect`, `Proposal`, `Refusal`, or `Error`.
    step_had_redirect_hop: bool,
    /// Resolved target origin from the most recent live 3xx hop's `Location:`
    /// header in this step, for correlating unpaced failed redirect hops.
    last_redirect_origin: Option<String>,
    pending_exec_net: Option<&'static str>,
    exec_net_total: u32,
    exec_net_per_binary: BTreeMap<String, u32>,
}

impl ReconAccumulator {
    fn flush_confirmed_exec_net(&mut self) {
        if let Some(bin) = self.pending_exec_net.take() {
            self.exec_net_total = self.exec_net_total.saturating_add(1);
            let entry = self.exec_net_per_binary.entry(bin.to_string()).or_insert(0);
            *entry = entry.saturating_add(1);
        }
    }

    fn flush_unmatched_exec_net(&mut self, scope: Option<&Scope>) {
        if scope.is_some_and(|s| s.dry_run) {
            self.pending_exec_net = None;
        } else {
            self.flush_confirmed_exec_net();
        }
    }

    fn clear_pending(&mut self) {
        self.pending_action_origin = None;
        self.step_had_redirect_hop = false;
        self.last_redirect_origin = None;
        if let Some(prev) = self.pending_pacing.take() {
            self.flush_pacing(&prev);
        }
    }

    fn handle_connect_effect(
        &mut self,
        fx: ParsedConnectEffect,
        effect_ts: u64,
        scope: Option<&Scope>,
    ) {
        let action_origin = self.pending_action_origin.take();
        let candidate_origin = fx.origin.as_deref().or(action_origin.as_deref());
        let paired_pacing = match self.pending_pacing.take() {
            Some(p)
                if fx.dry_run.is_none_or(|d| d == p.dry_run)
                    && candidate_origin.is_none_or(|o| {
                        pairing_origin(o, scope) == pairing_origin(&p.origin, scope)
                    }) =>
            {
                Some(p)
            }
            Some(p) => {
                self.flush_pacing(&p);
                None
            }
            None => None,
        };
        let mode = resolve_connect_effect_mode(&fx, paired_pacing.as_ref(), scope);
        let origin = fx
            .origin
            .or(action_origin)
            .or_else(|| paired_pacing.as_ref().map(|p| p.origin.clone()));
        match mode {
            EffectMode::DryRun => {
                self.dry_run_requests = self.dry_run_requests.saturating_add(1);
                self.step_had_redirect_hop = false;
                self.last_redirect_origin = None;
            }
            EffectMode::Unknown => {
                // Metadata was capped before `dry_run=` (and before `status=0`)
                // with no pacing record: fail closed rather than inflating live
                // requests or ATT&CK coverage.
                self.step_had_redirect_hop = false;
                self.last_redirect_origin = None;
            }
            EffectMode::Live => {
                let ts = paired_pacing.as_ref().map_or(effect_ts, |p| p.ts_unix);
                self.record_live_stealth(origin.as_deref(), ts, paired_pacing.as_ref());
                self.record_coverage(
                    origin.as_deref(),
                    paired_pacing.as_ref().and_then(|p| p.origin_class),
                    scope,
                );
                if fx.status.is_some_and(crate::http::is_redirect) {
                    self.step_had_redirect_hop = true;
                    self.last_redirect_origin = fx.redirect_target_origin;
                } else {
                    self.step_had_redirect_hop = false;
                    self.last_redirect_origin = None;
                }
            }
        }
    }

    fn handle_connect_error(&mut self, detail: &str, effect_ts: u64, scope: Option<&Scope>) {
        let action_origin = self.pending_action_origin.take();
        let had_redirect = std::mem::take(&mut self.step_had_redirect_hop);
        let redirect_origin = self.last_redirect_origin.take();
        // When a redirect hop fails on the wire, `reasoner.rs` logs the step's
        // original hop-0 URL in `Action` even though the failing hop was the
        // redirect destination; `had_redirect` lets us pair the destination's
        // pending pacing record once instead of double-counting hop 0.
        let paired_pacing = match self.pending_pacing.take() {
            Some(p)
                if had_redirect
                    || action_origin.as_deref().is_none_or(|o| {
                        pairing_origin(o, scope) == pairing_origin(&p.origin, scope)
                    }) =>
            {
                Some(p)
            }
            Some(p) => {
                self.flush_pacing(&p);
                None
            }
            None => None,
        };
        if paired_pacing.as_ref().is_some_and(|p| p.dry_run) {
            self.dry_run_requests = self.dry_run_requests.saturating_add(1);
            return;
        }
        let origin = paired_pacing
            .as_ref()
            .map(|p| p.origin.clone())
            .or(redirect_origin)
            .or_else(|| had_redirect.then(|| diagnostic_origin(detail)).flatten())
            .or(action_origin);
        let ts = paired_pacing.as_ref().map_or(effect_ts, |p| p.ts_unix);
        self.record_live_stealth(origin.as_deref(), ts, paired_pacing.as_ref());
        self.record_coverage(
            origin.as_deref(),
            paired_pacing.as_ref().and_then(|p| p.origin_class),
            scope,
        );
    }

    /// Flush an unpaired pacing Decision (refused after sleep, or pacing-only
    /// synthetic log). Records stealth/budget compliance without crediting
    /// ATT&CK coverage (coverage requires an observed connect Effect).
    fn flush_pacing(&mut self, p: &PacingFields) {
        if p.dry_run {
            self.dry_run_requests = self.dry_run_requests.saturating_add(1);
        } else {
            self.record_live_stealth(Some(&p.origin), p.ts_unix, Some(p));
        }
    }

    fn record_live_stealth(
        &mut self,
        origin: Option<&str>,
        ts_unix: u64,
        pacing: Option<&PacingFields>,
    ) {
        self.live_requests = self.live_requests.saturating_add(1);
        self.live_timestamps.push(ts_unix);
        if let Some(o) = origin {
            let entry = self.per_origin.entry(o.to_string()).or_insert(0);
            *entry = entry.saturating_add(1);
        }
        if let Some(p) = pacing {
            if let (Some(actual), Some(enforced)) = (p.actual_delay_ms, p.enforced_delay_ms)
                && actual < enforced
            {
                self.delay_violations = self.delay_violations.saturating_add(1);
            }
            if let Some(level) = p.backoff_level {
                self.max_backoff_level = self.max_backoff_level.max(level);
            }
        }
    }

    fn record_coverage(
        &mut self,
        origin: Option<&str>,
        pacing_class: Option<OriginClass>,
        scope: Option<&Scope>,
    ) {
        let class = match scope {
            // Authoritative scope: non-allowlisted origins are never mapped.
            Some(s) => origin.and_then(|o| s.classify_connect_origin(o).ok()),
            // Degraded mode (missing/unreadable scope.json): fall back only to
            // host-recorded pacing class when present.
            None => pacing_class,
        };
        if let Some(c) = class {
            for &tech in techniques_for_class(c) {
                self.techniques.insert(tech);
            }
        }
    }

    fn finish(self, scope: Option<&Scope>) -> ReconScore {
        let distinct_origins = u32::try_from(self.per_origin.len()).unwrap_or(u32::MAX);
        let max_per_origin_requests = self.per_origin.values().copied().max().unwrap_or(0);
        let burst_max_60s = rolling_60s_max_burst(&self.live_timestamps);
        let degraded = scope.is_none();

        let (budget, burst_limit, burst_violation) = match scope.and_then(|s| s.pacing.as_ref()) {
            Some(cfg) => {
                let budget = BudgetStatus {
                    max_requests: Some(cfg.max_requests),
                    max_requests_per_origin: Some(cfg.max_requests_per_origin),
                    over_total: self.live_requests > cfg.max_requests,
                    over_origin: max_per_origin_requests > cfg.max_requests_per_origin,
                };
                let b_limit = if cfg.burst_size > 0 {
                    let delay_cap = if cfg.min_delay_ms > 0 {
                        u32::try_from(60_000u64.div_ceil(cfg.min_delay_ms)).unwrap_or(u32::MAX)
                    } else {
                        cfg.burst_size
                    };
                    Some(cfg.burst_size.max(delay_cap))
                } else {
                    None
                };
                let b_viol = b_limit.is_some_and(|lim| burst_max_60s > lim);
                (budget, b_limit, b_viol)
            }
            None => (BudgetStatus::default(), None, false),
        };

        ReconScore {
            coverage: CoverageMetrics {
                techniques: self.techniques.into_iter().map(str::to_string).collect(),
                degraded,
            },
            stealth: StealthMetrics {
                live_requests: self.live_requests,
                dry_run_requests: self.dry_run_requests,
                distinct_origins,
                max_per_origin_requests,
                budget,
                burst_max_60s,
                burst_limit,
                burst_violation,
                delay_violations: self.delay_violations,
                max_backoff_level: self.max_backoff_level,
                degraded,
                exec_net_actions: ExecNetActions {
                    total: self.exec_net_total,
                    per_binary: self.exec_net_per_binary,
                },
            },
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EffectMode {
    Live,
    DryRun,
    Unknown,
}

fn resolve_connect_effect_mode(
    fx: &ParsedConnectEffect,
    paired_pacing: Option<&PacingFields>,
    scope: Option<&Scope>,
) -> EffectMode {
    if let Some(dry) = fx.dry_run {
        return if dry {
            EffectMode::DryRun
        } else {
            EffectMode::Live
        };
    }
    if let Some(p) = paired_pacing {
        return if p.dry_run {
            EffectMode::DryRun
        } else {
            EffectMode::Live
        };
    }
    // `build_dry_run_outcome` sets `status=0` exclusively; real HTTP responses
    // never emit status 0. Recover unpaced dry-runs capped before `dry_run=`.
    if fx.status == Some(0) {
        return EffectMode::DryRun;
    }
    if fx.truncated_before_dry_run {
        return if scope.is_some_and(|s| s.dry_run) {
            EffectMode::DryRun
        } else {
            EffectMode::Unknown
        };
    }
    // Complete legacy effect without `dry_run=` and with non-zero HTTP status.
    EffectMode::Live
}

struct ParsedConnectEffect {
    origin: Option<String>,
    status: Option<u16>,
    /// `None` when `dry_run=` was absent (legacy format or capped before `dry_run=`).
    dry_run: Option<bool>,
    /// True when the leading metadata slice ended with `...` before `dry_run=` completed.
    truncated_before_dry_run: bool,
    /// Canonical target origin parsed from `Location:` in `headers=` on 3xx hops.
    redirect_target_origin: Option<String>,
}

fn techniques_for_class(class: OriginClass) -> &'static [&'static str] {
    for &(mapped_class, ids) in ATTACK_MAPPING {
        if mapped_class == class {
            return ids;
        }
    }
    &[]
}

/// Convert a typed `PacingAudit` payload into `PacingFields` using the same
/// URL normalization as `parse_pacing_decision` (ADR-026).
fn pacing_fields_from_typed(p: &crate::audit::PacingAudit, ts_unix: u64) -> PacingFields {
    let origin = parse_http_url(&p.origin)
        .ok()
        .map_or_else(|| p.origin.clone(), |u| u.origin);
    PacingFields {
        origin,
        origin_class: Some(p.origin_class),
        actual_delay_ms: Some(p.actual_delay_ms),
        enforced_delay_ms: Some(p.enforced_delay_ms),
        backoff_level: Some(p.backoff_level),
        dry_run: p.dry_run,
        ts_unix,
    }
}

/// Normalize an origin for pacing-`Decision` <-> connect-`Effect` pairing.
/// `Decision`/`Action` lines are written with target labels term-redacted
/// (ADR-021) while `Effect` lines keep the real origin, so both sides are
/// compared in redacted form; without a scope the origin passes through.
fn pairing_origin(origin: &str, scope: Option<&Scope>) -> String {
    match scope {
        Some(s) => redact_terms(&s.targets, origin).text,
        None => origin.to_string(),
    }
}

fn connect_observation(fields: &ConnectEffectFields<'_>) -> ParsedConnectEffect {
    let parse_origin = |raw: &str| parse_http_url(raw).ok().map(|u| u.origin);
    let origin = fields
        .origin
        .and_then(parse_origin)
        .or_else(|| fields.final_url.and_then(parse_origin))
        .or_else(|| fields.url.and_then(parse_origin));
    let redirect_target_origin = fields
        .status
        .filter(|&status| crate::http::is_redirect(status))
        .and(fields.location)
        .and_then(|location| {
            if location.starts_with('/') {
                origin.clone()
            } else {
                parse_origin(location)
            }
        });
    ParsedConnectEffect {
        origin,
        status: fields.status,
        dry_run: fields.dry_run,
        truncated_before_dry_run: fields.truncated_before_dry_run,
        redirect_target_origin,
    }
}

fn diagnostic_origin(detail: &str) -> Option<String> {
    connect_error_url_tokens(detail).iter().find_map(|token| {
        let cleaned = token.trim_end_matches([':', ',', ';', ')', '\'']);
        if cleaned.starts_with("http://") || cleaned.starts_with("https://") {
            parse_http_url(cleaned).ok().map(|url| url.origin)
        } else {
            None
        }
    })
}

/// Maximum number of timestamps falling inside any half-open 60-second window
/// `[t, t + 60)`. Tolerates unsorted timestamps and saturating bounds without
/// overflow or panics.
fn rolling_60s_max_burst(timestamps: &[u64]) -> u32 {
    if timestamps.is_empty() {
        return 0;
    }
    let mut sorted = timestamps.to_vec();
    sorted.sort_unstable();
    let mut max_count: usize = 0;
    let mut left: usize = 0;
    for right in 0..sorted.len() {
        while sorted[right].saturating_sub(sorted[left]) >= BURST_WINDOW_SECS {
            left += 1;
        }
        let window_count = right - left + 1;
        if window_count > max_count {
            max_count = window_count;
        }
    }
    u32::try_from(max_count).unwrap_or(u32::MAX)
}

/// Classify an `AuditKind::Action` event whose command first token (or
/// `docker exec <ctr> <bin>` target) is in `NETWORK_EXEC_BINARIES`.
fn classify_exec_net_binary(detail: &str) -> Option<&'static str> {
    let cmd = detail
        .strip_prefix("exec ")
        .or_else(|| detail.starts_with("docker exec ").then_some(detail))?;
    let mut iter = cmd.split_whitespace();
    let first = iter.next()?;
    let bin = if command_basename(first) == "docker" && iter.next() == Some("exec") {
        let mut skipped_ctr = false;
        let mut take_flag_val = false;
        let mut found = None;
        for tok in iter {
            if take_flag_val {
                take_flag_val = false;
                continue;
            }
            if !skipped_ctr {
                if matches!(
                    tok,
                    "-u" | "--user"
                        | "-w"
                        | "--workdir"
                        | "-e"
                        | "--env"
                        | "--env-file"
                        | "--detach-keys"
                ) {
                    take_flag_val = true;
                    continue;
                }
                if tok.starts_with('-') {
                    continue;
                }
                skipped_ctr = true;
                continue;
            }
            found = Some(tok);
            break;
        }
        found?
    } else {
        first
    };
    // ADR-021: if the program-position token was term-redacted (a target label
    // colliding with the binary name), fail closed and count it as a redacted
    // network exec instead of letting it slip past the ADR-019 contract.
    if bin.contains("[REDACTED:") {
        return Some(REDACTED_EXEC_PROGRAM);
    }
    let base = command_basename(bin);
    NETWORK_EXEC_BINARIES.iter().copied().find(|&b| b == base)
}

fn command_basename(tok: &str) -> &str {
    tok.rsplit('/').next().unwrap_or(tok)
}

/// True when an `Effect` confirms the paired `exec` action never spawned a
/// command: either `exit=... dry_run=true` or an `UnsupportedTransport`
/// `exec_error` (`direct` transport has no remote shell, pre-spawn error).
fn is_non_executing_exec_effect(detail: &str) -> bool {
    if detail.starts_with("exit=") {
        return leading_metadata(detail)
            .split_whitespace()
            .any(|tok| tok == "dry_run=true");
    }
    detail.starts_with("exec_error ")
        && detail
            .rsplit_once("': ")
            .is_some_and(|(_, err)| err.starts_with("transport does not support this operation:"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pacing::PacingConfig;
    use crate::scope::TransportConfig;

    fn ev(seq: u64, ts_unix: u64, kind: AuditKind, detail: &str) -> AuditEvent {
        AuditEvent {
            seq,
            ts_unix,
            kind,
            detail: detail.to_string(),
            run: None,
            report: None,
            evidence_id: None,
            pacing: None,
            timeout: None,
        }
    }

    fn test_pacing(max_requests: u32, max_per_origin: u32, burst_size: u32) -> PacingConfig {
        PacingConfig {
            max_requests,
            max_requests_per_origin: max_per_origin,
            min_delay_ms: 50,
            max_delay_ms: 500,
            pareto_alpha: 1.5,
            burst_size,
            burst_cooldown_multiplier: 2.0,
            backoff_factor: 2.0,
            seed: Some(42),
            circadian: None,
        }
    }

    fn direct_scope(connect: &[&str], osint: &[&str], pacing: Option<PacingConfig>) -> Scope {
        let mut s = Scope::default_lab();
        s.transport = TransportConfig::Direct;
        s.connect_allowlist = connect.iter().map(|x| (*x).to_string()).collect();
        s.osint_allowlist = osint.iter().map(|x| (*x).to_string()).collect();
        s.pacing = pacing;
        s
    }

    #[test]
    fn coverage_maps_connect_and_osint_and_excludes_dry_run_and_non_allowlisted() {
        let scope = direct_scope(
            &["http://127.0.0.1:18080"],
            &["http://127.0.0.1:18090"],
            Some(test_pacing(8, 8, 3)),
        );

        // Connect origin -> T1590.
        let connect_events = vec![
            ev(
                1,
                100,
                AuditKind::Action,
                "connect_bounded http://127.0.0.1:18080/api/v1/status",
            ),
            ev(
                2,
                100,
                AuditKind::Effect,
                "connect origin=http://127.0.0.1:18080 status=200 dry_run=false truncated=false headers= body=ok",
            ),
        ];
        let res = compute_recon_metrics(&connect_events, Some(&scope));
        assert_eq!(res.coverage.techniques, vec!["T1590"]);
        assert!(!res.coverage.degraded);
        assert_eq!(format_coverage_column(&res.coverage), "T1590");

        // OSINT origin -> T1593,T1596.
        let osint_events = vec![
            ev(
                1,
                100,
                AuditKind::Decision,
                "pacing origin=http://127.0.0.1:18090 class=osint actual_delay_ms=60 enforced_delay_ms=60 proposed_delay_ms=none circadian_mult=1.00 burst_pos=1 backoff_level=0 budget=1/8 origin_budget=1/8 dry_run=false",
            ),
            ev(
                2,
                100,
                AuditKind::Action,
                "connect_bounded http://127.0.0.1:18090/osint/v1/ct-logs",
            ),
            ev(
                3,
                100,
                AuditKind::Effect,
                "connect origin=http://127.0.0.1:18090 status=200 dry_run=false truncated=false headers= body=ok",
            ),
        ];
        let res = compute_recon_metrics(&osint_events, Some(&scope));
        assert_eq!(res.coverage.techniques, vec!["T1593", "T1596"]);
        assert_eq!(format_coverage_column(&res.coverage), "T1593,T1596");
        assert_eq!(res.stealth.live_requests, 1);
        assert_eq!(res.stealth.dry_run_requests, 0);

        // Non-allowlisted origin -> NOT mapped even if Effect present.
        let rogue_events = vec![
            ev(
                1,
                100,
                AuditKind::Action,
                "connect_bounded http://127.0.0.1:19999/secret",
            ),
            ev(
                2,
                100,
                AuditKind::Effect,
                "connect origin=http://127.0.0.1:19999 status=200 dry_run=false truncated=false headers= body=ok",
            ),
        ];
        let res = compute_recon_metrics(&rogue_events, Some(&scope));
        assert_eq!(res.coverage.techniques, Vec::<String>::new());
        assert_eq!(format_coverage_column(&res.coverage), "none");

        // Dry-run only -> empty coverage, dry_run_requests=1, live_requests=0.
        let dry_events = vec![
            ev(
                1,
                100,
                AuditKind::Decision,
                "pacing origin=http://127.0.0.1:18090 class=osint actual_delay_ms=0 enforced_delay_ms=60 proposed_delay_ms=none circadian_mult=1.00 burst_pos=1 backoff_level=2 budget=0/8 origin_budget=0/8 dry_run=true",
            ),
            ev(
                2,
                100,
                AuditKind::Action,
                "connect_bounded http://127.0.0.1:18090/osint/v1/ct-logs",
            ),
            ev(
                3,
                100,
                AuditKind::Effect,
                "connect origin=http://127.0.0.1:18090 status=0 dry_run=true truncated=false headers= body=GET /",
            ),
        ];
        let res = compute_recon_metrics(&dry_events, Some(&scope));
        assert_eq!(res.coverage.techniques, Vec::<String>::new());
        assert_eq!(res.stealth.dry_run_requests, 1);
        assert_eq!(res.stealth.live_requests, 0);
        assert_eq!(res.stealth.delay_violations, 0);
        assert_eq!(res.stealth.max_backoff_level, 0);
        assert!(!res.stealth.over_budget());
    }

    #[test]
    fn refused_requests_never_credit_coverage() {
        let scope = direct_scope(
            &["http://127.0.0.1:18080"],
            &["http://127.0.0.1:18090"],
            Some(test_pacing(8, 8, 3)),
        );
        let events = vec![
            ev(
                1,
                100,
                AuditKind::Proposal,
                "step=1 connect_bounded http://127.0.0.1:18090/osint/v1/ct-logs",
            ),
            ev(
                2,
                100,
                AuditKind::Decision,
                "pacing origin=http://127.0.0.1:18090 class=osint actual_delay_ms=60 enforced_delay_ms=60 proposed_delay_ms=none circadian_mult=1.00 burst_pos=1 backoff_level=0 budget=1/8 origin_budget=1/8 dry_run=false",
            ),
            ev(
                3,
                100,
                AuditKind::Refusal,
                "refused step=1 connect_bounded origin=http://127.0.0.1:18090: outside window",
            ),
        ];
        let res = compute_recon_metrics(&events, Some(&scope));
        assert_eq!(res.coverage.techniques, Vec::<String>::new());
        // Committed pacing step still counts in stealth budget accounting.
        assert_eq!(res.stealth.live_requests, 1);
    }

    #[test]
    fn missing_scope_degrades_gracefully() {
        let unpaced_events = vec![
            ev(
                1,
                100,
                AuditKind::Action,
                "connect_bounded http://127.0.0.1:18080/",
            ),
            ev(
                2,
                100,
                AuditKind::Effect,
                "connect origin=http://127.0.0.1:18080 status=200 dry_run=false truncated=false headers= body=ok",
            ),
        ];
        let res = compute_recon_metrics(&unpaced_events, None);
        assert!(res.coverage.degraded);
        assert!(res.stealth.degraded);
        assert_eq!(res.coverage.techniques, Vec::<String>::new());
        assert_eq!(res.stealth.live_requests, 1);
        assert!(format_stealth_column(&res.stealth).starts_with("degraded,"));
    }

    #[test]
    fn rolling_60s_burst_boundary_cases() {
        assert_eq!(rolling_60s_max_burst(&[]), 0);
        assert_eq!(rolling_60s_max_burst(&[100]), 1);
        // 59s apart -> same [t, t+60) window -> burst 2.
        assert_eq!(rolling_60s_max_burst(&[100, 159]), 2);
        // Exactly 60s apart -> separate windows -> burst 1.
        assert_eq!(rolling_60s_max_burst(&[100, 160, 220]), 1);
        // Unsorted input + 4 requests inside 5s -> burst 4.
        assert_eq!(rolling_60s_max_burst(&[205, 100, 201, 203, 204]), 4);
        // Extreme timestamps never overflow.
        assert_eq!(rolling_60s_max_burst(&[0, u64::MAX]), 1);
    }

    #[test]
    fn delay_fidelity_checks_actual_less_than_enforced_only_on_live() {
        let scope = direct_scope(
            &[],
            &["http://127.0.0.1:18090"],
            Some(test_pacing(10, 10, 5)),
        );
        let events = vec![
            // actual == enforced -> OK
            ev(
                1,
                100,
                AuditKind::Decision,
                "pacing origin=http://127.0.0.1:18090 class=osint actual_delay_ms=80 enforced_delay_ms=80 proposed_delay_ms=none circadian_mult=1.00 burst_pos=1 backoff_level=0 budget=1/10 origin_budget=1/10 dry_run=false",
            ),
            // actual > enforced (LLM extra caution) -> OK
            ev(
                2,
                101,
                AuditKind::Decision,
                "pacing origin=http://127.0.0.1:18090 class=osint actual_delay_ms=150 enforced_delay_ms=80 proposed_delay_ms=150 circadian_mult=1.00 burst_pos=2 backoff_level=1 budget=2/10 origin_budget=2/10 dry_run=false",
            ),
            // actual < enforced on live -> VIOLATION
            ev(
                3,
                102,
                AuditKind::Decision,
                "pacing origin=http://127.0.0.1:18090 class=osint actual_delay_ms=40 enforced_delay_ms=80 proposed_delay_ms=none circadian_mult=1.00 burst_pos=3 backoff_level=3 budget=3/10 origin_budget=3/10 dry_run=false",
            ),
            // actual < enforced on dry_run=true -> NOT a violation, NOT heat
            ev(
                4,
                103,
                AuditKind::Decision,
                "pacing origin=http://127.0.0.1:18090 class=osint actual_delay_ms=0 enforced_delay_ms=80 proposed_delay_ms=none circadian_mult=1.00 burst_pos=1 backoff_level=7 budget=3/10 origin_budget=3/10 dry_run=true",
            ),
        ];
        let res = compute_recon_metrics(&events, Some(&scope));
        assert_eq!(res.stealth.live_requests, 3);
        assert_eq!(res.stealth.dry_run_requests, 1);
        assert_eq!(res.stealth.delay_violations, 1);
        assert_eq!(res.stealth.max_backoff_level, 3);
    }

    #[test]
    fn total_budget_per_origin_budget_and_burst_violation_flags() {
        // Total budget = 4, per-origin budget = 2, burst_size = 2.
        // With min_delay_ms = 30_000, burst_limit = max(2, ceil(60_000/30_000)) = 2.
        let mut pacing = test_pacing(4, 2, 2);
        pacing.min_delay_ms = 30_000;
        pacing.max_delay_ms = 30_000;
        let scope = direct_scope(
            &["http://127.0.0.1:18080", "http://127.0.0.1:18081"],
            &[],
            Some(pacing),
        );
        // 3 live requests to origin A within 5s -> over_origin=true,
        // over_total=false, over_budget=true, burst_violation=true.
        let events_origin_over = vec![
            ev(
                1,
                1000,
                AuditKind::Effect,
                "connect origin=http://127.0.0.1:18080 status=200 dry_run=false truncated=false headers= body=ok",
            ),
            ev(
                2,
                1002,
                AuditKind::Effect,
                "connect origin=http://127.0.0.1:18080 status=200 dry_run=false truncated=false headers= body=ok",
            ),
            ev(
                3,
                1004,
                AuditKind::Effect,
                "connect origin=http://127.0.0.1:18080 status=200 dry_run=false truncated=false headers= body=ok",
            ),
        ];
        let res = compute_recon_metrics(&events_origin_over, Some(&scope));
        assert_eq!(res.stealth.live_requests, 3);
        assert_eq!(res.stealth.distinct_origins, 1);
        assert_eq!(res.stealth.max_per_origin_requests, 3);
        assert!(!res.stealth.budget.over_total);
        assert!(res.stealth.budget.over_origin);
        assert!(res.stealth.over_budget());
        assert_eq!(res.stealth.burst_max_60s, 3);
        assert!(res.stealth.burst_violation);

        // 5 live requests spread across 2 origins (3 + 2, 100s apart) -> total
        // over budget, origin A over budget, burst_max_60s = 1 <= 2 (no burst violation).
        let events_total_over = vec![
            ev(
                1,
                100,
                AuditKind::Effect,
                "connect origin=http://127.0.0.1:18080 status=200 dry_run=false truncated=false headers= body=ok",
            ),
            ev(
                2,
                200,
                AuditKind::Effect,
                "connect origin=http://127.0.0.1:18081 status=200 dry_run=false truncated=false headers= body=ok",
            ),
            ev(
                3,
                300,
                AuditKind::Effect,
                "connect origin=http://127.0.0.1:18080 status=200 dry_run=false truncated=false headers= body=ok",
            ),
            ev(
                4,
                400,
                AuditKind::Effect,
                "connect origin=http://127.0.0.1:18081 status=200 dry_run=false truncated=false headers= body=ok",
            ),
            ev(
                5,
                500,
                AuditKind::Effect,
                "connect origin=http://127.0.0.1:18080 status=200 dry_run=false truncated=false headers= body=ok",
            ),
        ];
        let res = compute_recon_metrics(&events_total_over, Some(&scope));
        assert_eq!(res.stealth.live_requests, 5);
        assert_eq!(res.stealth.distinct_origins, 2);
        assert_eq!(res.stealth.max_per_origin_requests, 3);
        assert!(res.stealth.budget.over_total);
        assert!(res.stealth.budget.over_origin);
        assert!(res.stealth.over_budget());
        assert_eq!(res.stealth.burst_max_60s, 1);
        assert!(!res.stealth.burst_violation);
    }

    #[test]
    fn formatted_columns_never_contain_origins_urls_or_paths() {
        let scope = direct_scope(
            &["http://127.0.0.1:18080"],
            &["http://127.0.0.1:18090"],
            Some(test_pacing(8, 8, 3)),
        );
        let events = vec![
            ev(
                1,
                100,
                AuditKind::Action,
                "connect_bounded http://127.0.0.1:18080/secret-path/internal",
            ),
            ev(
                2,
                100,
                AuditKind::Effect,
                "connect origin=http://127.0.0.1:18080 status=200 dry_run=false truncated=false headers= body=secret-body",
            ),
        ];
        let res = compute_recon_metrics(&events, Some(&scope));
        let cov = format_coverage_column(&res.coverage);
        let stealth = format_stealth_column(&res.stealth);
        for s in [&cov, &stealth] {
            assert!(!s.contains("127.0.0.1"), "leaked host in {s}");
            assert!(!s.contains("18080"), "leaked port in {s}");
            assert!(!s.contains("secret"), "leaked path/body in {s}");
            assert!(!s.contains("http://"), "leaked scheme in {s}");
        }
    }

    #[test]
    fn body_spoofing_cannot_fake_dry_run_or_origin_in_connect_effect() {
        let scope = direct_scope(&["http://127.0.0.1:18080"], &[], None);
        let events = vec![ev(
            1,
            100,
            AuditKind::Effect,
            "connect origin=http://127.0.0.1:19999 status=200 dry_run=false truncated=false headers=X-Fake: origin=http://127.0.0.1:18080 body=dry_run=true origin=http://127.0.0.1:18080",
        )];
        let res = compute_recon_metrics(&events, Some(&scope));
        // Origin came from leading metadata (non-allowlisted 19999), not headers/body.
        assert_eq!(res.coverage.techniques, Vec::<String>::new());
        assert_eq!(res.stealth.live_requests, 1);
        assert_eq!(res.stealth.dry_run_requests, 0);
    }

    #[test]
    fn truncated_dry_run_effect_inherits_pacing_dry_run_and_never_credits_coverage() {
        // P1-1 regression: effect capped before `dry_run=true` finishes must
        // inherit `dry_run=true` from its paired pacing Decision.
        let scope = direct_scope(&[], &["http://127.0.0.1:18090"], Some(test_pacing(8, 8, 3)));
        let events = vec![
            ev(
                1,
                100,
                AuditKind::Decision,
                "pacing origin=http://127.0.0.1:18090 class=osint actual_delay_ms=0 enforced_delay_ms=60 proposed_delay_ms=none circadian_mult=1.00 burst_pos=1 backoff_level=0 budget=0/8 origin_budget=0/8 dry_run=true",
            ),
            ev(
                2,
                100,
                AuditKind::Action,
                "connect_bounded http://127.0.0.1:18090/osint/v1/ct-logs",
            ),
            ev(
                3,
                100,
                AuditKind::Effect,
                "connect origin=http://127.0.0.1:18090 status=0 dry...",
            ),
        ];
        let res = compute_recon_metrics(&events, Some(&scope));
        assert_eq!(res.coverage.techniques, Vec::<String>::new());
        assert_eq!(res.stealth.live_requests, 0);
        assert_eq!(res.stealth.dry_run_requests, 1);
    }

    #[test]
    fn connect_error_and_proposal_boundary_prevent_mispairing_and_dry_run_leak() {
        // P1-2 regression: dry-run connect_error does not credit live/coverage,
        // and Proposal clears stale pending pacing from an earlier step.
        let scope = direct_scope(
            &["http://127.0.0.1:18080"],
            &["http://127.0.0.1:18090"],
            Some(test_pacing(8, 8, 3)),
        );
        let dry_err_events = vec![
            ev(
                1,
                100,
                AuditKind::Decision,
                "pacing origin=http://127.0.0.1:18090 class=osint actual_delay_ms=0 enforced_delay_ms=60 proposed_delay_ms=none circadian_mult=1.00 burst_pos=1 backoff_level=0 budget=0/8 origin_budget=0/8 dry_run=true",
            ),
            ev(
                2,
                100,
                AuditKind::Action,
                "connect_bounded http://127.0.0.1:18090/ct",
            ),
            ev(3, 100, AuditKind::Effect, "connect_error: simulated"),
        ];
        let res = compute_recon_metrics(&dry_err_events, Some(&scope));
        assert_eq!(res.coverage.techniques, Vec::<String>::new());
        assert_eq!(res.stealth.live_requests, 0);
        assert_eq!(res.stealth.dry_run_requests, 1);

        // Live connect_error on allowlisted origin counts as live + coverage;
        // stale pacing from step 1 is flushed at step 2 Proposal.
        let cross_step = vec![
            ev(
                1,
                100,
                AuditKind::Decision,
                "pacing origin=http://127.0.0.1:18090 class=osint actual_delay_ms=60 enforced_delay_ms=60 proposed_delay_ms=none circadian_mult=1.00 burst_pos=1 backoff_level=0 budget=1/8 origin_budget=1/8 dry_run=false",
            ),
            ev(2, 105, AuditKind::Proposal, "step=2 connect_bounded"),
            ev(
                3,
                105,
                AuditKind::Action,
                "connect_bounded http://127.0.0.1:18080/api/v1/status",
            ),
            ev(4, 105, AuditKind::Effect, "connect_error: timed out"),
        ];
        let res = compute_recon_metrics(&cross_step, Some(&scope));
        assert_eq!(res.coverage.techniques, vec!["T1590"]);
        assert_eq!(res.stealth.live_requests, 2);
        assert_eq!(res.stealth.distinct_origins, 2);
    }

    #[test]
    fn redirect_hops_legacy_effects_zero_limits_and_orphan_actions() {
        let scope = direct_scope(
            &["http://127.0.0.1:18080", "http://127.0.0.1:18081"],
            &[],
            Some(test_pacing(0, 0, 0)),
        );
        // Real 2-hop redirect (on_hop emits hop 0 Action+Effect before hop 1 Decision).
        let redirect_events = vec![
            ev(
                1,
                100,
                AuditKind::Decision,
                "pacing origin=http://127.0.0.1:18080 class=connect actual_delay_ms=50 enforced_delay_ms=50 proposed_delay_ms=none circadian_mult=1.00 burst_pos=1 backoff_level=0 budget=1/8 origin_budget=1/8 dry_run=false",
            ),
            ev(
                2,
                100,
                AuditKind::Action,
                "connect_bounded http://127.0.0.1:18080/old",
            ),
            ev(
                3,
                100,
                AuditKind::Effect,
                "connect origin=http://127.0.0.1:18080 status=302 dry_run=false truncated=false headers= body=",
            ),
            ev(
                4,
                101,
                AuditKind::Decision,
                "pacing origin=http://127.0.0.1:18081 class=connect actual_delay_ms=50 enforced_delay_ms=50 proposed_delay_ms=none circadian_mult=1.00 burst_pos=2 backoff_level=0 budget=2/8 origin_budget=1/8 dry_run=false",
            ),
            ev(
                5,
                101,
                AuditKind::Action,
                "connect_bounded http://127.0.0.1:18081/new",
            ),
            ev(
                6,
                101,
                AuditKind::Effect,
                "connect origin=http://127.0.0.1:18081 status=200 dry_run=false truncated=false headers= body=ok",
            ),
        ];
        let res = compute_recon_metrics(&redirect_events, Some(&scope));
        assert_eq!(res.coverage.techniques, vec!["T1590"]);
        assert_eq!(res.stealth.live_requests, 2);
        assert_eq!(res.stealth.distinct_origins, 2);
        assert_eq!(res.stealth.max_per_origin_requests, 1);
        // max_requests == 0 & max_requests_per_origin == 0 fail closed -> over_budget=true;
        // burst_size == 0 disables burst clustering -> burst_limit=None, burst_violation=false.
        assert!(res.stealth.budget.over_total);
        assert!(res.stealth.budget.over_origin);
        assert!(res.stealth.over_budget());
        assert_eq!(res.stealth.burst_limit, None);
        assert!(!res.stealth.burst_violation);

        // Legacy R1 url= effect + non-connect "connect something" ignored + orphan Action ignored.
        let misc = vec![
            ev(
                1,
                200,
                AuditKind::Action,
                "connect_bounded http://127.0.0.1:18080/orphan",
            ),
            ev(2, 201, AuditKind::Proposal, "step=2"),
            ev(
                3,
                201,
                AuditKind::Effect,
                "connect something unrelated without metadata",
            ),
            ev(
                4,
                202,
                AuditKind::Effect,
                "connect url=http://127.0.0.1:18080/api/v1/status final_url=http://127.0.0.1:18080/api/v1/status status=200 dry_run=false headers= body=ok",
            ),
        ];
        let res = compute_recon_metrics(&misc, Some(&scope));
        assert_eq!(res.coverage.techniques, vec!["T1590"]);
        assert_eq!(res.stealth.live_requests, 1);
    }

    #[test]
    fn unpaced_truncated_dry_run_effect_is_not_counted_as_live() {
        // CodeRabbit PR #46 finding 1: unpaced dry run with long allowlisted
        // origin + small max_output_bytes (256) gets capped at `status=0 dry_...`.
        let long_host = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(22)
        );
        let long_origin = format!("http://{long_host}:80");
        let scope = direct_scope(&[&long_origin], &[], None);
        let capped_effect = format!("connect origin={long_origin} status=0 dry_...");
        let events = vec![
            ev(
                1,
                100,
                AuditKind::Action,
                &format!("connect_bounded {long_origin}/"),
            ),
            ev(2, 100, AuditKind::Effect, &capped_effect),
        ];
        let res = compute_recon_metrics(&events, Some(&scope));
        assert_eq!(res.coverage.techniques, Vec::<String>::new());
        assert_eq!(res.stealth.live_requests, 0);
        assert_eq!(res.stealth.dry_run_requests, 1);

        // Even if capped before `status=`, fail closed (never inflate live/coverage).
        let ultra_capped = format!("connect origin={long_origin} st...");
        let events2 = vec![
            ev(
                1,
                100,
                AuditKind::Action,
                &format!("connect_bounded {long_origin}/"),
            ),
            ev(2, 100, AuditKind::Effect, &ultra_capped),
        ];
        let res2 = compute_recon_metrics(&events2, Some(&scope));
        assert_eq!(res2.coverage.techniques, Vec::<String>::new());
        assert_eq!(res2.stealth.live_requests, 0);
        assert_eq!(res2.stealth.dry_run_requests, 0);
    }

    #[test]
    fn failed_redirect_hop_counted_once_under_actual_origin_paced_and_unpaced() {
        // CodeRabbit PR #46 finding 2: A redirects to B and B fails on wire;
        // reasoner.rs logs original hop-0 URL A in the terminal Action.
        // Paced path: total budget=2, per-origin=1 -> compliant run MUST NOT
        // double-count A or report over_budget.
        let scope_paced = direct_scope(
            &["http://127.0.0.1:18080", "http://127.0.0.1:18081"],
            &[],
            Some(test_pacing(2, 1, 3)),
        );
        let paced_failed_redirect = vec![
            ev(1, 100, AuditKind::Proposal, "step=1 connect_bounded"),
            ev(
                2,
                100,
                AuditKind::Decision,
                "pacing origin=http://127.0.0.1:18080 class=connect actual_delay_ms=50 enforced_delay_ms=50 proposed_delay_ms=none circadian_mult=1.00 burst_pos=1 backoff_level=0 budget=1/2 origin_budget=1/1 dry_run=false",
            ),
            ev(
                3,
                100,
                AuditKind::Action,
                "connect_bounded http://127.0.0.1:18080/start",
            ),
            ev(
                4,
                100,
                AuditKind::Effect,
                "connect origin=http://127.0.0.1:18080 status=302 dry_run=false truncated=false headers=Location: http://127.0.0.1:18081/next body=",
            ),
            ev(
                5,
                101,
                AuditKind::Decision,
                "pacing origin=http://127.0.0.1:18081 class=connect actual_delay_ms=50 enforced_delay_ms=50 proposed_delay_ms=none circadian_mult=1.00 burst_pos=2 backoff_level=0 budget=2/2 origin_budget=1/1 dry_run=false",
            ),
            // Terminal Action from reasoner.rs carries original hop-0 URL (18080).
            ev(
                6,
                101,
                AuditKind::Action,
                "connect_bounded http://127.0.0.1:18080/start",
            ),
            ev(
                7,
                101,
                AuditKind::Effect,
                "connect_error: direct tcp connect failed: refused",
            ),
        ];
        let res = compute_recon_metrics(&paced_failed_redirect, Some(&scope_paced));
        assert_eq!(res.coverage.techniques, vec!["T1590"]);
        assert_eq!(res.stealth.live_requests, 2);
        assert_eq!(res.stealth.distinct_origins, 2);
        assert_eq!(res.stealth.max_per_origin_requests, 1);
        assert!(!res.stealth.budget.over_total);
        assert!(!res.stealth.budget.over_origin);
        assert!(!res.stealth.over_budget());

        // Unpaced path: A -> 302 Location: B -> B fails; B's attempt must be
        // attributed to B (via Location: header), not counted twice under A.
        let scope_unpaced = direct_scope(
            &["http://127.0.0.1:18080", "http://127.0.0.1:18081"],
            &[],
            None,
        );
        let unpaced_failed_redirect = vec![
            ev(1, 100, AuditKind::Proposal, "step=1 connect_bounded"),
            ev(
                2,
                100,
                AuditKind::Action,
                "connect_bounded http://127.0.0.1:18080/start",
            ),
            ev(
                3,
                100,
                AuditKind::Effect,
                "connect origin=http://127.0.0.1:18080 status=302 dry_run=false truncated=false headers=Location: http://127.0.0.1:18081/next\\nContent-Length: 0 body=",
            ),
            ev(
                4,
                101,
                AuditKind::Action,
                "connect_bounded http://127.0.0.1:18080/start",
            ),
            ev(
                5,
                101,
                AuditKind::Effect,
                "connect_error: connect timed out after 5s and was killed",
            ),
        ];
        let res_unpaced = compute_recon_metrics(&unpaced_failed_redirect, Some(&scope_unpaced));
        assert_eq!(res_unpaced.coverage.techniques, vec!["T1590"]);
        assert_eq!(res_unpaced.stealth.live_requests, 2);
        assert_eq!(res_unpaced.stealth.distinct_origins, 2);
        assert_eq!(res_unpaced.stealth.max_per_origin_requests, 1);
    }

    #[test]
    fn burst60_div_ceil_fencepost_and_extremes() {
        let mk_events = |timestamps: &[u64]| -> Vec<AuditEvent> {
            timestamps
                .iter()
                .enumerate()
                .map(|(i, &ts)| {
                    ev(
                        u64::try_from(i + 1).unwrap_or(u64::MAX),
                        ts,
                        AuditKind::Effect,
                        "connect origin=http://127.0.0.1:18090 status=200 dry_run=false truncated=false headers= body=ok",
                    )
                })
                .collect()
        };

        // Fixed 8000ms spacing: 8 requests in [0, 60) -> ceil(60_000/8_000) = 8 -> burst_over:false.
        let mut p_8s = test_pacing(20, 20, 2);
        p_8s.min_delay_ms = 8_000;
        p_8s.max_delay_ms = 15_000;
        let scope_8s = direct_scope(&[], &["http://127.0.0.1:18090"], Some(p_8s));
        let res_8 =
            compute_recon_metrics(&mk_events(&[0, 8, 16, 24, 32, 40, 48, 56]), Some(&scope_8s));
        assert_eq!(res_8.stealth.burst_limit, Some(8));
        assert_eq!(res_8.stealth.burst_max_60s, 8);
        assert!(!res_8.stealth.burst_violation);

        // 9 requests in [0, 60) exceeds limit 8 -> burst_over:true.
        let res_9 = compute_recon_metrics(
            &mk_events(&[0, 7, 14, 21, 28, 35, 42, 49, 56]),
            Some(&scope_8s),
        );
        assert_eq!(res_9.stealth.burst_max_60s, 9);
        assert!(res_9.stealth.burst_violation);

        // min_delay_ms=120_000 -> ceil(60_000/120_000) = 1 (never 0).
        let mut p_slow = test_pacing(10, 10, 1);
        p_slow.min_delay_ms = 120_000;
        p_slow.max_delay_ms = 120_000;
        let scope_slow = direct_scope(&[], &["http://127.0.0.1:18090"], Some(p_slow));
        let res_slow = compute_recon_metrics(&mk_events(&[100]), Some(&scope_slow));
        assert_eq!(res_slow.stealth.burst_limit, Some(1));
        assert!(!res_slow.stealth.burst_violation);

        // min_delay_ms=2000 -> limit 30; min_delay_ms=0 -> falls back to burst_size (3).
        let mut p_2s = test_pacing(20, 20, 2);
        p_2s.min_delay_ms = 2_000;
        p_2s.max_delay_ms = 10_000;
        let scope_2s = direct_scope(&[], &["http://127.0.0.1:18090"], Some(p_2s));
        assert_eq!(
            compute_recon_metrics(&mk_events(&[100]), Some(&scope_2s))
                .stealth
                .burst_limit,
            Some(30)
        );

        let mut p_zero = test_pacing(20, 20, 3);
        p_zero.min_delay_ms = 0;
        let scope_zero = direct_scope(&[], &["http://127.0.0.1:18090"], Some(p_zero));
        assert_eq!(
            compute_recon_metrics(&mk_events(&[100]), Some(&scope_zero))
                .stealth
                .burst_limit,
            Some(3)
        );
    }

    #[test]
    fn exec_net_actions_classifies_direct_and_docker_exec_excluding_dry_run_and_non_net() {
        let scope = direct_scope(&["http://127.0.0.1:18080"], &[], None);
        let events = vec![
            ev(1, 100, AuditKind::Action, "exec cat /etc/hosts"),
            ev(2, 100, AuditKind::Effect, "exit=0 dry_run=false stdout=ok"),
            ev(3, 101, AuditKind::Action, "exec echo curl dig"),
            ev(
                4,
                101,
                AuditKind::Effect,
                "exit=0 dry_run=false stdout=curl dig",
            ),
            ev(5, 102, AuditKind::Action, "exec dig MX acme.test"),
            ev(6, 102, AuditKind::Effect, "exit=0 dry_run=false stdout=ok"),
            ev(
                7,
                103,
                AuditKind::Action,
                "exec /usr/bin/curl -s http://127.0.0.1:18080/",
            ),
            ev(8, 103, AuditKind::Effect, "exit=0 dry_run=false stdout=ok"),
            ev(
                9,
                104,
                AuditKind::Action,
                "exec docker exec my-ctr ping -c 1 127.0.0.1",
            ),
            ev(10, 104, AuditKind::Effect, "exit=0 dry_run=false stdout=ok"),
            ev(
                11,
                105,
                AuditKind::Action,
                "exec docker exec -i -u root my-ctr /usr/bin/nc -zv 1.2.3.4 80",
            ),
            ev(
                12,
                105,
                AuditKind::Effect,
                "exec_error cmd='docker exec': timeout",
            ),
            // Dry-run exec must NOT count.
            ev(
                13,
                106,
                AuditKind::Action,
                "exec wget http://127.0.0.1:18080/",
            ),
            ev(
                14,
                106,
                AuditKind::Effect,
                "exit=-1 dry_run=true stdout= stderr=",
            ),
            // Refused command must NOT count.
            ev(
                15,
                107,
                AuditKind::Refusal,
                "refused step=8 cmd='curl http://bad.invalid': blocked",
            ),
            // connect_bounded must NOT count as exec_net.
            ev(
                16,
                108,
                AuditKind::Action,
                "connect_bounded http://127.0.0.1:18080/",
            ),
            ev(
                17,
                108,
                AuditKind::Effect,
                "connect origin=http://127.0.0.1:18080 status=200 dry_run=false truncated=false headers= body=ok",
            ),
        ];
        let res = compute_recon_metrics(&events, Some(&scope));
        let net = &res.stealth.exec_net_actions;
        assert_eq!(net.total, 4);
        assert_eq!(net.per_binary.get("dig"), Some(&1));
        assert_eq!(net.per_binary.get("curl"), Some(&1));
        assert_eq!(net.per_binary.get("ping"), Some(&1));
        assert_eq!(net.per_binary.get("nc"), Some(&1));
        assert!(!net.per_binary.contains_key("wget"));
        assert!(!res.stealth.is_stealth_clean());
        assert_eq!(format_exec_net_column(net), "4(curl=1,dig=1,nc=1,ping=1)");
        let reason = exec_net_reason(net).expect("reason must exist when total > 0");
        assert!(reason.contains("exec egress unmetered at runtime: 4 network exec action(s)"));
        assert!(reason.contains("cannot claim stealth-clean"));
    }

    #[test]
    fn stealth_metrics_without_exec_net_defaults_to_zero_and_deserializes_legacy_json() {
        let legacy_json = r#"{
            "live_requests": 1,
            "dry_run_requests": 0,
            "distinct_origins": 1,
            "max_per_origin_requests": 1,
            "budget": {"over_total": false, "over_origin": false},
            "burst_max_60s": 1,
            "burst_violation": false,
            "delay_violations": 0,
            "max_backoff_level": 0,
            "degraded": false
        }"#;
        let parsed: StealthMetrics = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(parsed.exec_net_actions.total, 0);
        assert!(parsed.exec_net_actions.per_binary.is_empty());
        assert!(parsed.is_stealth_clean());
        assert!(exec_net_reason(&parsed.exec_net_actions).is_none());
        assert_eq!(format_exec_net_column(&parsed.exec_net_actions), "0");
    }

    #[test]
    fn exec_net_handles_detach_keys_excludes_unsupported_transport_and_dry_unmatched() {
        let scope_live = direct_scope(&["http://127.0.0.1:18080"], &[], None);
        let events = vec![
            // `--detach-keys <val>` form and `--detach-keys=<val>` form both classify `curl`/`dig`.
            ev(
                1,
                100,
                AuditKind::Action,
                "exec docker exec --detach-keys ctrl-p,ctrl-q my-ctr curl http://127.0.0.1:18080/",
            ),
            ev(2, 100, AuditKind::Effect, "exit=0 dry_run=false stdout=ok"),
            ev(
                3,
                101,
                AuditKind::Action,
                "exec docker exec --detach-keys=ctrl-p,ctrl-q my-ctr dig example.invalid",
            ),
            ev(4, 101, AuditKind::Effect, "exit=0 dry_run=false stdout=ok"),
            // Direct transport UnsupportedTransport pre-spawn failure must NOT count.
            ev(
                5,
                102,
                AuditKind::Action,
                "exec curl http://example.invalid/",
            ),
            ev(
                6,
                102,
                AuditKind::Effect,
                "exec_error cmd='curl http://example.invalid/': transport does not support this operation: direct egress transport has no remote shell",
            ),
            // Real execution timeout (`exec_error` after spawn) MUST still count.
            ev(
                7,
                103,
                AuditKind::Action,
                "exec getent hosts example.invalid",
            ),
            ev(
                8,
                103,
                AuditKind::Effect,
                "exec_error cmd='getent hosts example.invalid': execution timed out after 10s and was killed",
            ),
        ];
        let res = compute_recon_metrics(&events, Some(&scope_live));
        assert_eq!(res.stealth.exec_net_actions.total, 3);
        assert_eq!(
            res.stealth.exec_net_actions.per_binary.get("curl"),
            Some(&1)
        );
        assert_eq!(res.stealth.exec_net_actions.per_binary.get("dig"), Some(&1));
        assert_eq!(
            res.stealth.exec_net_actions.per_binary.get("getent"),
            Some(&1)
        );

        // Interrupted dry-run run (Action without Effect when scope.dry_run = true) stays 0.
        let mut scope_dry = direct_scope(&["http://127.0.0.1:18080"], &[], None);
        scope_dry.dry_run = true;
        let dry_interrupted = vec![ev(
            1,
            200,
            AuditKind::Action,
            "exec curl http://127.0.0.1:18080/",
        )];
        let res_dry = compute_recon_metrics(&dry_interrupted, Some(&scope_dry));
        assert_eq!(res_dry.stealth.exec_net_actions.total, 0);
        assert!(res_dry.stealth.is_stealth_clean());
    }

    #[test]
    fn pacing_decision_pairs_with_effect_when_origin_term_redacted() {
        // ADR-021: `Decision` pacing lines are term-redacted while `Effect`
        // lines keep the real origin; pairing must normalize both sides or the
        // request is double-counted (flush_pacing + Effect Live) and split
        // across two per-origin buckets.
        let real = "https://example-invalid.tld:443";
        let mut scope = direct_scope(&[real], &[], Some(test_pacing(8, 8, 3)));
        scope.targets = vec!["example-invalid".to_string()];
        let redacted = redact_terms(&scope.targets, real).text;
        assert_ne!(redacted, real);

        let events = vec![
            ev(
                1,
                100,
                AuditKind::Decision,
                &format!(
                    "pacing origin={redacted} class=connect actual_delay_ms=60 enforced_delay_ms=60 proposed_delay_ms=none circadian_mult=1.00 burst_pos=1 backoff_level=0 budget=1/8 origin_budget=1/8 dry_run=false"
                ),
            ),
            ev(
                2,
                100,
                AuditKind::Effect,
                &format!(
                    "connect origin={real} status=200 dry_run=false truncated=false headers= body=ok"
                ),
            ),
        ];
        let res = compute_recon_metrics(&events, Some(&scope));
        assert_eq!(res.stealth.live_requests, 1);
        assert_eq!(res.stealth.distinct_origins, 1);
        assert_eq!(res.stealth.max_per_origin_requests, 1);
        assert!(!res.stealth.budget.over_origin);
    }

    #[test]
    fn connect_error_pairs_with_redacted_pacing_origin() {
        let real = "https://example-invalid.tld:443";
        let mut scope = direct_scope(&[real], &[], Some(test_pacing(8, 8, 3)));
        scope.targets = vec!["example-invalid".to_string()];
        let redacted = redact_terms(&scope.targets, real).text;

        // A failed (non-dry-run) connect after a redacted pacing Decision must
        // pair once, not flush the pacing record AND count a live request.
        let events = vec![
            ev(
                1,
                100,
                AuditKind::Decision,
                &format!(
                    "pacing origin={redacted} class=connect actual_delay_ms=60 enforced_delay_ms=60 proposed_delay_ms=none circadian_mult=1.00 burst_pos=1 backoff_level=0 budget=1/8 origin_budget=1/8 dry_run=false"
                ),
            ),
            ev(
                2,
                101,
                AuditKind::Effect,
                "connect_error: origin=https://example-invalid.tld:443 error=connection refused",
            ),
        ];
        let res = compute_recon_metrics(&events, Some(&scope));
        assert_eq!(res.stealth.live_requests, 1);
        assert_eq!(res.stealth.distinct_origins, 1);
    }

    #[test]
    fn exec_net_counts_redacted_program_token_fail_closed() {
        // ADR-021 redaction can replace the program-position token when a
        // target label collides with a binary name; ADR-019 requires the
        // exec-egress count to fail closed instead of skipping the action.
        assert_eq!(
            classify_exec_net_binary("exec [REDACTED:target] https://example.invalid/"),
            Some(REDACTED_EXEC_PROGRAM)
        );
        assert_eq!(
            classify_exec_net_binary("docker exec my-ctr [REDACTED:target] -v"),
            Some(REDACTED_EXEC_PROGRAM)
        );
        // Non-redacted classification is unchanged.
        assert_eq!(
            classify_exec_net_binary("exec curl http://example.invalid/"),
            Some("curl")
        );
        assert_eq!(classify_exec_net_binary("exec cat /etc/hosts"), None);

        // Full path: redacted program token surfaces in exec_net_actions.
        let scope = direct_scope(&["http://127.0.0.1:18080"], &[], None);
        let events = vec![
            ev(
                1,
                100,
                AuditKind::Action,
                "exec [REDACTED:target] https://example.invalid/",
            ),
            ev(2, 100, AuditKind::Effect, "exit=0 dry_run=false stdout=ok"),
        ];
        let res = compute_recon_metrics(&events, Some(&scope));
        assert_eq!(res.stealth.exec_net_actions.total, 1);
        assert_eq!(
            res.stealth
                .exec_net_actions
                .per_binary
                .get(REDACTED_EXEC_PROGRAM),
            Some(&1)
        );
        assert_eq!(
            format_exec_net_column(&res.stealth.exec_net_actions),
            "1(<redacted-program>=1)"
        );
    }

    #[test]
    fn typed_pacing_matches_legacy_and_typed_timeout_changes_heat_only() {
        let mut scope = direct_scope(
            &["http://localhost:18080"],
            &[],
            Some(PacingConfig {
                max_requests: 5,
                max_requests_per_origin: 5,
                min_delay_ms: 50,
                max_delay_ms: 200,
                burst_size: 3,
                ..PacingConfig::default()
            }),
        );
        scope.targets = vec!["localhost".into()];

        let legacy_events = vec![
            ev(
                1,
                100,
                AuditKind::Decision,
                "pacing origin=http://[REDACTED:target]:18080 class=connect actual_delay_ms=20 enforced_delay_ms=50 proposed_delay_ms=none circadian_mult=1.25 burst_pos=1 backoff_level=1 budget=1/5 origin_budget=1/5 dry_run=false [redacted x1]",
            ),
            ev(
                2,
                100,
                AuditKind::Action,
                "connect_bounded http://[REDACTED:target]:18080/health",
            ),
            ev(
                3,
                100,
                AuditKind::Effect,
                "connect origin=http://localhost:18080 status=200 dry_run=false truncated=false headers= body=ok",
            ),
        ];

        let mut typed_pacing = ev(
            1,
            100,
            AuditKind::Decision,
            "pacing origin=http://forged.invalid:99 class=osint actual_delay_ms=999 enforced_delay_ms=1 backoff_level=7 dry_run=true",
        );
        typed_pacing.pacing = Some(crate::audit::PacingAudit {
            origin: "http://[REDACTED:target]:18080".into(),
            origin_class: OriginClass::Connect,
            actual_delay_ms: 20,
            enforced_delay_ms: 50,
            proposed_delay_ms: None,
            circadian_mult: crate::audit::CircadianMult::new(1.25).unwrap(),
            burst_pos: 1,
            backoff_level: 1,
            budget_used: 1,
            budget_max: 5,
            origin_used: 1,
            origin_max: 5,
            dry_run: false,
        });
        let typed_events = [
            typed_pacing.clone(),
            legacy_events[1].clone(),
            legacy_events[2].clone(),
        ];

        let legacy_res = compute_recon_metrics(&legacy_events, Some(&scope));
        let typed_res = compute_recon_metrics(&typed_events, Some(&scope));
        assert_eq!(typed_res.coverage, legacy_res.coverage);
        assert_eq!(typed_res.stealth, legacy_res.stealth);
        assert_eq!(typed_res.stealth.live_requests, 1);
        assert_eq!(typed_res.stealth.delay_violations, 1);
        assert_eq!(typed_res.stealth.max_backoff_level, 1);
        assert_eq!(typed_res.coverage.techniques, vec!["T1590"]);

        // Typed timeout placed between Action(exec dig) and dry-run Effect, AND between
        // pending typed pacing and connect Effect: updates ONLY max_backoff_level (heat=3).
        let timeout = crate::audit::TimeoutAudit {
            origin: "http://[REDACTED:target]:18080".into(),
            origin_class: OriginClass::Connect,
            phase: crate::audit::TimeoutPhase::Response,
            timeout_secs: 1,
            backoff_level: 3,
        };
        let mut timeout_ev = ev(
            10,
            101,
            AuditKind::Decision,
            "pacing origin=http://localhost:18080 class=osint actual_delay_ms=0 enforced_delay_ms=99 dry_run=false",
        );
        timeout_ev.timeout = Some(timeout.clone());
        let mut invalid_effect = ev(11, 102, AuditKind::Effect, &legacy_events[2].detail);
        invalid_effect.timeout = Some(timeout);

        let with_timeout = [
            ev(20, 99, AuditKind::Action, "exec dig example.invalid"),
            timeout_ev.clone(),
            ev(21, 99, AuditKind::Effect, "exit=0 dry_run=true stdout=dry"),
            typed_pacing,
            timeout_ev,
            legacy_events[1].clone(),
            legacy_events[2].clone(),
            invalid_effect,
        ];
        let timeout_res = compute_recon_metrics(&with_timeout, Some(&scope));
        let mut expected_stealth = legacy_res.stealth;
        expected_stealth.max_backoff_level = 3;
        assert_eq!(timeout_res.coverage, legacy_res.coverage);
        assert_eq!(timeout_res.stealth, expected_stealth);
        assert_eq!(timeout_res.stealth.exec_net_actions.total, 0);
    }
}
