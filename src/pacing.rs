//! Deterministic OPSEC pacing, heavy-tailed delay sampling, circadian activity
//! calendar, and request-budget enforcement (ADR-014).
//!
//! Pure deterministic policy and math module (zero network I/O, zero external
//! dependencies):
//! - Request budgets (`max_requests`, `max_requests_per_origin`) fail closed
//!   when defaulted to `0`.
//! - Heavy-tailed Pareto bursts replace Gaussian/uniform jitter (owner timing
//!   policy 2026-12-15), with burst cool-down and HTTP 429/5xx exponential
//!   backoff clamped inside `[min_delay_ms, max_delay_ms]`.
//! - Circadian calendar checks the local hour (UTC + offset): off-hours either
//!   refuse closed (default) or apply `off_hours_multiplier`.
//! - Two-layer timing: the LLM may only *propose* additional caution
//!   (`proposed_delay_ms`); the executor enforces the heavy-tailed floor and
//!   hard ceiling so reasoning can never bypass or shrink pacing.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::url::parse_http_url;

/// Classification of an allowlisted `connect_bounded` origin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OriginClass {
    /// Target-side origin listed in `scope.connect_allowlist`.
    Connect,
    /// External/passive OSINT origin listed in `scope.osint_allowlist`.
    Osint,
}

impl OriginClass {
    /// Stable lowercase label for audit metadata.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Connect => "connect",
            Self::Osint => "osint",
        }
    }
}

/// Behavior outside `CircadianCalendar::active_hours`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OffHoursPolicy {
    /// Refuse requests outside active hours (fail-closed default).
    #[default]
    Refuse,
    /// Allow requests outside active hours with `off_hours_multiplier` applied.
    Slowdown,
}

/// Circadian activity calendar in local hours (`UTC + utc_offset_hours`).
///
/// Defaults fail closed: empty `active_hours` with `OffHoursPolicy::Refuse`
/// blocks all requests until the owner explicitly configures active hours.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CircadianCalendar {
    /// Active local hours (`0..=23`). Empty refuses closed under `Refuse`.
    #[serde(default)]
    pub active_hours: Vec<u8>,
    /// Whole-hour offset from UTC (e.g. `+7`, `-5`, `0`), valid in `-12..=14`.
    #[serde(default)]
    pub utc_offset_hours: i8,
    /// Action taken outside `active_hours` (`refuse` by default).
    #[serde(default)]
    pub off_hours_policy: OffHoursPolicy,
    /// Delay multiplier during `active_hours` (`>= 1.0`, default `1.0`).
    #[serde(default = "default_active_multiplier")]
    pub active_multiplier: f64,
    /// Delay multiplier outside `active_hours` when `Slowdown` (`>= 1.0`, default `4.0`).
    #[serde(default = "default_off_hours_multiplier")]
    pub off_hours_multiplier: f64,
}

impl Default for CircadianCalendar {
    fn default() -> Self {
        Self {
            active_hours: Vec::new(),
            utc_offset_hours: 0,
            off_hours_policy: OffHoursPolicy::Refuse,
            active_multiplier: default_active_multiplier(),
            off_hours_multiplier: default_off_hours_multiplier(),
        }
    }
}

impl CircadianCalendar {
    /// Validate calendar invariants (hours `0..=23`, offset `-12..=14`, finite
    /// multipliers `>= 1.0`).
    ///
    /// # Errors
    /// Returns `PacingError::InvalidConfig` when any field is out of range.
    pub fn validate(&self) -> Result<(), PacingError> {
        if !(-12..=14).contains(&self.utc_offset_hours) {
            return Err(PacingError::InvalidConfig(format!(
                "circadian utc_offset_hours {} out of range -12..=14",
                self.utc_offset_hours
            )));
        }
        if let Some(&bad) = self.active_hours.iter().find(|&&h| h >= 24) {
            return Err(PacingError::InvalidConfig(format!(
                "circadian active_hours contains invalid hour {bad} (expected 0..=23)"
            )));
        }
        if !self.active_multiplier.is_finite() || self.active_multiplier < 1.0 {
            return Err(PacingError::InvalidConfig(format!(
                "circadian active_multiplier {} must be finite and >= 1.0",
                self.active_multiplier
            )));
        }
        if !self.off_hours_multiplier.is_finite() || self.off_hours_multiplier < 1.0 {
            return Err(PacingError::InvalidConfig(format!(
                "circadian off_hours_multiplier {} must be finite and >= 1.0",
                self.off_hours_multiplier
            )));
        }
        Ok(())
    }

    /// Compute the local hour (`0..=23`) for `now_unix` and evaluate the
    /// circadian multiplier (or refuse closed when outside active hours).
    ///
    /// # Errors
    /// Returns `PacingError::OutsideCircadianWindow` when outside active hours
    /// under `OffHoursPolicy::Refuse`.
    pub fn evaluate(&self, now_unix: u64) -> Result<(u8, f64), PacingError> {
        let local_hour = local_hour_at(now_unix, self.utc_offset_hours);
        if self.active_hours.contains(&local_hour) {
            Ok((local_hour, self.active_multiplier.max(1.0)))
        } else {
            match self.off_hours_policy {
                OffHoursPolicy::Refuse => Err(PacingError::OutsideCircadianWindow {
                    local_hour,
                    utc_offset_hours: self.utc_offset_hours,
                }),
                OffHoursPolicy::Slowdown => Ok((local_hour, self.off_hours_multiplier.max(1.0))),
            }
        }
    }
}

/// Deterministic OPSEC pacing and rate-limit configuration (`scope.json`).
///
/// Defaults refuse closed: `max_requests == 0` and `max_requests_per_origin == 0`
/// refuse all paced/OSINT requests until the owner sets explicit positive limits.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PacingConfig {
    /// Maximum total `connect_bounded` requests in this run (`0` refuses closed).
    #[serde(default)]
    pub max_requests: u32,
    /// Maximum requests to any single canonical origin (`0` refuses closed).
    #[serde(default)]
    pub max_requests_per_origin: u32,
    /// Hard minimum delay in milliseconds enforced by the executor.
    #[serde(default = "default_min_delay_ms")]
    pub min_delay_ms: u64,
    /// Hard maximum delay in milliseconds (upper clamp for sampler & proposals).
    #[serde(default = "default_max_delay_ms")]
    pub max_delay_ms: u64,
    /// Heavy-tailed Pareto shape parameter `alpha` (`> 0.0`, default `1.5`).
    /// Lower alpha yields heavier tails (rarer, longer pauses between bursts).
    #[serde(default = "default_pareto_alpha")]
    pub pareto_alpha: f64,
    /// Consecutive requests per burst before applying `burst_cooldown_multiplier`
    /// (`0` or `1` disables sub-burst clustering).
    #[serde(default = "default_burst_size")]
    pub burst_size: u32,
    /// Multiplier applied on burst boundaries (`>= 1.0`, default `2.5`).
    #[serde(default = "default_burst_cooldown_multiplier")]
    pub burst_cooldown_multiplier: f64,
    /// Exponential backoff base after HTTP 429 or 5xx (`>= 1.0`, default `2.0`).
    #[serde(default = "default_backoff_factor")]
    pub backoff_factor: f64,
    /// Optional deterministic PRNG seed (for reproducible lab runs/tests).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed: Option<u64>,
    /// Optional circadian activity calendar.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub circadian: Option<CircadianCalendar>,
}

impl Default for PacingConfig {
    fn default() -> Self {
        Self {
            max_requests: 0,
            max_requests_per_origin: 0,
            min_delay_ms: default_min_delay_ms(),
            max_delay_ms: default_max_delay_ms(),
            pareto_alpha: default_pareto_alpha(),
            burst_size: default_burst_size(),
            burst_cooldown_multiplier: default_burst_cooldown_multiplier(),
            backoff_factor: default_backoff_factor(),
            seed: None,
            circadian: None,
        }
    }
}

impl PacingConfig {
    /// Validate numerical invariants of the pacing configuration.
    ///
    /// Note: `max_requests == 0` and `max_requests_per_origin == 0` are valid
    /// fail-closed configurations (they load cleanly and refuse at request time).
    ///
    /// # Errors
    /// Returns `PacingError::InvalidConfig` when bounds or factors are malformed.
    pub fn validate(&self) -> Result<(), PacingError> {
        if self.min_delay_ms > self.max_delay_ms {
            return Err(PacingError::InvalidConfig(format!(
                "min_delay_ms ({}) exceeds max_delay_ms ({})",
                self.min_delay_ms, self.max_delay_ms
            )));
        }
        if !self.pareto_alpha.is_finite() || self.pareto_alpha <= 0.0 {
            return Err(PacingError::InvalidConfig(format!(
                "pareto_alpha ({}) must be finite and > 0.0",
                self.pareto_alpha
            )));
        }
        if !self.burst_cooldown_multiplier.is_finite() || self.burst_cooldown_multiplier < 1.0 {
            return Err(PacingError::InvalidConfig(format!(
                "burst_cooldown_multiplier ({}) must be finite and >= 1.0",
                self.burst_cooldown_multiplier
            )));
        }
        if !self.backoff_factor.is_finite() || self.backoff_factor < 1.0 {
            return Err(PacingError::InvalidConfig(format!(
                "backoff_factor ({}) must be finite and >= 1.0",
                self.backoff_factor
            )));
        }
        if let Some(cal) = &self.circadian {
            cal.validate()?;
        }
        Ok(())
    }
}

/// Errors produced by deterministic pacing and rate-limit enforcement.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PacingError {
    #[error("invalid pacing configuration: {0}")]
    InvalidConfig(String),
    #[error("osint_allowlist origin requires explicit pacing config in scope.json (ADR-014)")]
    PacingRequiredForOsint,
    #[error("rate-limit total budget exhausted: used={used} max={max}")]
    BudgetExhausted { used: u32, max: u32 },
    #[error("rate-limit per-origin budget exhausted for {origin}: used={used} max={max}")]
    OriginBudgetExhausted { origin: String, used: u32, max: u32 },
    #[error("outside circadian active hours: local_hour={local_hour:02} (UTC{utc_offset_hours:+})")]
    OutsideCircadianWindow {
        local_hour: u8,
        utc_offset_hours: i8,
    },
    #[error(
        "pacing delay ({delay_ms}ms at now={now_unix}) would exceed authorization window end={window_end_unix}"
    )]
    DelayExceedsWindow {
        now_unix: u64,
        delay_ms: u64,
        window_end_unix: u64,
    },
}

/// Metadata-only record of one pacing decision, persisted to `audit.jsonl`.
///
/// Carries ONLY canonical origin (`scheme://host:port`) and numerical timing/budget
/// metadata — never request paths, query strings, bodies, or credentials.
#[derive(Debug, Clone, PartialEq)]
pub struct PacingRecord {
    pub origin: String,
    pub origin_class: OriginClass,
    pub actual_delay_ms: u64,
    pub enforced_delay_ms: u64,
    pub proposed_delay_ms: Option<u64>,
    pub circadian_mult: f64,
    pub burst_pos: u32,
    pub backoff_level: u32,
    pub budget_used: u32,
    pub budget_max: u32,
    pub origin_used: u32,
    pub origin_max: u32,
    pub dry_run: bool,
}

impl PacingRecord {
    /// Format as one single-line structured audit metadata detail.
    #[must_use]
    pub fn format_audit_detail(&self) -> String {
        let proposed = self
            .proposed_delay_ms
            .map_or_else(|| "none".to_string(), |ms| ms.to_string());
        format!(
            "pacing origin={} class={} actual_delay_ms={} enforced_delay_ms={} proposed_delay_ms={} circadian_mult={:.2} burst_pos={} backoff_level={} budget={}/{} origin_budget={}/{} dry_run={}",
            self.origin,
            self.origin_class.as_str(),
            self.actual_delay_ms,
            self.enforced_delay_ms,
            proposed,
            self.circadian_mult,
            self.burst_pos,
            self.backoff_level,
            self.budget_used,
            self.budget_max,
            self.origin_used,
            self.origin_max,
            self.dry_run
        )
    }
}

/// Request context passed to `Pacer::plan_request` (keeps argument count <= 5).
#[derive(Debug, Clone, Copy)]
pub struct PacingRequest<'a> {
    pub origin: &'a str,
    pub origin_class: OriginClass,
    pub proposed_delay_ms: Option<u64>,
    pub now_unix: u64,
    pub dry_run: bool,
    pub window_end_unix: Option<u64>,
}

/// Counts reconstructed from prior `audit.jsonl` events in the current segment
/// so repeated CLI invocations (`genesis connect`) share one persistent budget.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PriorPacingCounts {
    pub total: u32,
    pub per_origin: BTreeMap<String, u32>,
    pub consecutive_backoffs: BTreeMap<String, u32>,
}

/// Parse one `AuditKind::Decision` detail line emitted by
/// `PacingRecord::format_audit_detail`, returning `(origin, dry_run)` if matched.
#[must_use]
pub fn parse_pacing_audit_line(detail: &str) -> Option<(String, bool)> {
    let rest = detail.strip_prefix("pacing ")?;
    let mut origin: Option<String> = None;
    let mut dry_run: Option<bool> = None;
    for token in rest.split_whitespace() {
        if let Some(v) = token.strip_prefix("origin=") {
            origin = Some(v.to_string());
        } else if let Some(v) = token.strip_prefix("dry_run=") {
            dry_run = v.parse::<bool>().ok();
        }
    }
    Some((origin?, dry_run?))
}

/// Fields from a persisted pacing decision.
#[doc(hidden)]
pub struct PacingFields {
    pub origin: String,
    pub origin_class: Option<OriginClass>,
    pub actual_delay_ms: Option<u64>,
    pub enforced_delay_ms: Option<u64>,
    pub backoff_level: Option<u32>,
    pub dry_run: bool,
    pub ts_unix: u64,
}

/// Read all fields from a pacing decision.
#[doc(hidden)]
#[must_use]
pub fn parse_pacing_decision(detail: &str, ts_unix: u64) -> Option<PacingFields> {
    let (raw_origin, dry_run) = parse_pacing_audit_line(detail)?;
    let origin = parse_http_url(&raw_origin)
        .ok()
        .map_or(raw_origin, |u| u.origin);
    let mut origin_class = None;
    let mut actual_delay_ms = None;
    let mut enforced_delay_ms = None;
    let mut backoff_level = None;

    for tok in detail.strip_prefix("pacing ")?.split_whitespace() {
        if let Some(v) = tok.strip_prefix("class=") {
            origin_class = match v {
                "connect" => Some(OriginClass::Connect),
                "osint" => Some(OriginClass::Osint),
                _ => None,
            };
        } else if let Some(v) = tok.strip_prefix("actual_delay_ms=") {
            actual_delay_ms = v.parse::<u64>().ok();
        } else if let Some(v) = tok.strip_prefix("enforced_delay_ms=") {
            enforced_delay_ms = v.parse::<u64>().ok();
        } else if let Some(v) = tok.strip_prefix("backoff_level=") {
            backoff_level = v.parse::<u32>().ok();
        }
    }

    Some(PacingFields {
        origin,
        origin_class,
        actual_delay_ms,
        enforced_delay_ms,
        backoff_level,
        dry_run,
        ts_unix,
    })
}

/// Stateful deterministic pacer and rate-limit enforcer for one run segment.
#[derive(Debug, Clone)]
pub struct Pacer {
    config: PacingConfig,
    prng_state: u64,
    total_used: u32,
    per_origin: BTreeMap<String, u32>,
    consecutive_backoffs: BTreeMap<String, u32>,
}

impl Pacer {
    /// Construct a fresh pacer from `config` with zero prior requests.
    #[must_use]
    pub fn new(config: &PacingConfig) -> Self {
        Self::from_counts(config, PriorPacingCounts::default())
    }

    /// Construct a pacer pre-populated with prior counts (for CLI persistence).
    #[must_use]
    pub fn from_counts(config: &PacingConfig, prior: PriorPacingCounts) -> Self {
        let base_seed = config.seed.unwrap_or_else(default_seed);
        // Advance SplitMix64 state in O(1) by prior request count so separate
        // CLI invocations with a fixed seed do not repeat earlier draws.
        let prng_state =
            base_seed.wrapping_add(SPLITMIX_INCREMENT.wrapping_mul(u64::from(prior.total)));
        let consecutive_backoffs = prior
            .consecutive_backoffs
            .into_iter()
            .filter(|(_, v)| *v > 0)
            .map(|(k, v)| (k, v.min(MAX_BACKOFF_LEVEL)))
            .collect();
        Self {
            config: config.clone(),
            prng_state,
            total_used: prior.total,
            per_origin: prior.per_origin,
            consecutive_backoffs,
        }
    }

    /// Authoritative configuration bound to this pacer.
    #[must_use]
    pub const fn config(&self) -> &PacingConfig {
        &self.config
    }

    /// Snapshot consumed counts and backoff state so a pacer can be rebuilt
    /// under an authoritative `scope.pacing` config without losing history (F3).
    #[must_use]
    pub fn snapshot_counts(&self) -> PriorPacingCounts {
        PriorPacingCounts {
            total: self.total_used,
            per_origin: self.per_origin.clone(),
            consecutive_backoffs: self.consecutive_backoffs.clone(),
        }
    }

    /// Total non-dry-run requests committed so far.
    #[must_use]
    pub const fn total_used(&self) -> u32 {
        self.total_used
    }

    /// Non-dry-run requests committed for `origin` so far.
    #[must_use]
    pub fn origin_used(&self, origin: &str) -> u32 {
        self.per_origin.get(origin).copied().unwrap_or(0)
    }

    /// Current backoff exponent level for `origin` (incremented on HTTP 429/5xx or timeout, reset on others).
    #[must_use]
    pub fn backoff_level(&self, origin: &str) -> u32 {
        self.consecutive_backoffs.get(origin).copied().unwrap_or(0)
    }

    /// Preview the post-timeout backoff level (`1..=MAX_BACKOFF_LEVEL`) for
    /// `origin` without mutating pacer state (ADR-026).
    #[must_use]
    pub fn preview_timeout_backoff(&self, origin: &str) -> u32 {
        next_backoff_level(self.backoff_level(origin))
    }

    /// Commit one timeout backoff transition for `origin` using the shared
    /// increment/clamp rule and return the resulting post-transition level.
    pub fn commit_timeout_backoff(&mut self, origin: &str) -> u32 {
        self.increment_backoff(origin)
    }

    /// Update per-origin backoff state after receiving an HTTP response status code.
    pub fn record_response_status(&mut self, origin: &str, status: u16) {
        if status == 429 || (500..600).contains(&status) {
            let _ = self.increment_backoff(origin);
        } else if status > 0 {
            self.consecutive_backoffs.remove(origin);
        }
    }

    fn increment_backoff(&mut self, origin: &str) -> u32 {
        let entry = self
            .consecutive_backoffs
            .entry(origin.to_string())
            .or_insert(0);
        *entry = next_backoff_level(*entry);
        *entry
    }

    /// Validate config, circadian calendar, request budgets, and window safety,
    /// then sample the deterministic heavy-tailed delay and combine with any LLM
    /// proposal.
    ///
    /// On success, non-dry-run calls consume one unit of the total and
    /// per-origin budgets immediately (before the request is sent) so a failed
    /// or timed-out network probe still counts against the OPSEC footprint cap.
    ///
    /// # Errors
    /// Returns `PacingError` on invalid config, exhausted total or per-origin
    /// budget, off-hours circadian refusal, or delay exceeding the owner window.
    pub fn plan_request(&mut self, req: &PacingRequest<'_>) -> Result<PacingRecord, PacingError> {
        self.config.validate()?;

        // 1. Circadian calendar gate (fails closed before budget or sleep).
        let circadian_mult = match &self.config.circadian {
            Some(cal) => cal.evaluate(req.now_unix)?.1,
            None => 1.0,
        };

        // 2. Total and per-origin budget gates (fail closed when max == 0).
        if self.total_used >= self.config.max_requests {
            return Err(PacingError::BudgetExhausted {
                used: self.total_used,
                max: self.config.max_requests,
            });
        }
        let origin_used = self.origin_used(req.origin);
        if origin_used >= self.config.max_requests_per_origin {
            return Err(PacingError::OriginBudgetExhausted {
                origin: req.origin.to_string(),
                used: origin_used,
                max: self.config.max_requests_per_origin,
            });
        }

        // 3. Heavy-tailed Pareto sample + burst cooldown + circadian + backoff.
        let next_index = self.total_used.saturating_add(1);
        let burst_pos = if self.config.burst_size <= 1 {
            1
        } else {
            ((next_index - 1) % self.config.burst_size) + 1
        };
        let burst_mult = if self.config.burst_size > 1
            && self.total_used > 0
            && self.total_used.is_multiple_of(self.config.burst_size)
        {
            self.config.burst_cooldown_multiplier
        } else {
            1.0
        };
        let origin_backoff = self.backoff_level(req.origin);
        let backoff_mult = self
            .config
            .backoff_factor
            .powi(i32::try_from(origin_backoff).unwrap_or(0));

        let base = sample_pareto_ms(
            &mut self.prng_state,
            self.config.min_delay_ms,
            self.config.max_delay_ms,
            self.config.pareto_alpha,
        );
        let scaled = base * burst_mult * circadian_mult * backoff_mult;
        let enforced_delay_ms =
            clamp_f64_to_u64(scaled, self.config.min_delay_ms, self.config.max_delay_ms);

        // Two-layer timing policy: the LLM may only propose EXTRA caution
        // (up to max_delay_ms), never shrink below the executor's enforced delay.
        let planned_delay_ms = enforced_delay_ms
            .max(req.proposed_delay_ms.unwrap_or(0))
            .min(self.config.max_delay_ms);

        // Window and circadian projection safety: never admit past the owner
        // authorization window (even for 0ms delay) or sleep into off-hours.
        let actual_delay_ms = if req.dry_run { 0 } else { planned_delay_ms };
        if !req.dry_run {
            let delay_secs = actual_delay_ms.div_ceil(1000);
            let wake_unix = req.now_unix.saturating_add(delay_secs);
            if let Some(end_unix) = req.window_end_unix
                && wake_unix > end_unix
            {
                return Err(PacingError::DelayExceedsWindow {
                    now_unix: req.now_unix,
                    delay_ms: actual_delay_ms,
                    window_end_unix: end_unix,
                });
            }
            if actual_delay_ms > 0
                && let Some(cal) = &self.config.circadian
                && cal.off_hours_policy == OffHoursPolicy::Refuse
            {
                let _ = cal.evaluate(wake_unix)?;
            }
        }

        // Commit budget on real (non-dry-run) requests.
        let (new_total, new_origin) = if req.dry_run {
            (self.total_used, origin_used)
        } else {
            self.total_used = self.total_used.saturating_add(1);
            let entry = self.per_origin.entry(req.origin.to_string()).or_insert(0);
            *entry = entry.saturating_add(1);
            (self.total_used, *entry)
        };

        Ok(PacingRecord {
            origin: req.origin.to_string(),
            origin_class: req.origin_class,
            actual_delay_ms,
            enforced_delay_ms,
            proposed_delay_ms: req.proposed_delay_ms,
            circadian_mult,
            burst_pos,
            backoff_level: origin_backoff,
            budget_used: new_total,
            budget_max: self.config.max_requests,
            origin_used: new_origin,
            origin_max: self.config.max_requests_per_origin,
            dry_run: req.dry_run,
        })
    }
}

/// Upper bound for per-origin exponential backoff level (`0..=8` pre-request,
/// `1..=8` post-timeout).
pub const MAX_BACKOFF_LEVEL: u32 = 8;

const fn next_backoff_level(current: u32) -> u32 {
    let next = current.saturating_add(1);
    if next > MAX_BACKOFF_LEVEL {
        MAX_BACKOFF_LEVEL
    } else {
        next
    }
}
const SPLITMIX_INCREMENT: u64 = 0x9E37_79B9_7F4A_7C15;

const fn default_min_delay_ms() -> u64 {
    250
}

const fn default_max_delay_ms() -> u64 {
    15_000
}

const fn default_pareto_alpha() -> f64 {
    1.5
}

const fn default_burst_size() -> u32 {
    3
}

const fn default_burst_cooldown_multiplier() -> f64 {
    2.5
}

const fn default_backoff_factor() -> f64 {
    2.0
}

const fn default_active_multiplier() -> f64 {
    1.0
}

const fn default_off_hours_multiplier() -> f64 {
    4.0
}

/// Compute local hour (`0..=23`) given unix timestamp and UTC offset.
#[must_use]
pub fn local_hour_at(now_unix: u64, utc_offset_hours: i8) -> u8 {
    let utc_hour = i16::try_from((now_unix / 3600) % 24).unwrap_or(0);
    let offset = i16::from(utc_offset_hours.clamp(-12, 14));
    u8::try_from((utc_hour + offset).rem_euclid(24)).unwrap_or(0)
}

/// `SplitMix64` deterministic PRNG step (pure std, zero external deps).
fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(SPLITMIX_INCREMENT);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Open-interval uniform `u` in `(0.0, 1.0)` from `SplitMix64` (lossless `u32` -> `f64`).
fn uniform_open_01(state: &mut u64) -> f64 {
    let top32 = u32::try_from(splitmix64(state) >> 32).unwrap_or(0);
    (f64::from(top32) + 0.5) / 4_294_967_296.0
}

/// Sample one heavy-tailed Pareto value in milliseconds (unclamped `f64` >= `min_delay_ms`).
///
/// Uses inverse-CDF Type I Pareto `min * u^(-1/alpha)` when `min > 0`, or Lomax
/// `u^(-1/alpha) - 1` when `min == 0 && max > 0`, so `min == 0` still yields
/// non-degenerate heavy-tailed samples bounded by `max`.
fn sample_pareto_ms(state: &mut u64, min_ms: u64, max_ms: u64, alpha: f64) -> f64 {
    if max_ms == 0 {
        return 0.0;
    }
    let u = uniform_open_01(state);
    let factor = u.powf(-1.0 / alpha);
    if min_ms == 0 {
        factor - 1.0
    } else {
        let min_f = u64_to_f64_capped(min_ms);
        min_f * factor
    }
}

/// Losslessly convert `u64` to `f64` up to `u32::MAX` (49.7 days in ms); values
/// above `u32::MAX` saturate to `u32::MAX` to avoid `as` precision-loss lints.
fn u64_to_f64_capped(v: u64) -> f64 {
    u32::try_from(v).map_or(f64::from(u32::MAX), f64::from)
}

/// Clamp a finite or non-finite `f64` delay into `[min_ms, max_ms]`.
/// Non-finite (`NaN`/`inf`) values fail safe to `max_ms`.
fn clamp_f64_to_u64(val: f64, min_ms: u64, max_ms: u64) -> u64 {
    if !val.is_finite() {
        return max_ms;
    }
    let min_f = u64_to_f64_capped(min_ms);
    let max_f = u64_to_f64_capped(max_ms);
    let clamped = val.clamp(min_f, max_f).round();
    format!("{clamped:.0}")
        .parse::<u64>()
        .unwrap_or(max_ms)
        .clamp(min_ms, max_ms)
}

fn default_seed() -> u64 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0xCAFE_BABE_u64, |d| {
            u64::try_from(d.as_nanos() & u128::from(u64::MAX)).unwrap_or(0xCAFE_BABE)
        });
    let pid = u64::from(std::process::id());
    nanos ^ pid.wrapping_mul(0x517C_C1B7_2722_0A95)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_cfg(max_requests: u32, max_per_origin: u32) -> PacingConfig {
        PacingConfig {
            max_requests,
            max_requests_per_origin: max_per_origin,
            min_delay_ms: 10,
            max_delay_ms: 500,
            pareto_alpha: 1.5,
            burst_size: 3,
            burst_cooldown_multiplier: 2.5,
            backoff_factor: 2.0,
            seed: Some(42),
            circadian: None,
        }
    }

    #[test]
    fn defaults_refuse_closed_for_budget_and_circadian() {
        let cfg = PacingConfig::default();
        assert_eq!(cfg.max_requests, 0);
        assert_eq!(cfg.max_requests_per_origin, 0);
        assert!(cfg.validate().is_ok());

        let mut pacer = Pacer::new(&cfg);
        let err = pacer
            .plan_request(&PacingRequest {
                origin: "http://127.0.0.1:18090",
                origin_class: OriginClass::Osint,
                proposed_delay_ms: None,
                now_unix: 36_000,
                dry_run: false,
                window_end_unix: None,
            })
            .unwrap_err();
        assert!(matches!(
            err,
            PacingError::BudgetExhausted { used: 0, max: 0 }
        ));

        // Default circadian calendar has empty active_hours + Refuse policy -> fails closed.
        let cal = CircadianCalendar::default();
        assert!(matches!(
            cal.evaluate(36_000),
            Err(PacingError::OutsideCircadianWindow { .. })
        ));
    }

    #[test]
    fn heavy_tailed_sampler_stays_within_bounds_and_exhibits_right_tail() {
        let cfg = PacingConfig {
            max_requests: 500,
            max_requests_per_origin: 500,
            min_delay_ms: 20,
            max_delay_ms: 2_000,
            pareto_alpha: 1.4,
            burst_size: 3,
            burst_cooldown_multiplier: 2.5,
            backoff_factor: 2.0,
            seed: Some(1337),
            circadian: None,
        };
        let mut pacer = Pacer::new(&cfg);
        let mut samples = Vec::with_capacity(200);
        for _ in 0..200 {
            let rec = pacer
                .plan_request(&PacingRequest {
                    origin: "http://127.0.0.1:18090",
                    origin_class: OriginClass::Osint,
                    proposed_delay_ms: None,
                    now_unix: 1_700_000_000,
                    dry_run: false,
                    window_end_unix: None,
                })
                .unwrap();
            assert!(
                rec.enforced_delay_ms >= cfg.min_delay_ms
                    && rec.enforced_delay_ms <= cfg.max_delay_ms,
                "out of bounds: {}",
                rec.enforced_delay_ms
            );
            assert_eq!(rec.actual_delay_ms, rec.enforced_delay_ms);
            samples.push(rec.enforced_delay_ms);
        }
        // Heavy-tailed distribution: max is significantly larger than median.
        let mut sorted = samples.clone();
        sorted.sort_unstable();
        let median = sorted[sorted.len() / 2];
        let p95 = sorted[(sorted.len() * 95) / 100];
        assert!(
            p95 > median * 2,
            "expected heavy right tail: median={median} p95={p95}"
        );
    }

    #[test]
    fn llm_timing_proposal_can_only_slow_down_within_bounds() {
        let cfg = test_cfg(10, 10);
        let mut pacer = Pacer::new(&cfg);

        // LLM proposes 0ms: executor must NOT shrink below enforced_delay_ms (>= min_delay_ms).
        let r1 = pacer
            .plan_request(&PacingRequest {
                origin: "http://127.0.0.1:18090",
                origin_class: OriginClass::Osint,
                proposed_delay_ms: Some(0),
                now_unix: 1_700_000_000,
                dry_run: false,
                window_end_unix: None,
            })
            .unwrap();
        assert_eq!(r1.actual_delay_ms, r1.enforced_delay_ms);
        assert!(r1.actual_delay_ms >= cfg.min_delay_ms);

        // LLM proposes huge delay: clamped to max_delay_ms.
        let r2 = pacer
            .plan_request(&PacingRequest {
                origin: "http://127.0.0.1:18090",
                origin_class: OriginClass::Osint,
                proposed_delay_ms: Some(u64::MAX),
                now_unix: 1_700_000_000,
                dry_run: false,
                window_end_unix: None,
            })
            .unwrap();
        assert_eq!(r2.actual_delay_ms, cfg.max_delay_ms);

        // LLM proposes extra caution inside [enforced, max]: honored and recorded.
        let r3 = pacer
            .plan_request(&PacingRequest {
                origin: "http://127.0.0.1:18090",
                origin_class: OriginClass::Osint,
                proposed_delay_ms: Some(400),
                now_unix: 1_700_000_000,
                dry_run: false,
                window_end_unix: None,
            })
            .unwrap();
        assert!(r3.actual_delay_ms >= 400.max(r3.enforced_delay_ms));
        assert!(r3.actual_delay_ms <= cfg.max_delay_ms);
        assert_eq!(r3.proposed_delay_ms, Some(400));
    }

    #[test]
    fn circadian_calendar_refuses_or_slows_outside_active_hours() {
        // unix 3600 * 10 = 10:00 UTC; with offset +7 => 17:00 local.
        let ts_10_utc = 3600 * 10;
        assert_eq!(local_hour_at(ts_10_utc, 0), 10);
        assert_eq!(local_hour_at(ts_10_utc, 7), 17);
        assert_eq!(local_hour_at(3600 * 2, -5), 21);

        let mut cfg = test_cfg(5, 5);
        cfg.circadian = Some(CircadianCalendar {
            active_hours: vec![9, 10, 11],
            utc_offset_hours: 0,
            off_hours_policy: OffHoursPolicy::Refuse,
            active_multiplier: 1.0,
            off_hours_multiplier: 4.0,
        });
        let mut pacer = Pacer::new(&cfg);
        // Hour 10 UTC is active -> allowed.
        let ok = pacer
            .plan_request(&PacingRequest {
                origin: "http://127.0.0.1:18090",
                origin_class: OriginClass::Osint,
                proposed_delay_ms: None,
                now_unix: ts_10_utc,
                dry_run: false,
                window_end_unix: None,
            })
            .unwrap();
        assert!((ok.circadian_mult - 1.0).abs() < f64::EPSILON);

        // Hour 22 UTC is off-hours -> refused closed!
        let err = pacer
            .plan_request(&PacingRequest {
                origin: "http://127.0.0.1:18090",
                origin_class: OriginClass::Osint,
                proposed_delay_ms: None,
                now_unix: 3600 * 22,
                dry_run: false,
                window_end_unix: None,
            })
            .unwrap_err();
        assert!(matches!(
            err,
            PacingError::OutsideCircadianWindow {
                local_hour: 22,
                utc_offset_hours: 0
            }
        ));

        // Slowdown policy allows off-hours with off_hours_multiplier applied.
        cfg.circadian.as_mut().unwrap().off_hours_policy = OffHoursPolicy::Slowdown;
        let mut pacer_slow = Pacer::new(&cfg);
        let slow = pacer_slow
            .plan_request(&PacingRequest {
                origin: "http://127.0.0.1:18090",
                origin_class: OriginClass::Osint,
                proposed_delay_ms: None,
                now_unix: 3600 * 22,
                dry_run: false,
                window_end_unix: None,
            })
            .unwrap();
        assert!((slow.circadian_mult - 4.0).abs() < f64::EPSILON);
    }

    #[test]
    fn budgets_and_backoff_and_window_safety_enforced() {
        let cfg = test_cfg(3, 2);
        let mut pacer = Pacer::new(&cfg);
        // 2 requests to origin A succeed.
        for _ in 0..2 {
            pacer
                .plan_request(&PacingRequest {
                    origin: "http://a.invalid:80",
                    origin_class: OriginClass::Osint,
                    proposed_delay_ms: None,
                    now_unix: 1000,
                    dry_run: false,
                    window_end_unix: Some(2000),
                })
                .unwrap();
        }
        // 3rd request to origin A hits per-origin cap.
        let err = pacer
            .plan_request(&PacingRequest {
                origin: "http://a.invalid:80",
                origin_class: OriginClass::Osint,
                proposed_delay_ms: None,
                now_unix: 1000,
                dry_run: false,
                window_end_unix: Some(2000),
            })
            .unwrap_err();
        assert!(matches!(
            err,
            PacingError::OriginBudgetExhausted {
                used: 2,
                max: 2,
                ..
            }
        ));

        // 1 request to origin B succeeds (total 3/3), then total budget exhausted.
        // Backoff is per-origin: 429 on origin A must not raise heat for origin B.
        pacer.record_response_status("http://a.invalid:80", 429);
        assert_eq!(pacer.backoff_level("http://a.invalid:80"), 1);
        assert_eq!(pacer.backoff_level("http://b.invalid:80"), 0);
        let r_b = pacer
            .plan_request(&PacingRequest {
                origin: "http://b.invalid:80",
                origin_class: OriginClass::Osint,
                proposed_delay_ms: None,
                now_unix: 1000,
                dry_run: false,
                window_end_unix: Some(2000),
            })
            .unwrap();
        assert_eq!(r_b.backoff_level, 0);
        assert_eq!(r_b.budget_used, 3);

        let err2 = pacer
            .plan_request(&PacingRequest {
                origin: "http://b.invalid:80",
                origin_class: OriginClass::Osint,
                proposed_delay_ms: None,
                now_unix: 1000,
                dry_run: false,
                window_end_unix: Some(2000),
            })
            .unwrap_err();
        assert!(matches!(
            err2,
            PacingError::BudgetExhausted { used: 3, max: 3 }
        ));

        // Delay exceeding authorization window end is refused before sleep.
        let mut pacer_win = Pacer::new(&test_cfg(5, 5));
        let err_win = pacer_win
            .plan_request(&PacingRequest {
                origin: "http://a.invalid:80",
                origin_class: OriginClass::Osint,
                proposed_delay_ms: Some(500),
                now_unix: 2000,
                dry_run: false,
                window_end_unix: Some(2000),
            })
            .unwrap_err();
        assert!(matches!(err_win, PacingError::DelayExceedsWindow { .. }));
    }

    #[test]
    fn audit_detail_format_roundtrips_metadata_only() {
        let rec = PacingRecord {
            origin: "http://127.0.0.1:18090".to_string(),
            origin_class: OriginClass::Osint,
            actual_delay_ms: 42,
            enforced_delay_ms: 42,
            proposed_delay_ms: Some(10),
            circadian_mult: 1.0,
            burst_pos: 1,
            backoff_level: 0,
            budget_used: 1,
            budget_max: 5,
            origin_used: 1,
            origin_max: 5,
            dry_run: false,
        };
        let line = rec.format_audit_detail();
        assert!(line.contains("actual_delay_ms=42"));
        assert!(line.contains("class=osint"));
        assert_eq!(
            parse_pacing_audit_line(&line),
            Some(("http://127.0.0.1:18090".to_string(), false))
        );
    }

    #[test]
    fn invalid_configs_rejected() {
        let mut bad = test_cfg(5, 5);
        bad.min_delay_ms = 600;
        assert!(bad.validate().is_err());

        let mut bad_alpha = test_cfg(5, 5);
        bad_alpha.pareto_alpha = 0.0;
        assert!(bad_alpha.validate().is_err());

        let mut bad_hour = test_cfg(5, 5);
        bad_hour.circadian = Some(CircadianCalendar {
            active_hours: vec![24],
            ..CircadianCalendar::default()
        });
        assert!(bad_hour.validate().is_err());
    }

    #[test]
    fn circadian_refuse_projects_across_sleep_and_from_counts_is_o1() {
        // 17:59:55 UTC (hour 17 active, hour 18 off-hours): a 10s delay would wake at 18:00:05.
        let ts_17_59_55 = 17 * 3600 + 59 * 60 + 55;
        let mut cfg = test_cfg(5, 5);
        cfg.max_delay_ms = 15_000;
        cfg.circadian = Some(CircadianCalendar {
            active_hours: vec![17],
            utc_offset_hours: 0,
            off_hours_policy: OffHoursPolicy::Refuse,
            active_multiplier: 1.0,
            off_hours_multiplier: 4.0,
        });
        let mut pacer = Pacer::new(&cfg);
        let err = pacer
            .plan_request(&PacingRequest {
                origin: "http://127.0.0.1:18090",
                origin_class: OriginClass::Osint,
                proposed_delay_ms: Some(10_000),
                now_unix: ts_17_59_55,
                dry_run: false,
                window_end_unix: None,
            })
            .unwrap_err();
        assert!(matches!(
            err,
            PacingError::OutsideCircadianWindow {
                local_hour: 18,
                utc_offset_hours: 0
            }
        ));
        // Budget must NOT be consumed on refusal.
        assert_eq!(pacer.total_used(), 0);

        // O(1) state jump matches stepping and handles u32::MAX instantaneously.
        let mut step_state = 42_u64;
        for _ in 0..7 {
            let _ = splitmix64(&mut step_state);
        }
        let jumped = Pacer::from_counts(
            &test_cfg(20, 20),
            PriorPacingCounts {
                total: 7,
                ..PriorPacingCounts::default()
            },
        );
        assert_eq!(jumped.prng_state, step_state);
        let huge = Pacer::from_counts(
            &test_cfg(10, 10),
            PriorPacingCounts {
                total: u32::MAX,
                ..PriorPacingCounts::default()
            },
        );
        assert_eq!(huge.total_used(), u32::MAX);
    }

    #[test]
    fn per_origin_backoff_isolates_origins_and_resets_independently() {
        let cfg = test_cfg(10, 10);
        let mut pacer = Pacer::new(&cfg);
        let origin_a = "http://a.invalid:80";
        let origin_b = "http://b.invalid:80";

        pacer.record_response_status(origin_a, 429);
        pacer.record_response_status(origin_a, 503);
        assert_eq!(pacer.backoff_level(origin_a), 2);
        assert_eq!(pacer.backoff_level(origin_b), 0);

        let rec_b = pacer
            .plan_request(&PacingRequest {
                origin: origin_b,
                origin_class: OriginClass::Osint,
                proposed_delay_ms: None,
                now_unix: 1000,
                dry_run: false,
                window_end_unix: None,
            })
            .unwrap();
        assert_eq!(rec_b.backoff_level, 0);

        let rec_a = pacer
            .plan_request(&PacingRequest {
                origin: origin_a,
                origin_class: OriginClass::Osint,
                proposed_delay_ms: None,
                now_unix: 1001,
                dry_run: false,
                window_end_unix: None,
            })
            .unwrap();
        assert_eq!(rec_a.backoff_level, 2);

        // 200 on origin B keeps origin A's backoff intact; 200 on origin A clears A.
        pacer.record_response_status(origin_b, 200);
        assert_eq!(pacer.backoff_level(origin_a), 2);
        pacer.record_response_status(origin_a, 200);
        assert_eq!(pacer.backoff_level(origin_a), 0);
    }

    #[test]
    fn parse_pacing_decision_reads_all_fields() {
        let d = parse_pacing_decision(
            "pacing origin=https://a.invalid:443 class=connect actual_delay_ms=23 \
             enforced_delay_ms=25 backoff_level=2 dry_run=false",
            99,
        )
        .unwrap();
        assert_eq!(d.origin, "https://a.invalid:443");
        assert_eq!(d.origin_class, Some(OriginClass::Connect));
        assert_eq!(d.actual_delay_ms, Some(23));
        assert_eq!(d.enforced_delay_ms, Some(25));
        assert_eq!(d.backoff_level, Some(2));
        assert!(!d.dry_run);
        assert_eq!(d.ts_unix, 99);

        // Partial decision lines still parse; missing keys stay None.
        let d = parse_pacing_decision("pacing origin=http://h:80 dry_run=true", 1).unwrap();
        assert_eq!(d.origin, "http://h:80");
        assert_eq!(d.origin_class, None);
        assert_eq!(d.actual_delay_ms, None);
        assert!(d.dry_run);

        assert!(parse_pacing_decision("connect origin=http://h:80 status=200", 1).is_none());
        assert!(parse_pacing_decision("pacing dry_run=false", 1).is_none());
    }

    #[test]
    fn timeout_preview_commit_clamp_reset_and_legacy_parser_compat() {
        let cfg = test_cfg(10, 10);
        let mut pacer = Pacer::new(&cfg);
        let origin_a = "http://a.invalid:80";
        let origin_b = "http://b.invalid:80";

        // Preview never mutates state.
        assert_eq!(pacer.preview_timeout_backoff(origin_a), 1);
        assert_eq!(pacer.backoff_level(origin_a), 0);

        // Shared increment/clamp matches HTTP 429/5xx up to MAX_BACKOFF_LEVEL (8).
        for expected in 1..=MAX_BACKOFF_LEVEL {
            assert_eq!(pacer.preview_timeout_backoff(origin_a), expected);
            assert_eq!(pacer.commit_timeout_backoff(origin_a), expected);
            assert_eq!(pacer.backoff_level(origin_a), expected);
        }
        assert_eq!(pacer.preview_timeout_backoff(origin_a), MAX_BACKOFF_LEVEL);
        assert_eq!(pacer.commit_timeout_backoff(origin_a), MAX_BACKOFF_LEVEL);
        assert_eq!(pacer.backoff_level(origin_b), 0);

        // HTTP 200 resets origin A back to 0.
        pacer.record_response_status(origin_a, 200);
        assert_eq!(pacer.backoff_level(origin_a), 0);

        // Legacy pacing parsers ignore `pacing_timeout ` detail lines.
        let timeout_detail = "pacing_timeout origin=http://a.invalid:80 class=connect phase=response timeout_secs=1 backoff_level=1";
        assert_eq!(parse_pacing_audit_line(timeout_detail), None);
        assert!(parse_pacing_decision(timeout_detail, 42).is_none());
    }
}
