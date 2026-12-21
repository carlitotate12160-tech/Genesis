# ADR-026: Typed Pacing and Timeout Audit Metadata (F1c)

- Status: PROPOSED
- Date: 2026-12-22
- Engages invariants 1 (reasoning is not authorization), 5 (append-only audit), and 6 (secret and target-label redaction), plus ADR-014, ADR-015, ADR-018, ADR-020, ADR-021, and ADR-025's narrow-supersedence pattern.

## Context

One-shot `genesis connect` processes reconstruct per-origin pacing budgets and backoff state from `audit.jsonl`. Prior to F1c, `connect_bounded` recorded timeouts in memory via synthetic HTTP status `599` (`SYNTHETIC_TIMEOUT_STATUS`, ADR-020) without persisting a timeout decision, so per-origin timeout backoff was lost across separate CLI processes. In addition, pacing metadata existed only as free-text `detail` strings, forcing CLI reconstruction and the host-side recon scorer to parse formatted text and truncating `circadian_mult` to two decimal places (`{:.2}`).

## Decision

1. **Additive typed `pacing` and `timeout` payloads on `AuditEvent` (`src/audit.rs`)**:
   - Add two optional, `#[serde(default, skip_serializing_if = "Option::is_none")]` fields to `AuditEvent`: `pacing: Option<PacingAudit>` and `timeout: Option<TimeoutAudit>`.
   - `pacing` mirrors `PacingRecord` (`origin`, `origin_class`, `actual_delay_ms`, `enforced_delay_ms`, optional `proposed_delay_ms` omitted when `None`, `circadian_mult`, `burst_pos`, pre-request `backoff_level` in `0..=8`, `budget_used`, `budget_max`, `origin_used`, `origin_max`, `dry_run`). Existing free-text `PacingRecord::format_audit_detail()` (`circadian_mult={:.2}`) remains byte-identical as the legacy human-readable detail.
   - `timeout` records `origin`, `origin_class`, `phase` (`"connect"` | `"response"`), exact `timeout_secs` carried by `ConnectError` (including `0`, never recomputed from scope), and **post-transition** `backoff_level` in `1..=8`. Its free-text detail uses the distinct prefix `pacing_timeout ` (`origin`, `class`, `phase`, `timeout_secs`, `backoff_level`), ignored by legacy `parse_pacing_audit_line`, with no synthetic status, path, query, body, or credential.
   - **Canonical decimal-string `circadian_mult`**: `CircadianMult` stores the canonical base-10 JSON string produced by Rust `f64::to_string()` (e.g. `"1.25"`, `"1"`), not a JSON number. Construction rejects non-finite values and values `< 1.0`. Read-side validation parses with Rust `str::parse::<f64>()`, requires finite `>= 1.0`, and requires `parsed.to_string() == stored`, preserving exact IEEE-754 bit round-trip and `AuditEvent: Eq` without enabling `serde_json/float_roundtrip` or altering global JSON parsing. Typed `circadian_mult` is not a new scoring input.

2. **Remove synthetic `599` and persist before committing backoff (`src/pacing.rs`, `src/connect.rs`, `src/reasoner.rs`)**:
   - Delete `SYNTHETIC_TIMEOUT_STATUS` (`599`). `Pacer` exposes `preview_timeout_backoff` and `commit_timeout_backoff` sharing the same increment/clamp (`1..=8`) transition as HTTP `429`/`5xx`.
   - `ConnectAuditSink::on_timeout` is required with no silent default no-op (`NoopAuditSink` returns `Ok(())`; `RunAuditSink` calls `AuditLog::append_timeout` without creating a `State` entry; `HopTrackingSink` forwards and mirrors failed-origin tracking without adding raw URL/query data).
   - Both `ConnectRunner::connect_with_pacer` and `connect_bounded_paced_with` call one shared helper: preview post-timeout level, call `on_timeout` once for the actual failing hop and established `OriginClass`, and commit the backoff transition only if persistence succeeds. Audit failure returns `ConnectError::Audit` with the original `AuditError` variant and leaves in-memory backoff unchanged. Timeout transition handling is removed from `dispatch_and_parse_hop` so the redirect loop cannot double-apply it.
   - Every dry-run, unpaced, and non-timeout path emits zero timeout events and performs zero timeout preview/commit or backoff mutation.

3. **Validation order, exact error taxonomy, and redaction (`src/audit.rs`, `src/main.rs`)**:
   - `AuditLog::append_full`/`append_redacted` applies `redact_with_terms` to typed `origin` fields identically to non-evidence `detail` before persistence; `Effect`/`Report` redaction stays unchanged.
   - `append_pacing` and `append_timeout` complete all semantic validation on the final redacted event BEFORE incrementing `self.seq` or writing any bytes. Post-validation serialization and file I/O preserve exact BASE sequence behavior (no rollback on persistence failure).
   - `read_all` completes structural deserialization (`AuditError::Serde` for malformed JSON, wrong JSON types including numeric `circadian_mult`, missing required fields, unknown enum variants) and then semantic validation (`AuditError::InvalidAudit` for typed payload on non-`Decision` kind, both payloads together, combination with non-null `run`/`report`/`evidence_id`, invalid/non-canonical/out-of-range `circadian_mult`, out-of-range `backoff_level`). Genuine OS file errors remain `AuditError::Io`. Legacy records with both new fields `None` bypass all new semantic checks.

4. **Classification, evidence isolation, and consumers (`src/main.rs`, `src/score.rs`, `src/score/recon.rs`)**:
   - Consumers classify typed metadata before inspecting `AuditKind` or free-text `detail`. Valid typed metadata never starts a run segment (`is_run_start` / CLI run-start search), overrides goal identity or reports, enters evidence blobs/effects/pairs, or owns evidence ids, even with contradictory `detail`. Legacy records keep exact BASE fallback paths; mixed logs never double count.
   - **CLI reconstruction (`src/main.rs`)**: typed pacing reuses the exact BASE counting algorithm, URL normalization, `pending_redacted`, Effect pairing, and allowlist fallback (including no-match and multiple-match attribution without a new uniqueness error). Typed timeout normalizes unredacted origins via `parse_http_url`, requires a unique allowlist match under `redact_with_terms` for redacted timeout origins (zero or multiple matches return `AuditError::InvalidAudit` before network I/O), sets `consecutive_backoffs[origin]` to the recorded post level, and leaves `pending_redacted` untouched.
   - **Scorer and recon (`src/score.rs`, `src/score/recon.rs`)**: typed live pacing increments `pacing_decisions` once and converts directly to `PacingFields` reusing BASE `pairing_origin` and `Scope::classify_connect_origin`; typed dry-run and timeout do not increment `pacing_decisions` (a timeout-only log leaves trap-6 verdict unchanged). Typed timeout is handled before `flush_unmatched_exec_net` and updates only `max_backoff_level` (`heat`), leaving all pending state, request/origin counts, burst, delay violations, dry runs, coverage, and exec metrics untouched.

5. **Narrow supersedence**:
   - Supersedes only the synthetic-`599` timeout backoff mechanism in [ADR-020](ADR-020-connect-schema-and-egress-ip-guard.md) decision 1.
   - Amends only the free-text-only pacing metadata representation in [ADR-014](ADR-014-osint-allowlist-rate-limits.md), [ADR-015](ADR-015-recon-scorer-coverage-stealth.md), and [ADR-018](ADR-018-connect-reporting.md).
   - Preserves ADR-018 HTTP `Effect` backoff reconstruction/reset, ADR-015 request/heat/coverage definitions and score-line schema, ADR-021 target-label redaction, and all unrelated ADR decisions.

## Alternatives Rejected

- **JSON number or `serde_json/float_roundtrip` for `circadian_mult`**: rejected — adds a dependency feature or alters global JSON float parsing, and breaks `AuditEvent: Eq`.
- **Fixed-point quantization for `circadian_mult`**: rejected — lossy relative to original IEEE-754 `f64` bits.
- **Applying strict unique-origin rejection to typed pacing**: rejected — breaks BASE ADR-021/S22 fallback attribution for target-redacted pacing lines.
- **Introducing a new `AuditKind::Timeout` variant**: rejected — breaks legacy parsers and existing `AuditKind` consumers.

## Consequences

- Separate `genesis connect` processes persist and replay per-origin timeout backoff deterministically without synthetic HTTP `599`.
- Legacy audit logs without typed fields parse, reconstruct, and score identically to BASE; old binaries can ignore the additive JSON fields (without gaining timeout replay).
- Hash-chain integrity (E3), historical scope loaders, and strict host grammar remain separate slices outside F1c.
