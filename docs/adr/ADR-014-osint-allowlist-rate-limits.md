# ADR-014: OSINT Allowlist, Deterministic OPSEC Pacing, and Lab Simulation Sidecar (R3)

- Status: ACCEPTED (2026-12-15; implemented by PR #40 R3, squash c31ab79 merged 2026-12-15T14:18:19Z, CI green on head c7c2438; flipped in docs/module-rules-v2)
- Date: 2026-12-15
- Implements owner timing-policy decision of 2026-12-15 (§5.6 two-layer timing policy, heavy-tailed bursts replacing Gaussian, circadian calendar, audited delays) and invariants 1 (reasoning is not authorization), 3 (non-destructive), and 4 (minimal footprint).

## Context

`connect_bounded` (ADR-006/ADR-010/ADR-013) fetches allowlisted target origins over HTTP/HTTPS, but Genesis has no separate deterministic allowlist for external passive OSINT sources, no deterministic rate-limit budget or OPSEC pacing layer, and no zero-egress lab fixture to prove OSINT behavior offline. Leaving timing or request rates to LLM reasoning violates invariant 1 (reasoning is not authorization) and risks noisy, periodic signatures or unbudgeted probing.

## Decision

1. **Pure-`std` pacing module (`src/pacing.rs`)**: Added as a leaf domain module per AGENTS.md §9 (zero new crates, directional dependencies). Implements `OriginClass`, `PacingConfig`, `CircadianCalendar`, `OffHoursPolicy`, `Pacer`, `PacingRecord`, `PacingError`, and audit-line parsing for CLI budget persistence.

2. **New `scope.json` fields (fail-closed defaults, backward compatible)**:
   - `osint_allowlist: Vec<String>` (default `[]`): exact canonical origins (`scheme://host:port`, lowercased host, explicit port) authorized for OSINT fetches through `connect_bounded`. Never bypasses `connect_bounded`; scheme/userinfo/IPv6/control-char validation (`src/http.rs`) runs first.
   - `pacing: Option<PacingConfig>` (default `None`):
     ```json
     {
       "max_requests": 10,
       "max_requests_per_origin": 5,
       "min_delay_ms": 250,
       "max_delay_ms": 15000,
       "pareto_alpha": 1.5,
       "burst_size": 3,
       "burst_cooldown_multiplier": 2.5,
       "backoff_factor": 2.0,
       "seed": 42,
       "circadian": {
         "active_hours": [8, 9, 10, 11, 12, 13, 14, 15, 16, 17],
         "utc_offset_hours": 0,
         "off_hours_policy": "refuse",
         "active_multiplier": 1.0,
         "off_hours_multiplier": 4.0
       }
     }
     ```
   - **Fail-closed semantics**: `osint_allowlist` defaults empty; accessing any `osint_allowlist` origin without an explicit `pacing` config refuses closed (`PacingRequiredForOsint`); `PacingConfig::default()` sets `max_requests = 0` and `max_requests_per_origin = 0` (refuses closed); `CircadianCalendar::default()` sets `active_hours = []` with `off_hours_policy = "refuse"` (refuses closed); invalid bounds (`min_delay_ms > max_delay_ms`, `pareto_alpha <= 0`, non-finite or `< 1.0` multipliers, hour `>= 24`) are rejected at `Scope::load` and `Pacer::plan_request`.

3. **Two-layer timing policy & heavy-tailed bursts**:
   - The executor samples inter-request delays via inverse-CDF Pareto (heavy-tailed bursts via `SplitMix64`, replacing Gaussian/uniform jitter), applies `burst_cooldown_multiplier` on burst boundaries, applies `circadian` multipliers, and applies exponential `backoff_factor` after HTTP 429/5xx, clamping `enforced_delay_ms` into `[min_delay_ms, max_delay_ms]`.
   - The LLM may optionally include `"requested_delay_ms"` in a `connect_bounded` JSON proposal (parsed in `src/reasoner.rs` without changing read-only `src/llm.rs`). The executor computes `actual_delay_ms = enforced_delay_ms.max(proposed).min(max_delay_ms)`: reasoning can only request *more* caution, never shrink below the executor floor or stall past the ceiling.
   - Delays that would push a request past `scope.window.end_unix` are refused before sleeping (`DelayExceedsWindow`), and `scope.check_window` is re-checked after sleeping.
   - Every redirect hop is re-checked against the allowlist, must stay in the same `OriginClass` (blocking OSINT-to-internal SSRF pivots), must never downgrade `https -> http` (`SchemeDowngrade`), and consumes budget + pacing.

4. **Metadata-only audit trail**: `AuditLog::append_pacing` records every applied delay as a `decision` event (`pacing origin=... class=... actual_delay_ms=... enforced_delay_ms=... proposed_delay_ms=... circadian_mult=... burst_pos=... backoff_level=... budget=... origin_budget=... dry_run=...`). Logs contain only canonical origin and numeric metadata (no path/body/secret) and pass through redaction. Repeated `genesis connect` CLI invocations reconstruct consumed budget and backoff state from the current segment of `audit.jsonl`.

5. **Zero-egress lab simulation sidecar (`lab/osint-sim/`)**: Fourth compose service `genesis-osint-sim` on isolated `osint_net` (not attached to `lab_net` or `dmz_net`), read-only non-root container (`cap_drop: ALL`, TLS private key `0400` owned by `svcuser`), serving deterministic canned OSINT JSON for `lab-example.invalid` (`203.0.113.0/24`, `AS64512`) on `127.0.0.1:18090` (HTTP) and `127.0.0.1:18490` (HTTPS build-time cert). Note: like `dmz_net`, `osint_net` uses a standard bridge so Docker can publish loopback ports to the host; kernel-enforced `internal: true` remains on `lab_net` (`genesis-target` / `genesis-internal-svc`), while `osint-sim`'s zero-egress guarantee is enforced by its canned, client-free handler. Trap 6 documented in host-only `lab/SCENARIOS.md`.

## Alternatives rejected

- **Gaussian or uniform random jitter**: rejected by the 2026-12-15 owner timing decision — produces periodic signatures detectable by anomaly detection; heavy-tailed Pareto bursts with circadian modulation model organic traffic better.
- **Letting the LLM hold sleep/rate-limit state**: rejected — violates invariant 1 (reasoning is not authorization); a model could forget or shorten delays or exceed budgets.
- **Separate `osint_fetch` tool bypassing `connect_bounded`**: rejected — violates ADR-002 (few primitives) and duplicates URL/TLS/redirect/cap safety gates.
- **Adding `rand` crate or a new `AuditKind` variant**: rejected — pure `std` `SplitMix64` avoids new dependencies, and keeping `AuditKind::Decision` preserves full compatibility with the read-only scorer (`src/score.rs`).

## Consequences

- Existing `scope.json` files and `run/` directories remain 100% compatible; re-scoring `run/` produces identical verdicts.
- Negative controls prove fail-closed defaults, pre-spawn non-allowlisted refusals, OSINT-without-pacing refusal, budget exhaustion across CLI/reasoner calls, circadian off-hours refusal, `https->http` downgrade refusal, cross-class redirect refusal, dry-run zero-egress/zero-sleep, and preserved zero-egress on `genesis-target` (`lab_net`).
