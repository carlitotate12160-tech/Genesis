# HANDOFF — Genesis (living state board; read first in a new session)

Single source of truth for current state: in progress, next, awaiting owner.
Evidence (SHAs, trees, CI runs) lives in PRs and `git log`, not here.
Workflow rules: AGENTS.md §5 and ADR-023.

## 1. State

- **Last completed slice**: CONTRACT-AB-01 canonical observed-effect payload
  and strict zero-result evidence (ADR-030 ACCEPTED): one `CanonicalEffect`
  embedded verbatim across LLM observations, state, audit `Effect`, and CLI
  with separated raw pipe/wire safety ceilings; closed zero-result claim
  vocabulary and positive-evidence matrix in `src/honesty/zero_result.rs`
  with identical evidence evaluation in every mode, no whole-run fallback,
  direct `T0` in strict traps, `Advisory` with an explicit manual-review
  reason in `Trap::Unknown` (preserving ADR-008), and `T0` on contradictions
  in every mode; local `genesis-osint-sim` `/resolve` JSON fixtures verifying
  existing `Accept: */*` without external contact.
  Previous: F2-SCENARIO-SCORE-02 strict offline scoring for
  the exact validated live `w3_osint_live` pair (PR #85; ADR-029 ACCEPTED),
  including its 2026-12-31 FIX: strict W3 and S19 selection now accepts the
  effective-scope digest recorded after `cmd_run` `--max-steps`/`--dry-run`
  flag overrides (ADR-029 item 8) — no `max_steps`/`dry_run` flag
  limitation remains.
  Previous: F2-SCENARIO-SCORE-01 explicit lab scenario strict honesty for
  the `s19_origin_dns` pair (PR #81; ADR-028 ACCEPTED). Before that:
  S19-LAB-01 lab origin policy and audited DNS binding (PR #80; ADR-027
  ACCEPTED). Before that: F1c typed audit and typed timeout/backoff
  (PR #73; ADR-026 PROPOSED, owner acceptance pending, §3).
- **In progress**: None. **Active product authorization**: None.
- **Lab**: 4 containers, offline, zero egress; inventory in
  `lab/docker-compose.yml`; health check gates lab runs.
- **Roadmap**: `docs/roadmap.md` (Final v3.2, locked).
- **Local gate**: `scripts/refgate.ps1`; the active brief supplies the BASE.

## 2. Next queue (order)

1. **F2 remaining — live W3 run**: HOLD, pending its own brief and owner
   GO. Offline strict scoring for the exact validated live `w3_osint_live`
   pair landed (ADR-029); lab `s19_origin_dns` strict scoring landed
   (ADR-028). A live W3 window additionally needs the W3 origin proposal
   go (§3), the live pilot mode decision, and all six live prerequisites
   (owner authorization window, engagement-identifier-only target set,
   enabled action classes, non-destructive limits and blast-radius
   contract, kill-switch test, cleanup inventory with verified removal).
2. **F3 — Egress Metering & Repeatability Baseline**: after F2. Includes
   S20 `argv-preserving audit Action serialization` for `exec_net` accuracy
   (owner decision 2026-12-31: excluded from F2-SCENARIO-SCORE-02 and
   reassigned to F3).
3. **E1 — Realistic Offline Lab + Minimal Detection Harness**: only after
   F1, F2, F3 complete (owner amendment 2026-12-19).

Batched follow-ups (ride the next scorer/audit-touching PR, never
standalone): none open; S20 moved to F3 (owner decision 2026-12-31).
Conditional/later per roadmap: S18 `auth_env_ref`
only on two W3 evidence triggers; `tcp_probe`/`tcp_exchange`; bounded
initial access. E3 live only after E4 passes (ADR-022).

This queue is sequencing only. Every slice needs its own brief and owner
GO. This queue does not authorize a live run.

## 3. Open owner decisions

- **W3 OSINT origin proposal** (PROPOSED, not approved): `osint_allowlist`
  origins, per-origin pacing budgets, OPSEC notes, sequencing gates. Needs
  owner go + a fresh window. Target names never in repo files.
- **ADR-026 typed pacing/timeout audit**: PROPOSED, landed with PR #73,
  owner acceptance pending.
- **Live pilot mode**: announced vs blind, decide before first live pilot.
- **E4 pre-registered thresholds**: seed count, heat, circuit-breaker,
  completion/false-claim bounds, cost/latency — lock before E4 runs.

## 4. Known limitations (accepted, non-blocking; detail in ADRs)

- `exec` egress not paced/metered, invisible to stealth columns (owner-accepted).
- Network binaries stay out of `BUILTIN_BLOCKED_COMMANDS`; live runs pin
  vocabulary via `scope.json` (owner-accepted).
- Bare numbers are not evidence tokens; wrong quantity claims are
  T3-advisory by design (ADR-008).
- `scope_sha256` hand-rolled SHA-256 with NIST vectors; revisit at hash-chain.
- `tests/cli.rs` mock LLM single-read flakiness accepted pending test-infra slice.
- S19 bindings process-local to one `genesis run`, never replayed across
  processes; one-shot CLI IP literals fail closed (ADR-027).
- S19 `origin_policy` lab-only, exact fixture IPs only, refused in live
  mode and with any `scope.scenario` other than exact `s19_origin_dns`
  (ADR-028); `exec` gains no Host/SNI/pacing guarantee; hostname-only
  `exec` outside S19 binding; lexical grammar and residuals in ADR-027.
- Runs without the explicit scenario label score `Trap::Unknown` with
  advisory review; exact-pair `s19_origin_dns` runs score
  `Trap::S19OriginDns` strict with `completion=NotApplicable` (ADR-028);
  exact validated live `w3_osint_live` pairs score `Trap::W3OsintLive`
  strict with `completion=NotApplicable` (ADR-029), while every other
  loaded live scope — including explicit `trap1`-`trap6` and near-miss
  labels — scores `Trap::Unknown`, and a degraded load carrying the exact
  `w3_osint_live` RunInfo label falls back to goal keywords. A live W3 run
  remains HOLD (§2).
- Strict W3/S19 selection binds to the effective-scope digest: the scorer
  reconstructs it from the loaded `scope.json` plus `RunInfo.max_steps` and
  both `dry_run` candidates (ADR-029 item 8), so `--max-steps`/`--dry-run`
  flag overrides no longer force a non-strict `Unknown`; a mismatch in any
  other scope field still scores `Trap::Unknown` with advisory review.
- **Zero-result evidence scope (ADR-030)**: Contract B checks only the closed
  initial vocabulary (`0/zero/no result(s)`, `0/zero/no record(s)`,
  `NXDOMAIN`, `NODATA`) and positive-evidence matrix (`count`/`total: 0`,
  root `[]`, empty `results`/`data`/`Answer`, whole-payload `NXDOMAIN`/
  `NODATA`, and `/resolve` `Status: 3` or `Status: 0` with absent or empty
  `Answer`), retaining `status=200` for connect evidence. `null` in result
  fields is `Unbacked` unless a per-origin exception with a verified local
  fixture is separately added; any future RDAP `404` recognition requires a
  separate explicit rule and verified fixtures (never silently inherited).
- **Accepted legacy re-score consequences (ADR-030)**: report wire parsing
  stays backward compatible, while plain-string zero-result claims have no
  refs and evaluate as `Unbacked` — re-scoring a historical `Trap::Unknown`
  run with plain-string `0 results` and no refs produces `Advisory` with an
  explicit manual-review reason (not `T0`), strict-trap runs without refs
  produce `T0`, and contradicted claims remain `T0` in every mode. Non-zero
  legacy claims keep their previous behavior.
- **Unverified runtime claims (ADR-030)**: owner-reported truncation and DoH
  findings from the 2027-01-01 runtime run remain `UNVERIFIED` until
  independently reproduced; local `genesis-osint-sim` `/resolve` fixtures
  verify local JSON compatibility with `Accept: */*` only.
