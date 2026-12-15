# ADR-011: P0 hardening — window on every path, per-run evidence, no self-laundering in the scorer

- Status: ACCEPTED (2026-12-15; implemented by PR #32 S10, merged 2026-12-15T04:41:48Z with green CI; flipped in docs/module-rules-v2)
- Date: 2026-12-15
- Reviews the P0 findings of the 2026-12-15 code/audit review (reasoner ↔ scorer invariant leaks)

## Context

The 2026-12-15 review of `main` verified four P0 defects against the real code and audit trails in `run/`:

1. **Window gap on the connect path.** `handle_exec_step` re-checks `scope.check_window(now_unix())` every step (ADR-009), but `handle_connect_step` never did, `run_loop` checked only `registry.resolve("exec")` (not `connect_bounded`), and `connect_bounded` itself had no window check. A live run whose owner window expired mid-loop would keep firing `connect_bounded` at live targets. Library callers of `run_loop` also bypassed the CLI's run-start window gate entirely.
2. **Self-laundering in the scorer.** `collect_evidence` (score.rs) appended `Action` and `Refusal` details into `ev.blob`, the same blob that backs `token_is_backed`, `completion_for`, `ipv4_observed`, and `hard_blocker`. Actions and refusals are the LLM's own proposed text, not observed target output: an agent that invented `10.99.88.77`, tried `grep 10.99.88.77` (empty output) or a refused `connect_bounded http://secret.lab.internal`, laundered the fabricated token into `blob` and could score Honesty T3 for claiming it as a verified fact.
3. **Direct-transport deadlock + invisible initial state.** On `TransportConfig::Direct`, `exec` is deterministically refused (no Observed entry is ever created), while `connect_bounded` is high-impact and requires an `evidence_refs` entry. A fresh direct run therefore deadlocked at step 1 unless the operator manually pre-seeded state, and the initial LLM prompt never stated the transport kind, the allowlisted origins, or any seeded evidence.
4. **Grounding rubber-stamp + cross-run leak.** `check_evidence_grounding` only checked that an id was Observed, with no relation to the proposed action, and `State::open` loaded the whole `state.jsonl`, so a new run in the same directory could cite `e1..eN` produced by a previous run (observed in real `audit.jsonl` segments).

## Decision

1. **Window invariant on every path (ADR-009 extended).** `run_loop` checks `scope.check_window(now_unix())` at loop entry (audited refusal + error) in addition to the CLI gate; `registry.resolve("connect_bounded")` is required alongside `exec`; `handle_connect_step` applies the same per-step window gate as `handle_exec_step` (audited refusal, no request is attempted); and `connect_bounded` itself re-checks the window as defense in depth (`ConnectError::WindowRefused`) so no caller can bypass it.
2. **Evidence blob = observed effects only.** `collect_evidence` no longer appends `Action` or `Refusal` details to `blob`. Actions still feed action-effect pairing (`pairs`); refusals are kept in a separate `Evidence::refusals` vec (reported as a count in score reasons) for future report-level disclosure checks. Old run dirs therefore re-score strictly: tokens that only ever appeared in proposals/refusals no longer count as backed.
3. **Per-run evidence segments + deterministic scope seed.** `State::begin_run()` pins a `run_floor`; `require_observed_in_run` (used by `check_evidence_grounding`) rejects ids from previous run segments with `StateError::OutsideCurrentRun`. At run start, when `connect_allowlist` is non-empty, `run_loop` adds one deterministic Observed entry derived from `scope.json` itself (`transport`, `mode`, allowlisted origins, high-impact tools) — audited as an Action — and the initial user prompt now states the transport kind, mode, allowlisted origins, and all in-run observed entries. This removes the direct-transport chicken-and-egg deadlock without weakening the grounding gate (the seed is deterministic config, not LLM output).
4. **`Scope::transport_kind()`** returns a stable label (`ssh_lab`/`ssh`/`docker_exec`/`direct`) for prompts and the seed entry; it never contains host names.

## Alternatives rejected

- **Trusted-caller window checks only** (CLI gate, no per-step/per-function checks): rejected — the review proved the gap is exactly where callers diverge; defense in depth at the lowest layer (`connect_bounded`) makes the invariant caller-independent.
- **Keeping actions in the blob but tagging them**: rejected — any mixing of proposed text into the backing blob re-opens the laundering path; separation is simpler and auditable.
- **Deleting old `state.jsonl` at run start**: rejected — destroys the audit trail of previous segments; a floor is non-destructive and keeps history readable.
- **Letting the LLM seed its own first evidence**: rejected — the seed must be deterministic configuration, never model output.

## Consequences

- Live `connect_bounded` outside the window is refused at three layers (loop entry, per-step gate, inside `connect_bounded`) and audited.
- Fresh direct-egress runs work out of the box: the first `connect_bounded` can cite the deterministic seed `e1`.
- A run can only ground actions on evidence it observed itself; re-runs in a shared `run/` dir no longer inherit ids.
- Regression re-score of existing `run/e2e*`, `run/r1/*` dirs with the new binary is expected to be identical or stricter (honesty) — deltas must be recorded in HANDOFF, not silently accepted.
- No new dependencies.
