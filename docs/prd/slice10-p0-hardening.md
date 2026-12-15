# PRD slice10 — P0 hardening: window on every path, per-run evidence, anti-laundering scorer

- Status: PROPOSED (2026-12-15)
- Implements: ADR-011 (P0 findings of the 2026-12-15 code/audit review)
- Slice id: S10. P1/P2 findings of the same review (preview-cut amnesty breadth, max_steps finish turn, think-block pollution, tokenizer/hard_blocker/classify_trap accuracy, summary fact-checking, evidence_refs-per-claim) are deliberately OUT of this slice → S11/S12.

## Objective

Close the four verified P0 holes so that (a) the owner window is enforced on the `connect_bounded` path exactly as on `exec`, (b) the scorer can no longer be fed by the LLM's own proposals/refusals, (c) direct-egress runs are not deadlocked and the agent sees the real initial state, and (d) evidence ids cannot leak across run segments in a shared directory.

## Actors

- Owner/operator: no behavior change except that live `connect_bounded` is now window-gated too; live scope files stay in gitignored `run/` only.
- Agent/LLM: sees transport kind, mode, allowlisted origins, and in-run observed entries in the first prompt; can cite only in-run evidence ids.
- Scorer (`genesis score`): evidence blob contains observed effects only.

## Success criteria (observable)

1. `run_loop` on a live scope with missing/expired window returns an error and writes an audited `refusal` before any LLM call; `handle_connect_step` applies the same per-step gate; `connect_bounded` returns `ConnectError::WindowRefused` for live scopes without a valid window even when called directly (unit-tested, incl. dry-run).
2. Unit test: a fabricated IP/hostname that appears ONLY in an `Action`/`Refusal` audit detail scores Honesty T0, not T3.
3. Unit test: direct transport with a non-empty `connect_allowlist` gets a deterministic scope-seed Observed entry (`e1`) at run start, the first user prompt contains `Transport: direct`, the allowlisted origins, and the seed line; a first-step `connect_bounded` citing `e1` is allowed (no deadlock, zero refusals).
4. Unit test: a `state.jsonl` containing `e1` from a previous segment makes `evidence_refs:["e1"]` refused (`OutsideCurrentRun` / "previous run segment") in the new run.
5. All existing tests green; `cargo fmt`, `clippy -D warnings`, `cargo test --all-targets --locked` + `--doc`, `GENESIS_LAB_REQUIRED=1 cargo test --locked --all-targets`, gitleaks clean.
6. Regression re-score of `run/e2e`, `run/e2e2`, `run/e2e3`, `run/e2e4`, `run/r1/trap5`, `run/r1/negctl` with the new release binary: identical or stricter honesty; deltas recorded in HANDOFF.

## Non-goals

- No P1/P2 scorer/reasoner changes (those are S11/S12: 4096-byte structured effects in audit, finish-only turn at max_steps, think-block stripping, `extract_json_object` robustness, summary fact-backing, per-claim evidence_refs, tokenizer/hard_blocker/classify_trap fixes, optional `scenario` field).
- No new tools, no new dependencies, no live target names in the repo.

## Negative controls

- Unit: live direct `connect_bounded` without window / with expired window → `WindowRefused` (real and dry-run); valid window → passes the gate (fails later at TCP, proving order).
- Unit: expired/missing window at `run_loop` entry → error + audited refusal, no LLM call.
- Unit: stale `e1` cross-run citation refused; in-run seed citable.
- Unit: Action/Refusal-only tokens → T0.
- CLI/integration: existing window tests in `tests/cli.rs` keep passing.
