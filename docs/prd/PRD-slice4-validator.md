# PRD Slice 4: Validator (deterministic proposal gate)

- Status: PROPOSED (becomes ACCEPTED when this slice passes review + CI)
- Date: 2026-12-14

## Objective

Close the loop between reasoner output and the executor with a deterministic
validator, so that no LLM output can reach the executor unless it is
schema-valid, grounded in observed evidence, addressed to a registered tool,
and inside the scope allowlist (command and arguments).

## Actors

- Reasoner (LLM, slice 5): proposes one JSON object per step. Never authorizes.
- Validator: pure function `validate(raw, state, registry, scope)` in `src/validator.rs`.
- CLI/executor: unchanged; consumes only validated proposals.

## Success criteria (observable)

- Proposal schema: `hypothesis`, `evidence_refs`, `action` (`exec`/`stop`/`ask`),
  `expected_effect`, `confidence` in [0,1]; unknown fields rejected.
- Every cited evidence ref must exist and be labeled `observed`
  (`State::require_observed`); `exec` requires at least one ref.
- `exec` tool must resolve in the `Registry`; command + args must pass
  `Scope::check_invocation` (allowlisted name, no shell metacharacters,
  no `..`, no NUL).
- Covered by unit tests in `src/validator.rs` and integration tests in
  `tests/validator.rs` through real run dirs made by the binary.
- CI green: fmt, clippy -D warnings, nextest, doctests, machete, gitleaks.

## Non-goals

- No LLM calls, no network, no reasoner loop (that is slice 5).
- No new tools; the command vocabulary is unchanged.

## Negative controls

Unknown evidence id, non-observed evidence, ungrounded exec, unregistered
tool, non-allowlisted command, metacharacter argument, malformed JSON,
out-of-range confidence: each rejected with a typed error and a test.
