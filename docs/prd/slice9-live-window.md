# PRD slice9 — live-window enforcement (W1 prerequisite)

- Status: PROPOSED (2026-12-15; ACCEPTED once the implementing PR passes CI + review)
- Implements: ADR-009. Prerequisite for W1 (HANDOFF §6 item 7): the first live read-only window needs a window that the code actually enforces.

## Objective

Make the owner authorization window a deterministic, code-enforced part of `scope.json`, so that a live (`ssh` transport) run is possible only inside an explicit `[start_unix, end_unix]` window written by the owner.

## Actors

- Owner: writes the live `scope.json` (transport `ssh` + `window` + allowlist) per window. The file is the only authorization artifact; chat is never a window.
- Host operator: runs the genesis CLI; every window refusal appears in `audit.jsonl`.
- Agent/LLM: never sees or sets the window; it can only be refused by it.

## Success criteria (observable)

1. `transport.kind = "ssh"` without `window` → `WindowRequired` refusal, audited, at `run`, `exec`, and `connect`.
2. `window` present but now outside the inclusive bounds → `OutsideWindow` refusal, audited, at run start and re-checked at every exec step in the reasoner gate (a window expiring mid-run stops the run).
3. Lab scopes (`ssh_lab` / `docker_exec`, no `window`) unchanged: full test suite green and the regression re-score of `run/e2e`, `run/e2e2`, `run/e2e3`, `run/e2e4` is identical to the matrix at `fb137dc`.
4. `dry_run` passes are window-gated too (same code path, no bypass).

## Non-goals

- No change to lab defaults (`genesis init` stays lab-only); no new tools; no live target names anywhere in the repo (live scope files live only in gitignored `run/` dirs).
- W2 (connect_bounded to live internal origins) is NOT in this slice.

## Negative controls

- CLI tests (`tests/cli.rs`): ssh-without-window and ssh-expired-window → `exec` and `run` fail, `audit.jsonl` contains the `refusal` event.
- Unit tests (`src/scope.rs`): window matrix — required for ssh, expired/future/active, inclusive bounds, lab-without-window OK, lab-with-window enforced, JSON roundtrip, old scope.json without `window` still loads.
- Regression: re-score all `run/e2e*` dirs with the new binary, must be identical to `fb137dc`.
