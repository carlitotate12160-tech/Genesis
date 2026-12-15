# ADR-009: live-window enforcement — the owner window is a required, code-enforced field in `scope.json`

- Status: ACCEPTED (2026-12-15; implemented by PR #28, squash af48365, CI green)
- Date: 2026-12-15
- Implements the window half of the W1 spec (HANDOFF §6 item 7) and owner decisions 2/4 (HANDOFF §5)

## Context

Live widening (first step: W1, read-only over `transport: ssh`) is authorized only inside an explicit owner window (project-instructions §2). Until now the window existed only procedurally: `TransportConfig::Ssh` was already in the code, but nothing required or checked a time window, so a stale live `scope.json` could be executed at any later time. Chat was already rejected as a window (owner decision 2026-12-14: chat is not an authorization window), but "authorization comes only from deterministic configuration" means the window must be **read and enforced by the code**, not merely written into a file (serde silently ignores unknown fields, so an unparsed `window` key would be decorative authorization).

## Decision

1. `scope.json` gains an optional `window: { "start_unix": u64, "end_unix": u64 }` (inclusive bounds, unix seconds).
2. When `transport.kind == "ssh"` (a live, non-lab host), `window` is **required**: without it, every entrypoint (`run`, `exec`, `connect`) refuses with `ScopeError::WindowRequired`, recorded as a `refusal` event in `audit.jsonl`.
3. Whenever a window is present (any transport), it is enforced at run start and **re-checked before every executed command** via `Scope::check_window(now_unix)`: outside the bounds the action is refused and audited (`ScopeError::OutsideWindow`). A window expiring mid-run therefore stops the run at the next step.
4. Lab transports (`ssh_lab`, `docker_exec`) without a window remain valid (serde default `None`), so all existing lab `scope.json` files keep working. `genesis init` still creates lab-only scopes; live scopes are hand-written by the owner per window and live only in gitignored `run/` dirs.
5. `dry_run` passes go through the same window gate (identical code path), so the W1 dry-run first pass must also happen inside the window.

## Alternatives rejected

- **Procedural-only window** (human discipline, no code check): rejected — not deterministic; a stale live `scope.json` would stay reusable indefinitely.
- **Window key parsed but not enforced**: rejected — decorative authorization violates invariant 1 (reasoning is never authorization; configuration must have real effect).
- **Relative duration** ("valid for 2h after creation") instead of explicit bounds: rejected — the owner window is an explicit interval, not a replayable duration.

## Consequences

- W1 can now be expressed exactly as specified: `transport: ssh` + explicit `window` + `command_policy: allowlist` + `dry_run` first pass, `max_steps` ≤ 15, empty `high_impact_tools`/`connect_allowlist`.
- Negative controls: ssh without window → refused + audited; expired window → refused at `run` start and at every `exec` step; lab scopes unchanged (regression: re-score of `run/e2e*` identical to `fb137dc`).
- No new dependencies; `Scope` gains one field, one method, one helper (`now_unix`).
