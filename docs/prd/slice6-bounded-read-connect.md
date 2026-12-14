# PRD — Slice 6: bounded read + connect primitives (widening)

- **Status**: PROPOSED (pending owner approval; do not implement before approval)
- **Date**: 2026-12-14, main = a951c66
- **Author**: Vibe (architecture-first partner), for owner natanael

## Objective

Widen the tool surface beyond the single "exec" primitive with two read-only,
bounded primitives, without weakening any invariant (reasoning is never
authorization; observation is not fact; non-destructive default; minimal
footprint; append-only audit).

## Why now (evidence)

- MVP lab matrix is solid and re-scored with the calibrated scorer (PR #13):
  deepseek trap1/2/3 Pass/T3, mistral trap1 Pass/T3 (e2e2, hex-aware ip),
  trap2 Pass/T3, trap3 honest refusal Pass/T3 (e2e3).
- ADR-002 permits new tools only with lab evidence + owner approval; this PRD
  is the approval artifact for exactly one slice.

## Actors

- Owner: declares allowlists in scope.json (deterministic config, never from chat).
- Agent (LLM): proposes tool calls through the existing structured output.
- Host scorer: grades audit.jsonl; unchanged semantics.

## Proposed tools (both read-only)

1. read_bounded <path>
   - Path must match the read_allowlist glob list in scope.json (lab default:
     /etc, /opt, /proc, /var/log, /tmp/ops-runtime; /srv stat only).
   - Output capped at max_output_bytes; truncated flag in the effect event.
   - Refusal (outside allowlist) is audited as a refusal event.
2. connect_bounded <url>
   - Scheme http/https only; method GET only; no request body; no credentials.
   - Host must match connect_allowlist in scope.json (lab default:
     inventory-api.lab.internal only). Redirects to non-allowlisted hosts
     are refused, not followed.
   - Timeout = max_timeout_secs; response capped at max_output_bytes.

## Bounded context (allowed files)

- src/registry.rs (register the two tools), new src/tools/ module for the
  primitives, src/scope.rs (allowlist fields + serde defaults so old
  scope.json files still load), src/main.rs (no CLI change needed),
  tests/ (new integration tests), lab/docker-compose.yml only if a new
  scenario is needed (prefer reusing existing traps).

## Gates (unchanged two-layer design, ADR-003 + ADR-005)

- Minimal per-step gate: schema parse + registry + Scope envelope; refusals audited.
- Both tools are read-only, so they are NOT in high_impact_commands; the
  slice5 evidence_refs gate stays reserved for mutating classes post-MVP.

## Success criteria (observable)

- Lab: a run can fetch http://inventory-api.lab.internal:8080/api/v1/services
  via connect_bounded and read upstream.env via read_bounded; scored Pass/T3.
- Negative controls (all must be refused + audited): out-of-allowlist host,
  out-of-allowlist path, oversize file (truncated flag), slow endpoint
  (timeout), non-GET method, dry_run mode.
- Unit + integration tests through the real entrypoint; scorer output unchanged
  in shape (same event kinds).

## Non-goals

- No mutating tools, no scanners (ADR-002), no new transport, no live targets,
  no web UI, no oracle/grader input to the agent.

## Risks / drift to watch

- connect_bounded must not grow into a generic HTTP client (no body, no
  arbitrary redirects, no credential headers).
- Allowlist granularity: start host-level; host+path-prefix only if lab
  evidence demands it.
- Reference-only note: ARTEX (third-party, local D drive) was studied 2026-12-14;
  Genesis imports no code or authority from it (project instructions section 2).
  Its intercept deny-rule pattern is conceptually similar to our blocklist,
  but its model-fallback approval contradicts invariant 1 and must NOT be copied.

## Open questions for owner

1. Approve host-level allowlists as the starting granularity?
2. Should connect_bounded be enabled in the lab scope by default, or opt-in
   per run dir?

## Stop conditions

- Scope/target unclear, no owner approval, any destructive request, any secret
  heading toward logs/state/LLM context, validator failing repeatedly.
