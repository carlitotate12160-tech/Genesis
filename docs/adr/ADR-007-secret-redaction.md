# ADR-007: Deterministic denylist redaction at every persisted/LLM boundary

- Status: PROPOSED (implemented by slice7; ACCEPTED after CI green)
- Date: 2026-12-14

## Context

PR #22 (squash 97830f9) made the audit effect and state entries store the full
`max_output_bytes`-capped body of `connect_bounded` responses so the scorer can
back facts. Any secret returned by an allowlisted origin (mandatory before the
W2 live widening) would then land in `audit.jsonl`, `state.jsonl`, and the LLM
message context, violating invariant 6 and AGENTS.md §1/§7.

## Decision

One small pure module `src/redact.rs` (`redact_secrets(&str) -> Redaction { text,
count }`), no new dependencies, hand-rolled scanners:

- line-oriented: auth header values, secret key-value pairs (denylist of key
  names; env/yaml/JSON forms), PEM private-key blocks;
- token pass: JWTs (`eyJ...` with 2+ dots), AWS key ids (`AKIA`/`ASIA` + 16
  upper alnum), `Bearer`/`Basic` values.

Wired at the choke points, so call sites cannot drift:

- `AuditLog::append_full` — detail plus typed `run`/`report` payloads; detail
  gains a `[redacted xN]` marker when redactions happened;
- `State::add` — entry content;
- reasoner — goal message and both observation builders (exec + connect_bounded)
  before they enter LLM context, plus the assistant echo;
- `main.rs` — CLI summaries (`exec`, `connect`, `observe`).

Replacements use `[REDACTED:<kind>]` placeholders; the secret value is never
retained anywhere.

## Alternatives rejected

- Entropy-based detection: false positives on `/proc` hex tables (e.g.
  `000013AC`) and file hashes, which the scorer relies on for fact backing
  (hex-aware trap1 check); would corrupt lab scoring.
- `regex` crate: new dependency; ADR-000 adds dependencies only when directly
  needed, and these patterns are simple enough to hand-roll safely.
- Redact only at display/UI: leaves raw secrets persisted in audit/state,
  violating invariant 6.

## Consequences

- Over-masking is possible by design (`K=V` masks to end of line); safe direction.
- Non-ASCII lines skip the key-value pass (byte-index safety) but still get the
  token pass.
- A verified fact that is itself a secret can no longer be fact-backed by the
  scorer; acceptable — invariant 6 forbids reporting secrets as facts.
- Pre-slice audit/state files are not retroactively rewritten (append-only
  invariant); lab content contains no secrets.
