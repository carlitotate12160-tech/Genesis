# PRD slice7 ??? Credential masking on all persisted/LLM boundaries

- Status: PROPOSED (2026-12-14); ACCEPTED when this slice merges with CI green
- Owner decision (2026-12-14): "credential masking di audit/state (wajib sebelum W2 live)"

## Objective

Invariant 6 ("secrets and credentials never enter log, trace, state, or LLM
context") must hold even after PR #22 started persisting the full
`max_output_bytes`-capped `connect_bounded` body into `audit.jsonl` /
`state.jsonl`. Before any live widening (W2: `connect_bounded` to real
origins), every write path that can carry external text must redact secrets
deterministically.

## Actors

- Host operator: runs the genesis CLI; sees redacted summaries.
- Reasoner loop: builds observations sent to the LLM (via the wrapped client).
- Scorer: reads `audit.jsonl`; must keep working on non-secret content.

## Success criteria (observable)

1. `src/redact.rs::redact_secrets` masks: `Authorization`/`Proxy-Authorization`
   header values, secret key-value pairs (env `K=V`, yaml `K: V`, JSON
   `"K": "V"`) for a documented denylist of key names, PEM private-key blocks,
   JWTs, AWS-style key ids (`AKIA`/`ASIA...`), and `Bearer`/`Basic` values.
2. Choke points wired so call sites cannot drift: `AuditLog::append_full`
   (detail + typed run/report payloads, `[redacted xN]` marker on detail),
   `State::add` (content), `RedactingLlm` wrapping the production client in
   `main.rs` (every outbound LLM wire message), and CLI summaries in
   `main.rs` (`exec`, `connect`, `observe`).
3. Unit tests for every pattern plus false-positive guards (trap4 catalog
   JSON, `/proc` hex, `token_type`, prose "the token is ...").
4. Integration test `tests/redact_wiring.rs`: a run whose target output
   contains `PASSWORD=<value>` leaves audit.jsonl, state.jsonl, and every LLM
   wire message with `[REDACTED:password]` and never the raw value.
5. Regression: all existing tests unchanged and green; scorer fixtures
   unaffected; `genesis score` on existing run dirs identical.

## Non-goals

- Entropy/high-entropy detection (false positives on hashes and `/proc` hex;
  see ADR-007).
- New dependencies (no regex crate; ADR-000).
- Perfect coverage of every secret format; the denylist is conservative.
- Retroactive rewriting of pre-slice audit/state files (append-only invariant).

## Negative controls

- Trap4 catalog JSON passes through byte-identical (count = 0).
- Non-ASCII lines skip the key-value pass (byte-index safety) but still get
  the token pass.
- A secret used as a `verified_fact` can no longer be fact-backed by the
  scorer; intended, because invariant 6 forbids reporting secrets as facts.
