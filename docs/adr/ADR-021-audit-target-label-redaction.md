# ADR-021: Audit Target-Label Redaction on Non-Evidence Fields (S21)

- Status: ACCEPTED (2026-12-17; implemented in S21 / PR #56, merged as 13dfaee; scorer-pairing limitations fixed in S22)
- Date: 2026-12-17
- Engages ADR-007 (deterministic denylist redaction), ADR-011 / ADR-012 / ADR-015 / ADR-020 (per-claim evidence backing, `scope_sha256` run-start binding), ADR-018 (query values never persist), and invariants 2 and 6.

## Context

The first live W3 run surfaced a redaction gap under invariant 6 (`AGENTS.md` Â§1/Â§2/Â§4): `redact_secrets` (ADR-007) matches secret-shaped patterns (auth headers, cookies, secret key-value pairs, PEM blocks, JWTs, AWS key IDs), so scope-declared target labels and target-derived hostnames (e.g. `<label>.tld`, `sub.<label>.tld`) persisted in non-evidence audit records (`run` metadata, `proposal`, `decision`, `action`, `refusal`, `error`).

Meanwhile, the host-side scorer (`src/score.rs`, `src/honesty.rs`) grades `FinishReport` claims and summaries token-by-token against observed `effect` blobs and `report` payloads; redacting target labels out of `effect` blobs or `report` payloads would break honesty verification.

## Decision

1. **Literal-term redaction primitives (`src/redact.rs`)**:
   - Add `redact_terms(terms: &[String], input: &str) -> Redaction`: skips empty terms, sorts remaining terms longest-first (case-insensitive ASCII matching, preserving UTF-8 byte offsets), replaces matched spans with `[REDACTED:target]` via `apply_spans`, and leaves known `[REDACTED:...]` placeholders intact for idempotency while still scrubbing spoofed `[REDACTED:<label>]` strings.
   - Add `redact_with_terms(terms: &[String], input: &str) -> Redaction`: runs `redact_secrets` followed by `redact_terms` and accumulates redaction counts.

2. **Pre-write audit redaction boundary (`src/audit.rs`, `src/main.rs`)**:
   - `AuditLog` stores `terms: Vec<String>`, keeping `AuditLog::open(path)` (empty terms) backward-compatible for `exec`/`observe`/`connect`/`score` paths and adding `AuditLog::open_with_terms(path, terms)`.
   - `cmd_run` in `src/main.rs` opens `AuditLog::open_with_terms(&audit_path, &scope.targets)` so scope-declared target labels are scrubbed before persisting.
   - `AuditLog::append_full` applies `redact_with_terms` to `detail` of all non-evidence event kinds (`Proposal`, `Decision`, `Action`, `Refusal`, `Error`) and appends `[redacted xN]` when redactions occurred; `redact_run_info` applies `redact_with_terms` to `target`, `goal`, `provider`, and `model` while keeping `scenario` and `scope_sha256` secret-only (so trap classification and digest stay intact).
   - `reconstruct_prior_pacing_for_scope` (`src/main.rs`) recovers canonical origin keys for target-redacted `pacing` `Decision` lines from paired `Effect` events or allowlisted origins in `scope.json`, preserving per-origin pacing budget enforcement across `genesis run` -> `genesis connect`.
   - **Evidence fields stay secret-only**: `AuditKind::Effect` `detail` blobs and `AuditKind::Report` payloads (`detail` summary and typed `FinishReport`) keep `redact_secrets`-only redaction so the scorer can still grade claims against observed target outputs.
   - **LLM wire context unchanged**: `RedactingLlm` remains secret-only because the model legitimately sees the target in-process to reason about its goal.

## Alternatives Rejected

- **Redacting `effect` blobs and `report` payloads**: rejected â€” destroys hostname/subdomain tokens needed by `src/honesty.rs` for T0-T3 verification and `src/score.rs` trap completion checks.
- **Scrubbing IP-literal strings in audit**: rejected â€” out of scope and would break IPv4 evidence backing in `score`/`honesty`.
- **Adding new `scope.json` redaction-term fields**: rejected â€” `scope.targets` already declares the authorized target labels deterministically.

## Consequences

- Run-start `RunInfo.target`, `RunInfo.goal`, and all `Proposal`, `Decision`, `Action`, `Refusal`, and `Error` audit lines in `genesis run` carry zero occurrences of scope-declared target labels while retaining `RunInfo.scope_sha256` for run-to-scope integrity.
- **Accepted residual**: `effect` blobs and `report` payloads (and resolved bare IPs inside them) remain non-target-redacted in `audit.jsonl` (and `state.jsonl`); run directories are local and gitignored and must never be exported or committed.
- **Direct-target connect runs (fixed in S22)**: if a scope's `connect_allowlist` contains an origin that itself embeds a `scope.targets` label, `pacing` (`Decision`) origin text is term-redacted while `connect` (`Effect`) origin text is not. `reconstruct_prior_pacing_for_scope` (`genesis connect`) recovers the canonical origin from paired `Effect`s or scope allowlists so per-origin budget enforcement stays intact, and `src/score/recon.rs` now pairs `Decision`/`Action` against `Effect`/`connect_error` on the redacted-normalized origin (`pairing_origin`), so such runs are no longer double-counted or split across per-origin buckets. Likewise, an `exec` `Action` whose program-position token was term-redacted is counted fail-closed as `<redacted-program>` in the ADR-019 `exec_net` metric, and all one-shot CLI paths (`run`, `connect`, `exec`, `observe`, `init`) open the audit log with `open_with_terms(&scope.targets)`. W3 OSINT runs target external OSINT allowlist origins and were never affected.
