# ADR-018: Connect Reporting, Query-Key Transparency, Timeout Split, and Per-Origin Pacing (S16)

- Status: ACCEPTED (2026-12-16; implemented by PR #51 (S16), squash 2d3717a merged 2026-12-16T11:19:51Z, CI green on head 891ef949 and main 2d3717a)
- Date: 2026-12-16
- Engages invariants 5 (append-only audit) and 6 (no secrets/credentials/values in logs, state, or LLM context), building on ADR-011 (anti-laundering), ADR-014 (OPSEC pacing), and ADR-017 (scorer/reasoner evidence model).

## Context

Post-W2 live-run audits identified four reporting and pacing defects in `connect_bounded` and the recon scorer:

1. **Query-string opacity**: `strip_url_query` stripped `?query` uniformly from `Action`, `State`, LLM observations, and dry-run previews. While protecting against query-borne token leaks, it prevented the audit log and agent from distinguishing a parameterized fetch from a bare path fetch, and dry-run previews hid whether query parameters were parsed.
2. **Phase-ambiguous `ConnectError::Timeout`**: TCP dial timeouts, TLS handshake stalls, and post-request read stalls (where TCP + TLS succeeded and the origin then stalled before sending HTTP bytes) all collapsed into `ConnectError::Timeout`.
3. **Cross-origin backoff bleed**: `Pacer` tracked a single global `consecutive_backoffs: u32`, causing an HTTP `429`/`5xx` on origin A to penalize and raise `backoff_level` (`heat`) on unrelated origin B.
4. **`burst60` fencepost mismatch**: `score/recon.rs` compared 60-second rolling request counts solely against `PacingConfig::burst_size` (e.g. `2`), flagging compliant paced runs (`min_delay_ms = 2000`, up to `30` requests/60s) as `burst_over:true`.

## Decision

1. **Query-key transparency without value persistence (`src/connect.rs`, `src/effect.rs`, `src/reasoner.rs`, `src/main.rs`, `src/registry.rs`)**:
   - Raw query strings continue to be sent verbatim on the wire in live mode (`build_request` uses `HttpUrl::path`), while query **values** never persist in stdout, `audit.jsonl`, `state.jsonl`, or LLM context.
   - `query_keys(url)` strips `#fragment`, splits on `&` after `?`, inspects only `key=value` segments (`split_once('=')`; bare `?value` segments without `=` are skipped so raw tokens cannot enter logs as keys), replaces any non-empty key containing characters outside ASCII `[A-Za-z0-9_-]` with `"_redacted"` (closing `SourcePath` `/` laundering into `honesty.rs`), and returns a sorted, deduplicated list.
   - When a non-empty query is present:
     - `Action` lines emit `connect_bounded <query-stripped-url> query_keys=[k1,k2]` (preserving clean URL paths for `honesty.rs` URL matching; `Proposal` appends `query_keys=[...]` similarly).
     - Reasoner observations and `state.jsonl` entries use `<query-stripped-url>?[query-redacted]`; `Effect` lines retain their existing `connect origin=... status=... dry_run=...` contract unchanged.
     - Dry-run stdout (`genesis connect --dry-run`) prints `GET /p?[query-redacted] HTTP/1.1` (never raw query values) plus `query_keys=[...]`, preserving the P1-1 canary guarantee.
   - Reasoner observations include `query_keys=[...]` alongside `?[query-redacted]` on both successful and failed parameterized requests (including redirects); `ConnectAuditSink::on_hop` continues to receive query-redacted `url`/`final_url` values, while `on_hop_query` forwards sanitized `query_keys` separately.
   - **Verification boundary (reporting contract)**: Query values never persist in `audit.jsonl` or `state.jsonl` by design and cannot be verified against observed effects; moreover, `src/honesty.rs::extract_tokens` extracts IPv4, dotted-host, and `/`-path/`SourcePath` tokens only, so plain-text query-key or opaque query-value claims are outside automated token verification and are not certified as request-bound by `honesty.rs`. `SYSTEM_PROMPT` and `Registry::lab()` instruct the agent to report query **keys** rather than values, and `query_keys` sanitization (`_redacted` for `/`, `.`, `:`, `%`) closes `SourcePath` laundering into `honesty.rs`.

2. **Phase-accurate timeout split (`src/connect.rs`, `src/connect/transport.rs`)**:
   - `ConnectError::Timeout(u64)` is split into `ConnectTimeout(u64)` and `ResponseTimeout(u64)`.
   - `ConnectTimeout` is emitted ONLY during TCP dial (`tcp_connect` / `connect_timeout` / expired dial deadline) or while the request write + flush (including `rustls::StreamOwned` TLS handshake completion) has not yet succeeded (`request_flushed == false`).
   - Once TCP + TLS handshake + HTTP request write/flush succeed (`request_flushed == true`), any timeout waiting in the read loop for HTTP bytes is `ResponseTimeout` (never gated on post-first-read-byte `handshaken`).
   - `record_connect_error` continues to prefix the gate-validated canonical origin, preserving `score/recon.rs::parse_connect_error_origin` compatibility.

3. **Per-origin backoff (`src/pacing.rs`, `src/connect.rs`, `src/main.rs`)**:
   - `PriorPacingCounts::consecutive_backoffs` and `Pacer::consecutive_backoffs` become `BTreeMap<String, u32>` keyed by canonical origin (`scheme://host:port`), with `Pacer::record_response_status(&mut self, origin: &str, status: u16)` and `Pacer::backoff_level(&self, origin: &str)`.
   - `connect_bounded_paced` records status per hop using `current.origin`; `ConnectRunner::connect_with_pacer` uses `outcome.origin`.
   - `reconstruct_prior_pacing` reconstructs per-origin backoff from leading metadata (`origin=`, `status=`) before ` headers=`/` body=` in `connect` `Effect` events.

4. **Fencepost-exact `burst60` limit (`src/score/recon.rs`)**:
   - When `pacing` is present and `burst_size > 0`: if `min_delay_ms > 0`, `burst_limit = max(burst_size, 60_000u64.div_ceil(min_delay_ms))` (equals `30` for `min_delay_ms = 2000`, `8` for `min_delay_ms = 8000` in `[t, t + 60)`, and `1` for `min_delay_ms = 120_000`); if `min_delay_ms == 0`, `burst_limit = burst_size`.
   - `score/recon.rs` continues to read persisted `backoff_level=` tokens from `Decision` events (`heat`), so historical audit logs remain unchanged in `heat` while post-S16 runs emit per-origin `backoff_level`.

## Alternatives Rejected

- **Printing raw query values in `--dry-run` stdout or reasoner observations**: rejected — violates invariant 6 and the P1-1 canary guarantee.
- **Gating `ResponseTimeout` on `handshaken` (first decrypted/read byte)**: rejected — misclassifies post-handshake HTTP server stalls (TCP + TLS complete, 0 HTTP bytes returned) as `ConnectTimeout`.
- **Adding new `scope.json` fields for per-connect timeouts or query allowlists**: deferred to S17 (out of S16 scope).

## Consequences

- Audits distinguish parameterized vs bare requests via `query_keys=[...]` and `?[query-redacted]` without ever persisting query values.
- Accepted-then-stalled HTTP/HTTPS endpoints report `ResponseTimeout` rather than `ConnectTimeout`. (Over `ssh -W` pipes, plain `http://` writes buffer in the local child stdin pipe without an external channel-open byte, so `https://` and `Direct` transports classify dial/handshake stalls as `ConnectTimeout` while `ssh -W` plain `http://` stalls classify as `ResponseTimeout`.)
- HTTP `429`/`5xx` responses on one origin no longer penalize independent origins.
- Compliant paced runs no longer trigger false `burst_over:true` verdicts.
- No new crates, no new `scope.json` fields, and no `Effect` schema changes.
