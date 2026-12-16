# ADR-016: Wire-Cap Stop Framing Semantics (`EofKind::CapStop`, S14)

- Status: ACCEPTED (2026-12-16; implemented by PR #49 (S14), squash 8fb6705 merged 2026-12-16T08:11:41Z, CI green on PR head and main 8fb6705)
- Date: 2026-12-16
- Engages invariants 2 (truthful observation vs fact, `truncated=true`) and 8 (one bounded measurable effect per tool), building on ADR-013 (TLS + framing enforcement) and PR #38 (chunked size overflow guard).

## Context

`ExchangeJob::run` (`src/connect/transport.rs`) caps raw wire reads at `cap = scope.max_output_bytes.saturating_mul(2).max(8192) + 1024` (minimum 9216 bytes) to bound memory against hostile origins. Previously it returned `(Vec<u8>, bool)` (`clean_eof`), leaving `clean_eof = false` both when the peer closed prematurely below the cap (`UnexpectedEof`) and when our own reader stopped at `raw.len() >= self.cap`.

`parse_response` (`src/http.rs`) therefore could not distinguish a genuine peer truncation from our own wire cap, and threw `HttpError::BadResponse("incomplete chunked body (stream ended mid-chunk)")` on every valid `Transfer-Encoding: chunked` response larger than the wire cap — discarding status lines, headers, and up to ~9 KiB of valid body, while burning pacing budget on retries.

## Decision

1. **Tri-state stream termination (`EofKind`)**: Replace `clean_eof: bool` in `ExchangeJob::run`, `exchange`, `http_get`, and `parse_response` with `pub enum EofKind { Clean, Unclean, CapStop }`.
   - `Clean`: stream reached `Ok(0)` (TCP FIN or TLS `close_notify`).
   - `Unclean`: stream returned `UnexpectedEof` after handshake (below the wire cap).
   - `CapStop`: set exclusively when `raw.len() >= self.cap` in `ExchangeJob::run`. A hostile peer cannot trigger `CapStop` below our wire cap.

2. **Fallible chunked prefix decoder (`decode_chunked_prefix`)**: Used only when `EofKind::CapStop` on `Transfer-Encoding: chunked` responses.
   - Returns `None` (`HttpError::BadResponse`) on any actual framing syntax corruption inside already-received bytes (empty or non-ASCII-hex chunk size token before `;`, bad `\r\n` after a complete chunk payload, invalid byte at `input[size]` when `input.len() == size + 1`, or bare `\r`/`\n` inside an incomplete size line), so a hostile peer cannot launder corrupt framing into `Ok` by padding past the cap.
   - Tolerates cap-cut boundary positions as `Some((decoded_prefix, saw_zero_chunk))`: trailing partial size line with no `\r\n` yet (discarded), in-progress chunk with `input.len() <= size` (including `usize::MAX` and multi-digit hex sizes overflowing `usize`, without computing `size + 2`), cut between `\r` and `\n` at `input.len() == size + 1` (requiring `input[size] == b'\r'`), and `0`-size terminator chunk.
   - Complete-chunk arithmetic keeps `checked_add` (preserving PR #38 overflow protection). `truncate_utf8(..., max_bytes)` still caps output after framing.

3. **Behavior matrix**:

| Stream End | Framing | Behavior |
|---|---|---|
| `CapStop` | Missing `\r\n\r\n` (oversized head) | `Err(BadResponse("no header/body separator"))` |
| `CapStop` | `chunked` -> `decode_chunked_prefix` `Some((body, _))` | `Ok` with status/headers preserved, `truncated=true` |
| `CapStop` | `chunked` -> `decode_chunked_prefix` `None` (corrupt bytes) | `Err(BadResponse)` |
| `CapStop` | `Content-Length` | `Ok` with `body_raw[..min(cl, body_raw.len())]`, `truncated=true` |
| `CapStop` | Close-delimited | `Ok` with `truncated=true` |
| `Unclean` (below cap) | `chunked` mid-chunk | `Err(BadResponse)` (ADR-013 F1 preserved) |
| `Unclean` / `Clean` (below cap) | Unmet `Content-Length` | `Err(BadResponse)` (ADR-013 F1 preserved) |
| `Unclean` (below cap) | Close-delimited | `Ok` with `truncated=true` |
| `Clean` | Complete chunked / met CL / close-delimited | `Ok` (`truncated` reflects output cap only) |

## Alternatives Rejected

- **Raising the wire cap to 64–256 KiB**: rejected — weakens the memory-flood bound against hostile origins and still fails on any response larger than the raised cap.
- **Treating `CapStop` as `BadResponse` (status quo)**: rejected — discards valid status lines, headers, and body prefixes on every chunked response exceeding ~9 KiB and wastes pacing budget.
- **Dropping framing validation on `CapStop` (infallible prefix scan)**: rejected — would allow a hostile peer to pad past the wire cap and launder malformed chunk framing into an `Ok` observation.
- **Separate pacing budget counter for failed connects**: deferred — out of scope for S14; failed connects continue to consume pacing budget conservatively.

## Consequences

- Chunked, `Content-Length`, and close-delimited responses exceeding the wire cap produce truthful `status`, `headers`, and capped body prefix observations with `truncated=true`.
- Sub-cap framing errors (genuine premature EOF, unmet `Content-Length`, mid-chunk EOF) remain `BadResponse` errors and `AuditKind::Refusal` records.
- No new dependencies, no new `scope.json` fields, no changes to `genesis score` verdicts or output format.
