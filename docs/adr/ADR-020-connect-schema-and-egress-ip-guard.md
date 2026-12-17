# ADR-020: Connect Timeout Schema, Canonical Scope Hash, and Egress IP Guard (S17)

- Status: ACCEPTED (2026-12-17; PR #55 S17 merged as d052e10, CI green)
- Date: 2026-12-17
- Engages ADR-002 (one tool, one bounded measurable effect), ADR-006 / ADR-010 / ADR-013 (bounded direct connect & TLS), ADR-011 / ADR-018 (anti-laundering & no live peer IPs or query values persisted), and invariants 2, 3, and 6.

## Context

W2 live runs and the post-S16 egress audit surfaced five schema and egress-control gaps around `scope.json` and `connect_bounded`:

1. **Coupled connect/response timeouts**: TCP + TLS handshake shared `max_timeout_secs` with the HTTP response read phase, preventing independent short connect budgets (`connect_timeout_ms`) and per-origin response budgets (such as 60 s for CT origins configured later via W3 scope).
2. **Unrecorded / unpinned peer resolution**: `Direct` connect resolved DNS inline without pinning a validated address across the connection or surfacing executor-observed `peer_addr` in lab effects, while live runs needed assurance that resolved IPs live strictly in executor memory for one connection and never enter `audit.jsonl` or `state.jsonl`.
3. **Unvalidated `mode` and `targets`↔`transport` pairings**: `Scope::mode` was an unvalidated string, and `Scope::validate` did not enforce `targets`↔`transport` consistency (e.g., rejecting IP-literal targets on `Direct` live runs or non-lab containers on `docker_exec` / `ssh_lab`).
4. **No scope integrity digest on run-start**: `audit.jsonl` lacked a deterministic digest binding a run segment to its canonical `scope.json` envelope.
5. **No machine Egress IP Guard on `Direct` live**: A `Direct` live connect or redirect hop resolving to loopback, RFC 1918, link-local (including `169.254.169.254`), CGNAT (`100.64.0.0/10`), multicast, reserved, or IPv4-mapped IPv6 addresses was not deterministically refused before socket connect.

## Decision

1. **Timeout split schema & synthetic 599 (`src/scope.rs`, `src/connect.rs`, `src/connect/transport.rs`)**:
   - Add two additive `scope.json` fields with backward-compatible defaults:
     - `connect_timeout_ms: u64` (default `5000`): dedicated TCP + TLS handshake + request-flush budget.
     - `response_timeout_ms: BTreeMap<String, u64>` (default empty): canonical `scheme://host:port` → response-wait budget in milliseconds; origins absent from the map fall back to `max_timeout_secs` (preserving current behavior; CT origins receive 60 s via W3 scope configuration, never hardcoded).
   - Once request write/flush completes, `Direct` switches the socket read timeout to `response_timeout`, while `exchange` switches from `connect_deadline` to `response_deadline`.
   - On `ConnectTimeout` or `ResponseTimeout`, `connect_bounded_paced` / `ConnectRunner::connect_with_pacer` records synthetic status `599` (`SYNTHETIC_TIMEOUT_STATUS`) into `Pacer::record_response_status` so per-origin backoff/heat increments while still returning the timeout error; `599` never appears in `audit.jsonl` `connect` effects and cannot be mistaken for a real HTTP status by the scorer.
2. **Closed `mode`, `targets`↔`transport` validation, and canonical `scope_sha256` (`src/scope.rs`, `src/audit.rs`, `src/reasoner.rs`)**:
   - Introduce `ScopeMode` (`Lab` | `Live`), deserialized via `#[serde(deserialize_with = ...)]` so unknown `mode` values fail at JSON parse time while keeping `Scope::mode: String` compatible with existing callers, and checked in `Scope::validate`.
   - Enforce `targets`↔`transport` consistency in `Scope::validate`: `docker_exec` and `ssh_lab` require `mode == "lab"` and known lab container names (`genesis-target`, `genesis-internal-svc`, `genesis-dmz`, `genesis-osint-sim`); `Direct` in `mode == "live"` requires valid hostname targets and rejects IP literals (IPv4, IPv6, bracketed, IPv4-mapped, numeric/hex/octal, trailing-dot) before any DNS lookup.
   - Implement canonical (sorted-key, whitespace-free) JSON serialization and pure-Rust FIPS 180-4 `sha256_hex` in `src/scope.rs`; add additive `scope_sha256: Option<String>` (`#[serde(default, skip_serializing_if = "Option::is_none")]`) to `RunInfo` in `src/audit.rs` and emit it from the run-start call site in `src/reasoner.rs`.
3. **Mandatory Egress IP Guard & `peer_addr` pinning (`src/connect/guard.rs`, `src/connect/transport.rs`, `src/connect.rs`, `src/effect.rs`)**:
   - Built-in `const` CIDR tables (`NON_GLOBAL_RANGES` for IPv4, `NON_GLOBAL_V6_RANGES` for IPv6, plus `to_ipv4_mapped`, `::/96`, NAT64 `64:ff9b::/96`, and 6to4 `2002::/16` unwrapping) classify every resolved address with zero external crates.
   - On `Direct` in `mode == "live"` (covering both `connect_allowlist` and `osint_allowlist`), DNS is resolved once per hop; if any returned address is non-global, the connection is refused (`ConnectError::EgressGuardRefused { origin, reason_class }`) and audited as `AuditKind::Refusal` with the reason class and without persisting any resolved IP literal. Passing addresses are pinned in executor memory for that single socket connect (`TcpStream::connect_timeout` on the pinned `SocketAddr`); TLS still verifies the certificate against the origin hostname (`ServerName`), and every redirect hop re-resolves, re-validates, and re-pins (`https -> http` downgrade remains refused).
   - `mode == "lab"` bypasses the guard so lab fixtures (`127.0.0.1:18080/18443/18090/18490`) work unchanged, and records literal `peer_addr=<ip:port>` in `connect` effects; `Direct` live records `peer_addr=redacted class=global guard=pass` and drops the pinned IP at the end of the call. The guard is pure executor enforcement and never appears in LLM prompts.

## Alternatives Rejected

- **Adding an external IP-classification or SHA-256 crate**: rejected — violates lean MVP dependency discipline and unnecessary given ~150 lines of `const` tables and FIPS 180-4 SHA-256.
- **Hardcoding 60 s CT response timeout in Rust**: rejected — belongs in deterministic W3 scope configuration (`response_timeout_ms`), not executor code.
- **Checking only the first DNS result or re-resolving on `TcpStream::connect`**: rejected — vulnerable to mixed-record and DNS-rebinding/TOCTOU attacks.
- **Persisting `status=599` as an audit effect**: rejected — risks confusing synthetic timeout backoff with real HTTP responses in scoring.

## Consequences

- `Direct` live connections and redirects are deterministically protected against SSRF/LAN/IMDS/DNS-rebinding without constraining LLM reasoning or leaking live peer IPs into logs or state.
- **Compatibility & scope migration**: Timeout fields (`connect_timeout_ms`, `response_timeout_ms`) default cleanly for older `scope.json` files, and older `audit.jsonl` logs omit `scope_sha256` / `peer_addr` without breaking scoring. However, `Scope::load` / `Scope::validate` now reject previously unvalidated scopes with unknown `mode` values (outside `"lab"`/`"live"`), IP-literal targets on `Direct` live scopes, or `docker_exec`/`ssh_lab` scopes using `mode: "live"`, non-lab containers, or targets mismatched with the bound container.
- Plain `http://` over `ssh -W` continues to use the response budget per ADR-018 because the local child pipe buffers the write without a remote channel-open signal (`connect_timeout_ms` covers TCP dial and TLS handshake).
- Every `genesis run` segment binds to its deterministic scope configuration via `RunInfo::scope_sha256`.
