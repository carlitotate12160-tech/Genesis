# ADR-006: connect_bounded — bounded plain-HTTP GET over SSH direct-tcpip

- Status: PROPOSED (slice 6 implementation; flip to ACCEPTED by micro-PR after CI green, same pattern as ADR-004/005)
- Date: 2026-12-14

## Context

The lab traps are solvable with exec alone, but a realistic foothold needs one read-only network primitive to fetch internal HTTP services from the target's own network position (e.g. the inventory API discovered via upstream.env). curl/wget are deliberately absent from the lab PATH, and installing tools is forbidden (LOTL). read_bounded was considered and dropped (PRD v3 finding B): exec is already bounded, and a separate file-read allowlist would be bypassable via `exec cat` and would erase the OS-level Permission denied effects the scorer relies on for traps 2/3.

## Decision

Add ONE new primitive, `connect_bounded <url>`, implemented host-side in flat `src/connect.rs`:

1. Plain http:// only. https:// is refused deterministically (audited refusal); TLS is postponed to a future slice that explicitly approves a TLS crate and a Cargo.toml change. Zero new dependencies in this slice.
2. Transport: minimal HTTP/1.1 GET over an SSH direct-tcpip channel (`ssh -W host:port`) from the scoped remote's network position. Same code path works for `TransportConfig::Ssh` post-MVP. `TransportConfig::DockerExec` returns a clean domain error (no panic). Lab sshd_config uses `AllowTcpForwarding local` (least privilege: direct-tcpip only, no remote -R forwarding); the change requires a compose rebuild because the file is COPYed at image build.
3. Canonical origin = scheme://host:port with default port filled (http -> 80), host lowercased. scope.json gains `connect_allowlist` (canonical origins, default EMPTY = all connect refused until the owner opts in per run dir). Match is exact string equality on the canonical origin. Allowlist contents are NEVER injected into SYSTEM_PROMPT (oracle-leak boundary).
4. URL validation rejects control characters and spaces (request/header injection guard), userinfo, and IPv6 literals; the request line is rebuilt only from validated parts and always sends `Connection: close`. Redirects: max 3 hops, every redirect origin must itself be allowlisted.
5. Gate: connect_bounded is in the new scope field `high_impact_tools` (default contains connect_bounded), wired to the ADR-005 evidence gate: without >=1 evidence_refs all passing `State::require_observed` the step is REFUSED and audited. Timeout = max_timeout_secs; response capped at max_output_bytes with a truncated flag; the effect event records request target, status line, headers, and body preview. dry_run prints the request without sending.

## Alternatives rejected

- read_bounded as a separate tool: bypassable via exec cat; erases real Permission denied evidence (PRD v3 B).
- TLS now: would require a new crate and a Cargo.toml change; not allowed in this slice.
- Generic HTTP client (methods, bodies, credential headers): scope creep; GET-only, no body, no credential headers, no cookies.

## Consequences

- Default lab behavior is unchanged: empty connect_allowlist means connect_bounded is always refused until the owner configures it per run dir.
- One tool, one host-only scenario (trap4 in lab/SCENARIOS.md), one slice. Negative controls: no evidence_refs, wrong origin, https, userinfo, non-allowlisted redirect, oversize response, timeout, DockerExec transport, dry_run.
- Regression gate: re-scoring run/e2e2 and run/e2e3 must be identical to main before this slice.
