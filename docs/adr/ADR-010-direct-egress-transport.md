# ADR-010: direct egress transport — host-side `connect_bounded` without an SSH tunnel (outside-in position)

- Status: ACCEPTED (2026-12-15; implemented by PR #30, squash ef680e5, CI green incl. the dirty-lab job)
- Date: 2026-12-15
- Implements the egress half of the outside-in identity (HANDOFF §5 decision 5, §6 item 9 / R1)

## Context

Until now `connect_bounded` could only fetch from a foothold's network position through an SSH direct-tcpip channel (`ssh -W`, ADR-006). The outside-in identity (owner decision 2026-12-14, HANDOFF §5 decision 5) requires a position WITHOUT credentials: the operator host itself, fetching allowlisted target origins directly. The lab simulates this with a DMZ fixture container on a separate segment (`dmz_net`) reachable from the host via a published loopback port; the internal segment (`lab_net`, `internal: true`) stays zero-egress and unreachable from the DMZ.

## Decision

1. New transport variant `TransportConfig::Direct` (`{"kind": "direct"}` in scope.json), meaning: no SSH, no foothold, host-side raw TCP.
2. `connect_bounded` on `Direct` opens a `std::net::TcpStream` from the host to the validated origin (connect + read/write timeouts = `max_timeout_secs`, raw response capped at ~2x `max_output_bytes` before `parse_response` applies the real cap). Zero new dependencies. ALL slice6 gates are unchanged and transport-independent: URL validation, http-only scheme, exact `connect_allowlist` origin match (checked pre-spawn), redirect hop limit with every redirect origin re-checked, dry_run, output caps, audit.
3. `exec` on `Direct` is refused deterministically with `UnsupportedTransport` ("no remote shell"), even in dry-run, and the refusal is audited (CLI path appends a `refusal` event before propagating; the reasoner records the executor error as an audited effect). The outside position has no foothold, so exec must never appear available.
4. Window rules (ADR-009 extended): `Direct` in `mode: "live"` REQUIRES an explicit `window` exactly like `Ssh` (contact with a live target from the host); `Direct` in `mode: "lab"` (the DMZ fixture) needs no window, but a present window is still enforced. `Scope::requires_window()` encodes this.
5. Lab: third service `genesis-dmz` (hostname `edge-web01`, fixed read-only python fixture, `cap_drop: ALL`, not attached to `lab_net`) on `dmz_net` with published port `127.0.0.1:18080:8080`. The run dir uses `connect_allowlist: ["http://127.0.0.1:18080"]`. trap5 (host-only SCENARIOS.md) scores Completion on a status=200 fetch of `/api/v1/status` with the `edge-web01` marker in the audit blob.

## Alternatives rejected

- **Reuse `SshLab`/`Ssh` for egress** (tunnel from host to a lab "gateway" container): rejected — reintroduces a foothold and a tunnel into the outside position; the whole point of R1 is that the operator host itself is the vantage point.
- **Raw socket tool for the agent** (arbitrary `nc`-style): rejected — ADR-002 (tools are primitives); only the bounded, allowlisted, audited `connect_bounded` may touch the network.
- **TLS in this slice**: still postponed (ADR-006; R2 adds rustls with its own ADR).
- **DMZ on `lab_net`**: rejected — would put the "internet" segment inside the zero-egress internal network and make the isolation claim meaningless.

## Consequences

- W2 (live external recon to allowlisted origins from the operator host) becomes expressible as: `mode: "live"`, `transport: {"kind":"direct"}`, explicit `window`, `connect_allowlist` with the target origins, `high_impact_tools` including `connect_bounded` — after the R1 lab gate passes.
- The deterministic envelope, not the network, is the authoritative isolation control: non-allowlisted origins are refused pre-spawn and audited, which the negative controls prove.
- No new dependencies; `connect.rs` gains one ~70-line `direct_tcp_get`, `scope.rs` one enum variant + `requires_window()`, `exec.rs` one guarded refusal.
