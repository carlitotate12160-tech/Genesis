# ADR-013: HTTPS for `connect_bounded` via rustls (R2)

- Status: ACCEPTED (2026-12-15; implemented by PR #37 R2, merged 2026-12-15T08:13:19Z with green CI; flipped in docs/module-rules-v2)
- Date: 2026-12-15
- Follow-up explicitly approved by ADR-006 ("TLS is postponed to a future slice that explicitly approves a TLS crate and a Cargo.toml change") and ADR-010 ("R2 adds rustls with its own ADR"). Owner instruction 2026-12-15: run R2.

## Context

`connect_bounded` (ADR-006/ADR-010) is plain http:// only; https:// was refused deterministically. Real edge surfaces are HTTPS, so the outside-in position (Direct transport, W2) cannot emulate them. The product language is fixed to Rust (ADR-000: full Rust, no Go/Python in the product), so the TLS crate must be a Rust one.

## Decision

1. New dependencies (the explicitly approved Cargo.toml change): `rustls` 0.23 (default features, aws-lc-rs provider), `webpki-roots` 0.26 (public CA roots), `rustls-pemfile` 2 (PEM parsing), and dev-dependency `rcgen` 0.13 (in-memory test certificates only; no key material in the repo, gitleaks-safe).

2. `parse_http_url` now accepts `http://` and `https://` (default ports 80/443, canonical origin = `scheme://host:port`). All existing injection guards are unchanged (no userinfo, no IPv6 literals, no control chars/spaces, rebuilt request line). Any other scheme is still rejected. Allowlist matching stays EXACT string equality on the canonical origin, so an https allowlist entry can never be downgraded to http by a redirect, and an https->http redirect is refused unless that exact http origin is separately allowlisted.

3. TLS settings: rustls ClientConfig, TLS 1.2+1.3, server name (SNI) = the validated host, HTTP/1.1 only (no ALPN), `Connection: close`, same timeouts and ~2x `max_output_bytes` raw-read cap as plain HTTP. Certificate verification is ALWAYS on:
   - `mode: "live"`: webpki-roots only (public CAs). No skip-verify switch exists.
   - `mode: "lab"` only: optional scope field `tls_ca_path` (PEM bundle) is added as an extra trust anchor, so the lab DMZ fixture can use its self-signed cert. The field is a host path in the gitignored run dir / scope.json; it is never injected into prompts (same oracle-leak boundary as `connect_allowlist`). Live mode ignores it entirely.

4. Transports: `Direct` wraps the host `TcpStream` in a rustls `StreamOwned`; `SshLab`/`Ssh` run TLS end-to-end over the `ssh -W` direct-tcpip pipe (the tunnel carries ciphertext only). `DockerExec` stays a deterministic domain error. The deadline is enforced by killing the ssh child on timeout (pipe EOF unblocks the worker) and by socket read/write timeouts on Direct.

5. Lab fixture: `genesis-dmz` additionally serves HTTPS on 8443 (published `127.0.0.1:18443`) with a self-signed ECDSA cert generated AT IMAGE BUILD time (never committed), and exposes its own certificate at `http://127.0.0.1:18080/lab-ca.pem` so lab runs/tests can pin it via `tls_ca_path` without `docker cp`.

## Alternatives rejected

- **Go (crypto/tls)**: rejected by ADR-000 — the product is Rust-only; a second language/toolchain for one TLS call buys nothing and breaks the single-binary, clippy/fmt-gated, memory-safe envelope.
- **native-tls / SChannel**: rejected — OS trust-store semantics differ per platform and it cannot do the ssh-pipe transport cleanly; rustls is pure Rust and portable.
- **aws-lc-rs vs ring**: default aws-lc-rs kept (CI is ubuntu; local Windows build uses LLVM clang-cl + cmake, documented in HANDOFF).
- **danger_accept_invalid_certs anywhere**: rejected — verification is never disabled; lab uses an explicit extra CA instead.

## Consequences

- https origins become fetchable exactly when the owner lists them in `connect_allowlist`; everything else (origin gate, window gate, redirect re-check, caps, audit, dry_run) is transport/scheme-independent and unchanged.
- Negative controls: https to a non-allowlisted origin (pre-spawn refusal), TLS to a plain-HTTP port (handshake error), self-signed cert without `tls_ca_path` (verification error), live mode ignoring `tls_ca_path`, https->http redirect to a non-allowlisted origin.
- Regression gate: re-scoring all of `run\` must be identical to main (http behavior untouched); new lab evidence is a trap5-style HTTPS fetch of `https://127.0.0.1:18443/api/v1/status` (200 + `edge-web01` marker) plus the negative controls.
