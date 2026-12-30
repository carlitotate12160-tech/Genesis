# ADR-027: Lab Origin Policy and Audited DNS Binding (S19)

- Status: PROPOSED
- Date: 2026-12-30
- Engages invariants 1 (reasoning is not authorization), 2 (two-layer safety), 5 (append-only audit), and 6 (secret and target-label redaction), plus ADR-006, ADR-010, ADR-011, ADR-013, ADR-014, ADR-020, and ADR-026.

## Context

At BASE (`52acc4325fd291af00b814be44c68dbfc4f27974`), Genesis scopes authorize `connect_bounded` targets only via exact origin allowlists (`connect_allowlist`, `osint_allowlist`), without root/depth hostname policies, structured executor-controlled DNS bindings, exec IP-argument checks, or pinned SSH resolution (`ssh -W <resolved-ip>:<port>`). On 2026-12-30, the owner selected a lab-first F2 delivery starting with S19 Origin/DNS Binding in the offline lab fixture before any live promotion.

## Decision

Adopt sections 4.1 through 4.5 of [s19-origin-dns-lab.md](../briefs/s19-origin-dns-lab.md) as the normative lab contract:

1. **Additive lab-only `origin_policy` on `Scope`**: optional `root`, `depth` (`root_only`, `one_level`, `any_depth`), `ports`, and explicit IPv4 loopback `resolver` (`127.0.0.0/8`), normalized with `hickory-proto` (`=0.26.4`, `default-features = false`, `features = ["std"]`) on whole labels. Rejected deterministically in `mode: "live"`, on non-lab transports (including `Ssh` and `DockerExec`), or when combined with non-empty `connect_allowlist`/`osint_allowlist`.
2. **Structured DNS resolution and audit-before-binding**: every hostname hop and redirect resolves fresh A records through the explicit resolver over bounded UDP with TCP fallback, allowing at most three same-root CNAME hops and refusing third-party CNAME/NS answers, AAAA, and TTL 0. Each contributing record is appended as a canonical `dns_binding` `AuditKind::Effect` + `State` Observed entry before inserting into a process-local `OriginBindingTable` or dialing. Bindings are never replayed or reconstructed from `audit.jsonl`, `state.jsonl`, or report text across processes.
3. **Pinned connect and logical-origin separation**: `Direct` and `SshLab` dial the pinned IPv4 (`tcp_connect_pinned` / `ssh -W <resolved-ip>:<port>`) while HTTP `Host`, TLS SNI/certificate verification, pacing keys, and per-origin timeout/backoff state always use the logical hostname origin. IP-literal requests require a unique unexpired logical hostname binding.
4. **Generic exec-IP gate**: after `Scope::check_command`, `main.rs` and `reasoner.rs` inspect every argv element using section 4.4's ASCII lexical grammar without hardcoding binary names or argument positions. Valid dotted IPv4 literals require a unique unexpired binding (and allowed port, with all literals in one argv binding to one logical hostname); malformed/noncanonical dotted candidates, bracketed/IPv6/IPv4-mapped forms, and narrowed colon candidates (`::` or >=6 colons) refuse as `S19_EXEC_IP_UNSUPPORTED`; bounded decimal/hexadecimal integer candidates >= `0x1000000` (`16_777_216`) or overflowing refuse as `S19_EXEC_IP_AMBIGUOUS`.
5. **Audit and scorer compatibility**: reuse existing audit/state schemas and `AuditKind::Refusal`; add `binding_evidence_ids` to `ConnectOutcome`; leave scorer, honesty, report, and Trap definitions unchanged.

## Consequences

- Legacy scopes without `origin_policy` and the four-container lab inventory remain unchanged, with only the approved S19 fixture additions.
- Live mode and ADR-020's live raw-IP audit prohibition remain enforced; cross-process binding reuse is not enabled.
- Arbitrary `exec` gains no Host, SNI, or pacing guarantee; the exec gate covers only section 4.4's lexical grammar.
- Valid IPv6/IPv4-mapped literals remain refused, while timestamps (e.g. `12:30:00`) and five-colon MAC strings (e.g. `aa:bb:cc:dd:ee:ff`) are outside the narrowed colon heuristic.
- Bounded decimal values `0..=16_777_215` and hexadecimal values `0x0..=0xffffff` remain ordinary numeric arguments, while values >= `0x1000000` (`16_777_216`) or overflow in either base refuse. Lower numeric strings that a native tool might interpret as integer IPv4, alphanumeric-attached tokens excluded by candidate boundaries, and dotted runs excluded by Rule #1's left-`.` boundary remain outside S19 recognition as explicit residual limitations.
- Hostname-only `exec` without a lexical IP candidate remains outside S19 DNS binding under legacy command policy, and numeric-looking hostname input follows the same candidate, boundary, and threshold rules.
- Fixture Python remains confined to the existing `lab/dmz/server.py` disposable entrypoint, `lab/internal-svc/**` stays read-only while only `lab/docker-compose.yml` pins `lab_net` (`10.219.0.0/24`, `.2` internal-svc, `.3` target), `genesis-dmz` stays off `lab_net`, and the pinned subnet/addresses require collision preflight. No production Python, new language component, or new Python package is added.
- S19 feature runs remain `Trap::Unknown` (`completion=NotApplicable`) with advisory review for unbacked claims; strict-by-scenario scorer handling is tracked as a separate slice before any live pilot.
