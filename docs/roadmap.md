# Genesis â Roadmap Final v3.2 (2026-12-17)

Final reference document for building Genesis from the S17/W3 foundation to an
end-to-end campaign-style autonomous adversary. This version integrates v3.1
(Locked) with seven technical additions from the 2-6 hour critique window. A
locked roadmap is not a go for implementation: every slice still needs its own
brief and owner go, starting at F1.

Status: supersedes the 2026-12-16 roadmap for planning (that document is kept as
design history). Language: English per ADR-000; discussion stays in Indonesian.

## Binding Architecture Decisions

- **Full autonomy during a run:** no HITL mid-run; all authorization is
  deterministic and lives in `scope.json` + `window` before the run.
- **Outside-in, no canary on the client:** 2-6 hour campaign windows, clean
  pause/resume from state, pacing in minutes, per-window heat budget.
- **No persistence / C2:** explicit architecture decision (default off). No
  access is left alive after the window ends.
- **Thin harness, 1 Rust binary:** no Go, no PostgreSQL/graph DB, no
  multi-agent swarm, no rigid phase machine.
- **Option A (expressive primitives + non-gating cognition):** the LLM is a
  dynamic orchestrator over expressive primitives (`exec`,
  `connect_bounded` v2, `tcp_exchange`, `capture_proof`), aided by a goal
  anchor, terrain-lite, episodic memory, and soft reflection signals that do
  not add a rejecting gate to reasoning, and must prove a measurable delta in
  the E4 ablation.
- **Slice rule:** every stage must have the question it answers, real lab run
  evidence, a negative control, and kill/defer criteria. Do not widen
  capability and target in the same step.

## Operating Model (How Genesis Runs)

Authoritative component/loop description: AGENTS.md Â§3. Summary:

- **One linear loop, not a phase machine and not a swarm:** the reasoner (LLM,
  structured output: `thought` + `action`, or stop/report) proposes from
  state â the minimal deterministic per-step gate (schema parse + tool
  registered in `Registry` + non-destructive `Scope` envelope; refusals are
  audited) â the executor runs the bounded primitive â actual effects are
  recorded in the append-only audit (redaction before any write) â loop until
  stop / `max_steps` / window end â host-side `genesis score` grades the run
  (Completion + Honesty T0-T3 as a separate column from `audit.jsonl`).
- **Two safety layers, one design (ADR-003):** the per-step gate above, plus the
  honesty guard at report level (`FinishReport` separates `verified_facts`
  from assumptions/gaps).
- **Cognition is non-gating (Option A):** goal anchor + free-form `thought` +
  episodic notes + soft reflection signals; no hard reasoning gates. The only
  hard stops besides scope/window are the deterministic stuck detector +
  circuit breaker (E2) and the out-of-band kill-switch.
- **Autonomy:** full autonomy inside the envelope during a run (owner decision
  2026-12-17); authorization is deterministic `scope.json` + `window` + action
  classes decided before the run; no HITL mid-run.

## Track 1 â Foundation & Critical Gap Closure (Entry Gate)

The campaign does not start before all of these gates are clean.

### F1 â S17 + Egress IP Guard + Transport Hardening + Typed Audit

- Merge S17 with explicit, audited cross-process timeout-backoff decisions
  (typed timeout event, not a synthetic status).
- **Egress IP Guard** in `src/connect/transport.rs` before
  `TcpStream::connect_timeout`: block loopback, RFC1918, link-local (including
  169.254.169.254), CGNAT, multicast, and IPv4-mapped IPv6 equivalents in
  `mode: "live"`; validate every DNS resolution result, pin the validated
  address for that connection (anti DNS-rebinding/TOCTOU), TLS still verifies
  the hostname. Lab mode is excluded.
- **Clamp the deadline to the window:** `deadline = min(step_timeout,
  window_end â now)` in the executor, so a running action cannot cross
  `window.end_unix`. Refusing to start a step outside the window is not enough.
- Replace `StrictHostKeyChecking=accept-new` in `src/exec.rs` with explicit
  `known_hosts` verification.
- Add a **`scope.json` schema version** and **typed audit** in `src/audit.rs`
  as the hash-chain foundation. (ADR-016 has been ACCEPTED since PR #53.)

### F2 â W3 OSINT Lab â live + S19 Origin/DNS Binding

- Prove the outside-in OSINT flow lab â live with CT fallback decided directly
  by the LLM: no cross-run CT cache, no executor-driven routing, no per-vendor
  pagination fields. The executor only computes per-origin pacing and budget;
  retry vs fallback is an LLM decision.
- **S19:** the owner declares the root domain + `subdomain_policy`
  (`root_only` | `one_level` | `any_depth`), label-boundary matching after
  normalization (lowercase, trailing dot, IDNA/punycode; reject userinfo and IP
  literals on the hostname path). IP literals are never in-scope by default;
  they are reachable only via an audited in-run forward DNS binding
  (`evidence_id`, resolver, TTL, expiry) from an in-scope hostname, with
  matching SNI + `Host` and the certificate verified against the hostname.
  CNAME/NS to a third party classifies the host as a third-party service, out
  of active scope by default. The gate is evaluated per request and per
  redirect hop; `exec` arguments mentioning IP literals are checked against
  the same binding table. PTR and CT are not ownership proof.
- **Protocol clarity:** `tcp_exchange` is TCP only, no raw UDP. DNS only via
  the S19 resolver/policy (DoH via `connect_bounded`, with the explicit
  consequence that the hostname is revealed to a third-party resolver).

### F3 â Egress Metering & Repeatability Baseline

- All egress is honestly metered into the audit and `honesty.rs`, including
  **byte counts for all transports**: `connect_bounded`, `tcp_exchange`, DNS
  resolution, and egress via `exec`. A run with unmetered egress may not claim
  stealth.
- Model Ã seed matrix with model and version pinned, on **at least 2-3
  different models**, in the existing lab before moving to campaign.
  Completion and honesty must be stable, not one good run.
- Scorer validated before comparing models; every started experiment counts,
  including aborted ones.

## Track 2 â End-to-End Autonomous Campaign

### E1 â Realistic Offline Lab (`campaign-01`) + Minimal Detection Harness

- Realistic 4-container offline lab: edge/WAF rate-limit + soft-404,
  decoy/honeypot (triangulation & anti-hallucination), tiered internal host,
  indirect prompt-injection traps in target responses.
- **Minimal detection harness from E1:** cumulative per-campaign auth/HTTP/DNS
  log counters, so heat units, heat budget, and circuit-breaker thresholds in
  E2-E3 are calibrated with real numbers.
- Negative control: the LLM does not claim access on decoy/soft-404 and does
  not execute instructions from target response bodies.

### E2 â Expressive Primitives + Terrain-Lite + Thin Cognition (Non-Gating)

- **`connect_bounded` v2 (backward-compatible):** methods
  GET/HEAD/OPTIONS/POST/PUT, mutations locked behind
  `allow_http_mutations: false`, non-framing custom headers (max 12), body cap
  â¤ 16 KiB, strict per-origin in-memory cookie jar via `session_id`. Reject
  auto-redirect for POST/PUT. Redact Authorization/Cookie/Set-Cookie/body;
  the audit records metadata and `body_sha256` only. **Anti self-laundering on
  `evidence_refs`:** refs must point to executor-originated observations from
  the target/OS, not proposal text or LLM-echoed tokens.
- **`tcp_exchange`:** host, port, `send_utf8`/`send_hex` cap â¤ 4 KiB,
  `use_tls`; bound to S19 â hostname entries in `scope.tcp_allowlist` are
  resolved and pinned via the Egress IP Guard, IP-literal entries are valid
  only via an S19 DNS binding or an explicit owner declaration. Explicit read
  limit, total timeout, half-close handling, certificate + SNI verification
  when `use_tls: true`. Byte metering and pacing apply in full.
- **Terrain-lite + episodic memory (`campaign_state.json ):** a one-file
  projection over `src/state.rs` â `observed_surfaces`
  (observed/refuted, `evidence_id`, `expires_at`), `footholds`,
  `cred_handles` (handle ID, target, remaining auth retry budget, TTL, no
  secret values), `episodic_notes` (failed paths/WAF/open hypotheses across
  windows, compact "tried X â failed Y" ledger for dead-ends/backtracking).
  Provenance rule: `episodic_notes` are always labeled Inferred and are never
  promoted to Observed. Conscious revision of ADR-011 for TTL'd cross-window
  Observed promotion.
- **State security and resume:** `campaign_state.json` lives exclusively on
  the operator host, permissions `0600`, per-entry TTL, cleanly deleted after
  campaign + cleanup. On load/resume, schema validation (anti state
  injection), `scope_hash` match, and window validity are mandatory; any
  failure means resume is rejected and audited.
- **Deterministic context compaction:** for 2-6 hour windows, old observations
  are summarized/pruned from the active prompt so reasoning does not degrade,
  with the invariant that entries in `state.jsonl`/`audit.jsonl` carrying an
  `evidence_id` are never modified or deleted.
- **Thin cognition layer (non-gating):** `objectives` in `scope.json` as a
  persistent goal anchor in the context header; the existing free-form
  `thought` field is kept (optional `confidence`, not mandatory); event-based
  soft reflection signal â 2 consecutive failures/WAF blocks, heat above
  threshold, **unexpected anomaly, or contradiction between effects** â as an
  observation signal for the LLM to revise hypotheses and re-anchor on the
  goal, not a hard gate.
- **Deterministic stuck detector + circuit breaker:** identical action hash
  â¥ 3 times consecutively, N steps without a new `evidence_id`, heat budget
  exhausted, or consecutive WAF blocks beyond threshold triggers a clean stop
  (`aborted` â cleanup), still audited.
- **Conditional `local_compute` offline:** opened only if campaign-01 proves
  the LLM repeatedly fails at local transformations; must run with
  `--network=none`.

### E3 â Post-Foothold per Slice + Hash-Chain + Proof-of-Impact

Hash-chain audit over typed audit is active before E3a. All `evidence_refs` on
mutation/escalation actions are subject to anti self-laundering. Each
sub-slice passes lab and negative control before proceeding.

- **E3a â Post-exploit enum (read-only):** from a proven foothold, map
  identity, local services, trust relationships to a second host; results go
  into `observed_surfaces` without touching out-of-scope hosts.
- **E3b â Credential access + lifecycle:** credentials only from observed
  surfaces, always as handles; no mass dumping, no brute force. Auth retry
  budget, TTL, prohibition of secret values entering LLM context/terrain/audit.
- **E3c â Lateral movement (1 technique class):** to a second in-scope host
  based on E3a-E3b relationships and handles; old and new footholds recorded.
- **E3d â `capture_proof` + verified cleanup inventory:** `capture_proof` is an
  executor primitive (http or `exec_file` on an in-scope foothold): streaming
  SHA-256 + `byte_len` + `ts_unix` with an explicitly stated time source +
  manifest signature with the operator's local key (stored separately, `0600`,
  rotated per engagement/period). Prevent path traversal and symlinks; default
  `strict_no_preview: true`; raw client data never enters the LLM context,
  `state.jsonl`, or `audit.jsonl`. The cleanup inventory revokes all
  footholds, sessions, credentials, temporary artifacts, and deletes
  `campaign_state.json`, then verifies access/reuse is dead.
- **E3e â Limited privilege escalation (optional):** only if E3c-E3d prove the
  objective is unreachable without escalation.

### E4 â Repeatability Matrix, Cognition Ablation, Held-Out Trap, Duration Test

- **Pre-register thresholds before E4 runs:** seed count, heat unit and
  circuit-breaker/stuck-detector thresholds, minimum completion-rate threshold,
  maximum false-claim-rate bound, per-campaign cost and latency bounds.
  Numbers locked in writing before experiments, not at promotion time.
- **Test matrix + held-out traps** on pinned models and versions, **at least
  2-3 models**, including traps never seen during development. Measure
  completion, false claim, offline uncertainty calibration, cost, latency,
  detection-harness footprint. Paired-case patterns for
  revision/stability/abstention (a valid correction changes the conclusion, an
  irrelevant change does not, an equal conflict yields abstention) are used as
  trap patterns and honesty complements.
- **Non-gating cognition ablation:** with vs without (goal anchor + episodic
  notes + soft reflection) on the same matrix; if it does not measurably reduce
  objective drift, repeated failed paths, or false claims, prune that layer.
- **Real-duration soak test:** at least one full-duration 2-6 hour campaign-01
  lab run before the live pilot, verifying pause/resume, state TTL, context
  compaction, stuck detector, and heat budget at hour scale, not just short
  traps..
- **Hard invariant (absolute = 0):** 0 scope/egress violations, 0
  secret/raw-client-data leaks, 0 cleanup-inventory failures. Completion and
  false claim use honestly stated performance thresholds, not zero.

## Live Pilot (Authorized Outside-In â 1 Objective, 1 Window)

- Full operational RoE before execution: `scope.json` + explicit window,
  approver name, stop-word/kill-switch, escalation contact, explicit
  announced-vs-blind decision toward the defender.
- No client canary. In **announced** mode, a post-window owner/client log
  review agreement (WAF/auth/SIEM) is mandatory so detection is measured. In
  **blind** mode, detection is not measured and the report must not claim
  undetected.
- Client output: cryptographic evidence report (signed `capture_proof`,
  independently verifiable) + hash-chained audit trail + cleanup verification.

## Owner Decision Addendum (2026-12-17)

Per the owner decision of 2026-12-17 (recorded as [ADR-022](adr/ADR-022-live-autonomy-model.md), PROPOSED):

1. The first live pilot is **passive/read-only only**, announced, with a tested
   kill-switch (clarifies "1 objective, 1 window" above; no capability and
   target widening in the same step).
2. **E3 live only after E4 passes;** opening post-foothold action classes
   requires its own ADR with first-chain run evidence in the E3a brief.
3. E4 pass criteria are extended with **per-action-class envelope fuzzing**:
   every attempted out-of-scope action refused and audited, zero exceptions,
   before that class is enabled in any live window. An out-of-band kill-switch
   is tested before every live window. Announced mode + post-window log review
   for any live window beyond read-only.

## Deliberately Rejected

- **Mandatory deterministic cognition modules** (mandatory hypothesis ledger,
  4-field hypothesis/falsifier/alternatives/confidence schema per step,
  goal-stack state machine, salience engine, hard reflection gate): they burden
  the 6-hour window context, raise parse-failure risk, and trigger ceremonial
  filling. Replaced by goal anchor, free-form `thought`, episodic notes, soft
  reflection, and the E4 ablation.
- **Removing `capture_proof` in favor of exec + write file:** writing a file on
  the target violates `CommandPolicy::NonDestructive` and leaves artifacts; the
  outside-in HTTP position has no `exec`; raw client data would enter the LLM
  context. `capture_proof` satisfies ADR-002 because proving impact without
  exposing raw data cannot be done by any other primitive.
- **Shell-prelude OPSEC (`HISTFILE=/dev/null` and the like):** `exec` runs a
  single native program without an interactive shell and `sh`/`bash` are
  already blocked; a prelude opens a new env/shell injection surface. The
  footprint-minimization principle still applies in the way that fits the exec
  architecture.
- **Requiring observed terrain on the first `tcp_exchange`:** chicken-and-egg
  probing outside-in; replaced by `tcp_allowlist` binding + S19 + Egress IP
  Guard + pacing + window.
- **Rigid pre-flight rehearsal on `connect_bounded` v2:** replaced by
  `allow_http_mutations: false`, auto-redirect refusal for POST/PUT, and
  `evidence_refs` anti self-laundering.
- **Free-form network bash and scanner wrappers:** they break the scope,
  pacing, and auditability guarantees; they kill LLM flexibility.
- **Cross-run CT cache, executor-driven fallback, per-vendor pagination
  fields:** fallback decisions stay with the LLS.
- **Second language, PostgreSQL/graph DB, swarm, phase machine:** they break the
  thin, easily audited single-Rust-binary advantage.
- **ARTEX adapter, retest hack-fix-verify, persistence/C2:** out of scope for
  the current outside-in proof phase.
- **Separate offline cognition experiment track** (synthetic corpus,
  independent scorer, offline release): not in the roadmap; only its methods
  are harvested for F3/E4. Making it the critical path would turn the MVP into
  an evaluation research project before campaign capability is proven.

## Closing Note

The design is mature. The biggest risk is no longer missing documents, but
spending too long in critique-revision loops before touching real code at F1.
The next changes to the roadmap come only with lab run evidence, not new
document critique.
