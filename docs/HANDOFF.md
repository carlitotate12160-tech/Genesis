# HANDOFF â Genesis (living handoff; read this first in a new session)

This file is the repo's single source of truth for current project state. It replaced the
stacked per-session update blocks on 2026-12-17; keep it as **current state + short
history**, and update it in the same docs PR/commit as the state change it records.

Language policy: code, ADRs, briefs, and repo docs in English (ADR-000).

## 1. Current state (2026-12-18)

- **main HEAD**: `6e8fb2cddfa440015301e18647777965bdc665f5` (squash of PR #57; verified
  against `origin/main` on 2026-12-18).
- **Last merged slice**: S22 â PR #57 `feat/s22-scorer-redaction-pairing`. Scorer pairs
  pacing `Decision`/`Effect` on redact-normalized origins; `classify_exec_net_binary`
  fails closed on redacted tokens; one-shot CLI invocations open the audit with
  term-redaction (`AuditLog::open_with_terms`). ADR-021 flipped PROPOSED â ACCEPTED in
  its own `docs(adr):` commit inside #57.
- **ADR status**: ADR-000 through ADR-021 are all ACCEPTED. New ADR drafts start at
  ADR-022.
- **Open PRs**: #58 â this documentation PR (owner reviews/merges; see queue item 1).
  Not blocking R6, which branches from main `6e8fb2c`.
- **Lab**: 4 containers â `genesis-target`, `genesis-internal-svc, `genesis-dmz`,
  `genesis-osint-sim`; offline, zero egress; health check gates lab runs.
- **Roadmap**: [docs/roadmap.md](roadmap.md) (Roadmap Final v3.2, locked; includes the
   2026-12-17 owner-decision addendum). Every stage still needs its own brief + owner go.
- **Gate script**: [scripts/refgate.ps1](../scripts/refgate.ps1) (vendored 2026-12-17;
  byte-identical to the previously gitignored workstation-local
  `target/gate/refgate.ps1`, SHA-256
  `58F4F3BF9CDC00F50615D93C159A46575823125FDEC3C5FEBA29FA513015E9E9`). Run from the
  repo root: `powershell -NoProfile -File scripts/refgate.ps1`. It gates code health
  only (fmt, fmt --check, clippy `-D warnings`, test, doctest, lab-up + lab-gated test,
  release build); re-scoring and API-diff checks are per-slice, defined in the brief.

## 2. Next slice queue (order; updated 2026-12-18)

1. **Owner reviews/merges docs PR #58** (this PR). Not blocking R6, which branches from
   main `6e8fb2c`.
2. **R6 execution â audit reader-side grammar unification (MODE: REFACTOR)**. Brief
   Rev 4 approved:
   [docs/briefs/r6-brief-rev4-approved.md](briefs/r6-brief-rev4-approved.md); GO prompt
   ready. Code tab implements on branch `refactor/audit-reader-parser-unification` from
   `6e8fb2c`, runs gates + adversarial pass, pushes PR vs main; Work reviews, owner
   merges. **Status note (2026-12-18): implementation has STARTED and was handed over
   mid-slice between implementers** â the branch exists at `6e8fb2c` with uncommitted
   modifications in the 6 allowed files (`src/effect.rs`, `src/honesty.rs`,
   `src/main.rs`, `src/pacing.rs`, `src/score.rs`, `src/score/recon.rs`), no commit
   yet, tests untouched, characterization evidence not yet captured. The next
   implementer audits the existing diff and continues in place; never two implementers
   in the same checkout.
3. **url.rs leaf slice (after R6)**: break the `scope -> http -> exec -> scope` cycle by
   moving `parse_http_url` + `HttpUrl` into a new leaf `url.rs`; `scope.rs` re-exports;
   brief via template v3 (Â§2b-ii).
4. **Move `Evidence`/`ActionEffect`/`Trap` from score to audit** (breaks the
   score<->honesty cycle), then a small slice removing the 3 orphan pub fns;
   `reasoner.rs`/`scope.rs` placement note "monitor" only, no split.
5. **Then roadmap v3.2**: E1 detection harness, then F1 typed audit (R6 is the
   preparatory milestone).

Batched follow-ups (not queue items; ride the next scorer/audit-touching PR per the Â§9
batching rule, never standalone PRs): trailing-dot token trim in `extract_tokens` (S20
residual); argv-preserving audit Action serialization for `exec_net` accuracy (S20
residual); replayable timeout-599 backoff record for one-shot CLI runs (S17 residual,
touches `src/main.rs`). Conditional/later per roadmap v3.2 and 2026-12-16 design
history: S18 `auth_env_ref` only if two separate W3 evidence triggers prove the CT pair
insufficient; `tcp_probe`/`tcp_exchange`; S19 origin/DNS binding (own ADR + lab DNS
fixture); bounded initial access. E3 live only after E4 passes (ADR-022).

## 3. Open owner decisions

- **W3 OSINT origin proposal** (PROPOSED, not approved): proposed `osint_allowlist`
  origins â crt.sh, certspotter, Google DoH, Wayback CDX, RDAP + TLD origin (urlscan,
  OTX, Cloudflare DoH excluded with reasons); per-origin pacing budgets; OPSEC
  redirect/query notes; sequencing gates before any live W3 run. Needs owner go + a
  fresh window. Target names never belong in this or any repo file. Not yet vendored
  into this repo; recorded here so the queue is visible.
- **Live pilot mode**: announced vs blind must be decided before the first live pilot
  (announced requires a post-window defender/owner log review agreement; blind reports
  must not claim "undetected").
- **E4 pre-registered thresholds**: seed count, heat units, circuit-breaker /
  stuck-detector thresholds, minimum completion rate, maximum false-claim bound,
  cost/latency bounds must be locked in writing before E4 runs.

## 4. Workflow rules (binding; see also AGENTS.md and ADR-023)

- **Hybrid delivery (ADR-023, PROPOSED draft)**: design/ADR/brief authoring, the
  pre-push fresh-eyes adversarial pass, and PR delivery review live on the Work side;
  the Code tab (IDE) implements exactly one approved brief, runs the gate scripts,
  pushes the branch, opens the PR, then STOPs. The Code tab never merges and never
  polls CodeRabbit. The owner merges.
- **One owner go per slice**, upfront, via the approved brief (allowed files, new
  deps, new scope fields). No per-step approvals inside a slice; genuine STOP codes
  only (brief Â§6).
- **New scope fields or new dependencies**: owner go + new ADR before any code.
- **ADR batching**: status flips ride as a separate `docs(adr):` commit inside the next
  slice PR, or several flips go into one small docs PR; never one standalone PR per ADR.
- **Squash convention**: PR title + `(#NN)`; `expectedHeadSha` = PR head.
- **Reviews**: CI (fmt + clippy + test --locked, lab, gitleaks) is the only verifier;
  the Work fresh-eyes review is the layer on top; the pre-push adversarial pass is
  mandatory on diffs touching parser/transport/scope/secret/authz.
- **Module rules**: one module = one responsibility (AGENTS.md Â§9); ~500 non-test
  production lines is a review trigger, not a limit; same-PR extraction; every PR
  description carries the Code Placement table.
- **OPSEC for this public repo**: no live target names, no secrets, no credential-bearing
  URLs, no query values, no target-named `run/recon-*` directories â in repo, PRs, logs,
  or prompts. Live target names stay only in the owner's private notes and are never
  copied into this repo. `gitleaks` runs in CI. Run directories are gitignored.

## 5. History (short; reconstruct details from the PR list / commit log)

1. MVP walking skeleton (lab, audit, gate, reasoner loop, scorer) â PRs #2â#5.
2. Hardening R1âR5 and slices S10âS16 (connect_bounded + rustls, OSINT allowlist and
   pacing ADR-014, recon coverage/stealth columns ADR-015, framing cap ADR-016,
   scorer evidence model ADR-017, connect reporting ADR-018).
3. W1/W2: outside-in live recon windows (recorded without target details) â findings
   drove S13âS16.
4. Roadmap steps 1â4 (2026-12-16/17): repeatability matrix + honesty false-T0 fix and
   exec-egress score column (S20, PR #54 â `584f129`); S17 connect timeout schema,
   canonical `scope_sha256`, mandatory Egress IP Guard (PR #55 â `d052e109`);
   lab W3 gate 2/2 PASS and live W3 PASS (stealth within budget, `trap=Unknown`,
   `honesty=T3`).
5. S21 â redact scope target labels from non-evidence audit lines (PR #56 â
   `13dfaee`, ADR-020/021).
6. S22 â scorer Decision/Effect pairing under ADR-021 redaction, fail-closed
   `exec_net`, CLI audit term-redaction (PR #57 â `6e8fb2c`, ADR-021 ACCEPTED).
7. 2026-12-17: project context (handoff, roadmap v3.2, approved briefs, ADR drafts,
   gate script) moved from private notes into this repo as the single source of truth;
   ADR-022/ADR-023 added as PROPOSED drafts.
8. 2026-12-18: queue updated on the PR #58 branch â owner merge of #58 first, then R6
   execution (started, handed over mid-slice between implementers: branch at `6e8fb2c`
   with uncommitted changes in the 6 allowed files, no commit yet), then url.rs leaf,
   scoreâaudit moves + orphan removal, then E1/F1 per roadmap v3.2.

## 6. Known limitations (accepted, non-blocking)

- Egress via `exec` is not paced/metered and is invisible to the stealth columns;
  visible as append-only effect lines and reviewed in re-score (owner-accepted gap).
- Network binaries stay out of `BUILTIN_BLOCKED_COMMANDS`; live runs pin the command
  vocabulary per run via `scope.json` (owner-accepted).
- Bare numbers are not evidence tokens; a wrong quantity claim is invisible to the
  scorer (T3-advisory by design under ADR-008's relaxed recon rubric; flagging numeric
  contradictions would be an ADR-level rubric change, not a bug).
- `scope_sha256` uses a hand-rolled FIPS 180-4 SHA-256 with NIST vectors (no new dep);
  revisit if the hash-chain slice lands a vetted crate.
