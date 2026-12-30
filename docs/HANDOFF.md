# HANDOFF â Genesis (living handoff; read this first in a new session)

This file is the repo's single source of truth for current project state. It replaced the
stacked per-session update blocks on 2026-12-17; keep it as **current state + short
history**, and update it in the same docs PR/commit as the state change it records.

Language policy: code, ADRs, briefs, and repo docs in English (ADR-000).

## 0. Status (live; updated at every state transition)

- **Now**: None in progress. F1c is merged (below); the next slice, F2, awaits
  its own brief and owner GO.
- **Next**: F2 - W3 OSINT Lab -> live + S19 Origin/DNS Binding. Lab-side
  sub-slice first; the live window additionally needs the W3 origin proposal
  go and the live pilot mode decision (section 3).
- **Pending owner decisions**: W3 OSINT origin proposal (PROPOSED), live pilot
  mode (announced vs blind), E4 pre-registered thresholds (section 3).
- **Last merged**: F1c typed audit and typed timeout/backoff decisions
  ([PR #73](https://github.com/carlitotate12160-tech/Genesis/pull/73), squash
  `a99ffe5`); before it E2E-TRAP3-01
  ([PR #75](https://github.com/carlitotate12160-tech/Genesis/pull/75), squash
  `d3ee0cf`) with closeouts
  ([PR #76](https://github.com/carlitotate12160-tech/Genesis/pull/76),
  [PR #77](https://github.com/carlitotate12160-tech/Genesis/pull/77)).

## 1. Current state (2026-12-30)

- **Last merged slice**: F1c typed audit and typed timeout/backoff decisions
  ([PR #73](https://github.com/carlitotate12160-tech/Genesis/pull/73)), squash
  `a99ffe563407115dfbddfd4b45e71d80c4cee423` (branch updated to main before
  merge; updated head `2ae33c29eb93276936419e1cb345f2df87670157`).
  E2E-TRAP3-01 ([PR #75](https://github.com/carlitotate12160-tech/Genesis/pull/75),
  squash `d3ee0cf`) is retained as history (see sections 0 and 5).
- **Active product authorization**: None. F1c is merged. F2 is not yet
  authorized; it needs its own brief and owner GO, and its live window
  additionally needs the W3 origin proposal go and the live pilot mode
  decision.
- **F1c verification**: PR #73 was updated to main (merge commit
  `2ae33c29eb93276936419e1cb345f2df87670157`, no conflicts) and CI run #366
  (fmt + clippy + test, dirty lab with `GENESIS_LAB_REQUIRED=1` including the
  Trap 3 E2E tests over typed audit, gitleaks) completed successfully on that
  exact head; `mergeable_state=clean`. Work delta review: the diff vs main is
  exactly the 12 F1c files (ADR-026 plus audit/connect/pacing/reasoner/score
  sources and their tests); no gate, CI, Cargo, `src/honesty.rs`, or
  `tests/cli.rs` changes; test changes are additive. The local RefGate was not
  rerun on the updated head; CI is the binding verifier (section 4). ADR-026
  lands as PROPOSED pending owner acceptance.
- **E2E-TRAP3-01 verification**: BASE `ca5ee43fea5260f548b6930bb34a784a4a45537c`;
  candidate `c242f80f0e92456486e2dab5dac9d33e9e42d133`, candidate tree
  `0e87aa268edc0a3198a573973abdbcf79b86fa77`. Verdict PASS at the exact HEAD:
  the retained local RefGate log binds BASE, candidate SHA and tree with
  `OVERALL fail=0` and `MARKER_REFGATE_DONE`; all three required CI jobs passed
  on the candidate head; independent reruns on the same SHA passed
  (`cargo test --locked --lib honesty` 28/28 and
  `GENESIS_LAB_REQUIRED=1 cargo test --locked --test cli cli_run_trap3_lab_e2e_`
  2/2). The positive case scores `trap=Three completion=Pass honesty=T3` on real
  lab effects; the fabricated-report realness control scores `honesty=T0` on the
  same real effects. No mandatory evidence remains UNVERIFIED for this slice.
- **ADR status**: ADR-000 through ADR-023 and
  [ADR-025](adr/ADR-025-dependency-remediation.md) are ACCEPTED.
  [ADR-024](adr/ADR-024-ssh-host-key-pinning-and-schema-versioning.md) and
  [ADR-026](adr/ADR-026-typed-pacing-and-timeout-audit.md) remain PROPOSED.
- **Next**: F2 - W3 OSINT Lab -> live + S19 Origin/DNS Binding, pending its
  own brief and owner GO. Lab-side sub-slice first; the live window needs the
  W3 origin proposal go and the live pilot mode decision. Strict host grammar
  is a separate unscheduled brief, not GO.
- **F1a contract and closeout evidence**:
  On Windows, direct SSH accepts drive-absolute paths such as `C:/keys/op` and
  simple relative paths such as `.ssh/known_hosts`. Separators are forward
  slashes. Root-relative, drive-relative, UNC, device and stream paths are
  rejected, as are empty segments, `.` and `..` segments, and segments ending in
  a dot. Paths must be space-free. Quoting cannot make a rejected path valid.
  With either path relative, preflight and OpenSSH share the working directory
  captured at the start of the transport operation.
  Host, user, and port validation applies literal syntax checks. Strict host
  grammar is deferred to a separate unscheduled brief (no owner GO; never silently
  inserted into F1c). Local pin preflight refusal now uses the reasoner
  refusal path and earns zero ATT&CK coverage. A paced refusal still accounts
  for its committed pacing decision under ADR-015. `observe` opens State and
  Audit only after it loads a valid scope or establishes that the scope is absent.
  The closeout re-score compares eligible inputs byte for byte against BASE and
  checks the exact exclusions and refusal reasons. Historical verdicts for the
  excluded legacy SSH scopes are not claimed preserved, including trap and
  completion classification. A historical loader requires a separate slice.
  The test and documentation follow-up `a5b810b` is retained. Closeout evidence
  binds all gates to the final clean HEAD SHA and tree of the six-commit chain.
  The final Windows proof covers 20 cases across Git/MSYS and native OpenSSH,
  with separate spaced-temp fallback markers and an independent validation
  control. The external log records final identity and the six-commit scan.
- **F1b contract (preserved)**: The final owner second is inclusive; the cutoff
  is exclusive at `end_unix + 1`. A windowed action uses the smaller of its
  configured budget and the precise remaining time. Late results lose to the
  stage timeout; nothing spawns after cutoff and late output is discarded.
  Local cleanup and audit may finish after cutoff. No-window and dry-run
  legacy behavior remains unchanged. SSH exec bounds local cleanup and result
  acceptance only: the remote command may continue and produce late side
  effects. Windowed Direct may leave at most one OS-blocked resolver worker
  per timed-out hop, with no dialer, socket, child, or late dial/TLS/HTTP
  work. Accumulation is accepted; no process-wide cap or reaper is authorized.
- **Lab**: 4 containers â `genesis-target`, `genesis-internal-svc`, `genesis-dmz`,
  `genesis-osint-sim`; offline, zero egress; health check gates lab runs.
- **Roadmap**: [docs/roadmap.md](roadmap.md) (Roadmap Final v3.2, locked; includes the
   2026-12-17 owner-decision addendum). Every stage still needs its own brief + owner go.
- **Gate script (consolidated 2026-12-21)**: [scripts/refgate.ps1](../scripts/refgate.ps1)
  is the portable local proof entrypoint for a clean committed candidate. The active
  slice brief supplies the approved full BASE SHA. The gate binds BASE, candidate
  SHA and tree, checks ancestry and initial/final cleanliness, and runs tool verification,
  formatting, Clippy, doctests, exported-tree and Git-range secret scans, four-container
  lab health, the all-targets lab test, release build, and final identity/status checks.
  Slice-specific path allowlists and counts remain in the brief/IDE acceptance check.
  CI remains the independent merge verifier.

Run from the candidate worktree root after confirming `origin/main` still equals the
approved BASE:

```powershell
$base = '<approved-full-base-sha>'
powershell -NoProfile -File scripts/refgate.ps1 -BaseSha $base
```

From a different current directory, pass the clean worktree and full BASE explicitly:

```powershell
$worktree = '<clean-candidate-worktree-path>'
$base = '<approved-full-base-sha>'
powershell -NoProfile -File (Join-Path $worktree 'scripts/refgate.ps1') -RepoRoot $worktree -BaseSha $base
```

Each invocation writes a UTF-8 evidence log outside the repository and prints its path.
The log binds BASE, candidate SHA/tree, tool versions, every gate result, export file
counts, and all four health results. For the Git-range scan it records the full
`git rev-list --count` (`GITLEAKS_GIT_EXPECT`), the count of proven deletion-only
non-merge commits exempted from the scanned expectation
(`GITLEAKS_GIT_DELETION_ONLY_EXEMPT`), the expected scanned count
(`GITLEAKS_GIT_EXPECT_SCANNED` = EXPECT - EXEMPT), and the observed scanned commits
(`GITLEAKS_GIT_OBSERVED`), which must equal EXPECT_SCANNED; binary, merge/no-patch,
allowlist, mode-only, unexplained, or missing-evidence mismatches fail. Archives
and exports are removed after the run; scan output uses gitleaks redaction. Retain the
sanitized log as slice evidence. `OVERALL fail=0` and `MARKER_REFGATE_DONE` appear only
after every gate and final cleanup pass. A failed gate or cleanup exits nonzero without
the success marker.

## 2. Next slice queue (order; updated 2026-12-30)

1. **R6 — audit reader-side grammar unification**: DONE, merged in PR #59.
2. **URL leaf refactor**: DONE, merged in PR #60.
3. **Move `Evidence`/`ActionEffect`/`Trap` from score to audit**: DONE, merged in PR #61.
4. **Orphan-pub-fns removal**: DONE, merged in PR #62. Placement for
   `reasoner.rs` and `scope.rs` remains monitor only.
5. **Secret isolation (merged in PR #63)**: memory-only `.env` parsing, explicit LLM key
   passing, `env_clear` and a per-child allowlist, zero production `unsafe`.
   Owner decisions (2026-12-18 FIX GO, ratified): the `.env` map is
   LLM-configuration-only; it is never forwarded to child processes and child
   allowlists read the process environment only. Final allowlists - Direct
   SSH: `PATH`, `HOME`, `SSH_AUTH_SOCK` (+ `SYSTEMROOT`, `PROGRAMDATA` on
   Windows). SshLab: `PATH`, `HOME`, `SSH_AUTH_SOCK`, `DOCKER_HOST`,
   `DOCKER_CONTEXT`, `MSYS_NO_PATHCONV` (+ `SYSTEMROOT`, `PROGRAMDATA` on
   Windows). Direct Docker: `PATH`, `HOME`, `DOCKER_HOST`, `DOCKER_CONTEXT`
   (+ `SYSTEMROOT` on Windows). Curl: `PATH`, proxy vars (upper- and
   lowercase), `CURL_CA_BUNDLE`, `SSL_CERT_FILE` (unconditional on every
   platform), `CURL_HOME`, `XDG_CONFIG_HOME` (+ `SYSTEMROOT` on Windows).
   Accepted limitations: `DOCKER_HOST` and `DOCKER_CONTEXT` are forwarded but
   `DOCKER_CONFIG` is not (excluded from Direct Docker and SshLab), so Docker
   configuration below the allowlisted `HOME` can remain a daemon-selection
   route; curl config discovery through `HOME`, `USERPROFILE`, and `APPDATA`
   stays unavailable while `CURL_HOME` and `XDG_CONFIG_HOME` remain approved
   routes, so not every curl config source is disabled. `MSYS_NO_PATHCONV` is
   an allowlist-only, conditional SshLab workaround: never a default, never on
   another chain, and forwarding is ineffective when the operator variable is
   absent. SSH isolation is per chain: SshLab ProxyCommand may inherit the
   approved SshLab variables; direct SSH must not receive Docker-selection
   variables or `MSYS_NO_PATHCONV`. The four allowlists are private `const`s.
   The in-module negative-control test was removed and replaced by mandatory
   real-entrypoint dynamic controls (evidence kept outside the repo). The two
   `#[allow(clippy::must_use_candidate)]` attributes on `dotenv::load` and
   `dotenv::load_from` are ratified; no `#[must_use]` on those functions.
6. **F1a - direct SSH host-key pinning and scope schema versioning**: DONE,
   merged in PR #64 as `c89ebbbf59ec4e47cf79d0793998ef2ed8b01eb3`. See
   [ADR-024](adr/ADR-024-ssh-host-key-pinning-and-schema-versioning.md).
7. **Q0 dependency remediation**: DONE, merged in PR #69. See
   [ADR-025](adr/ADR-025-dependency-remediation.md).
8. **F1b - window deadline clamp**: DONE, merged in
   [PR #71](https://github.com/carlitotate12160-tech/Genesis/pull/71) as squash
   `d4d8227ad8917c6a1b97473a78f516a741b557e2` (candidate
   `db6f39beb01b0d2556654fe61fbaee96b52702cf`, tree
   `fa8253837848d210e7b29e4b4cd5924848bbb46c`). Both `exec` and
   `connect_bounded` are clamped so no running local action crosses
   `window.end_unix`; see the F1b contract in section 1. The strict
   host-grammar work remains a separate unscheduled brief with no owner GO.
9. **F1c - typed audit and typed timeout/backoff decisions**: DONE, merged in
   [PR #73](https://github.com/carlitotate12160-tech/Genesis/pull/73) as squash
   `a99ffe563407115dfbddfd4b45e71d80c4cee423` (updated head
   `2ae33c29eb93276936419e1cb345f2df87670157`, CI run #366 green including the
   lab suite and Trap 3 E2E over typed audit). ADR-026 lands as PROPOSED.
10. **F2 - W3 OSINT Lab -> live + S19 Origin/DNS Binding**: NEXT, pending its
    own brief and owner GO. Lab-side sub-slice first; the live window needs the
    W3 origin proposal go (section 3) and the live pilot mode decision.
11. **F3 - Egress Metering & Repeatability Baseline**: after F2.
12. **E1 - Realistic Offline Lab + Minimal Detection Harness**: start only after
    F1, F2, and F3 are complete. Owner amendment 2026-12-19: this supersedes
    the earlier "F1 before E1" and "E1 follows F1" queue clauses.

This queue records sequencing only. Every slice requires its own brief and
owner GO. This amendment does not authorize a live run.

Batched follow-ups (not queue items; ride the next scorer/audit-touching PR per the §9
batching rule, never standalone PRs): argv-preserving audit Action serialization for
`exec_net` accuracy (S20 residual). The trailing-dot token trim in `extract_tokens`
(S20 residual) landed in PR #75 (E2E-TRAP3-01 scope amendment A).
The replayable timeout/backoff record for one-shot CLI runs is owned by F1c
and is not part of this batched follow-up list. Conditional/later per roadmap v3.2 and 2026-12-16 design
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

- **Hybrid delivery (ADR-023, ACCEPTED)**: design/ADR/brief authoring, the
  pre-push fresh-eyes adversarial pass, and PR delivery review live on the Work side;
  the Code tab (IDE) implements exactly one approved brief, runs the gate scripts,
  pushes the branch, opens the PR, then STOPs. The Code tab never merges and never
  polls CodeRabbit. The owner merges.
- **Handoff closeout rule (standing)**: Every slice handoff closeout must
  update Current and Next in the same documentation change. Current records
  the last merged slice, actual active authorization, final PR, verified
  outcome, and remaining work. Next records the earliest incomplete queue item
  and its authorization state. A completed slice must never remain NEXT. An
  unauthorized slice must be marked pending owner GO, never in progress.
- **Living status rule (owner direction, 2026-12-30, tightened same day)**:
  HANDOFF is a living status document, not a merge-only ledger. Section 0
  records what is being worked on and its status, updated at every state
  transition. Every slice PR carries its own HANDOFF rider commit: the status
  flip when the slice starts, and the full closeout (Current, Next, queue, and
  history entries for that slice) before merge. The rider records the PR
  number, candidate head SHA, and verified outcome; it does not wait for the
  squash SHA, which stays discoverable via the PR. `docs/HANDOFF.md` is a
  normal allowed path in every slice brief, limited to that slice's status and
  closeout entries. CI verifies the rider in the same run and the squash merge
  applies it atomically; no standalone post-merge closeout PR is created.
  A standalone docs change remains only for an owner decision with no open
  slice PR (pause, resume, GO), and consecutive decision flips are batched into
  one change. The rider satisfies the handoff closeout rule above; slice purity
  is not a reason to split a closeout into its own PR.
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
9. F1a direct SSH host-key pinning and scope schema versioning - merged in
   [PR #64](https://github.com/carlitotate12160-tech/Genesis/pull/64) as
   `c89ebbbf59ec4e47cf79d0793998ef2ed8b01eb3` (ADR-024).
10. Q0 dependency remediation - merged in
    [PR #69](https://github.com/carlitotate12160-tech/Genesis/pull/69) as
    `4ca3c1c2400d266813ed83c2b5e3b1d647a6b56a` (ADR-025). Candidate
    `bfa72bc9bac04dab120dfc40fee67e9c58e3b644` passed all 15 targeted transport
    tests and the consolidated local gate; all three required CI jobs passed
    on the
    [PR head](https://github.com/carlitotate12160-tech/Genesis/actions/runs/50743869698)
    and the
    [main squash commit](https://github.com/carlitotate12160-tech/Genesis/actions/runs/50747776190).
    Its independent Work targeted rerun remains unrecorded (history).
11. F1b window deadline clamp - merged in
    [PR #71](https://github.com/carlitotate12160-tech/Genesis/pull/71) as
    squash `d4d8227ad8917c6a1b97473a78f516a741b557e2` (candidate
    `db6f39beb01b0d2556654fe61fbaee96b52702cf`, tree
    `fa8253837848d210e7b29e4b4cd5924848bbb46c`).
   Its independent Work review and isolated lab rerun stayed unrecorded (history);
   the owner merged on the recorded candidate PASS evidence.
12. 2026-12-21: F1b documentation closeout (PR #72, `docs/HANDOFF.md` only) -
    F1b recorded DONE, active product authorization set to None, Next set to
    F1c pending owner GO, strict host grammar recorded as a separate
    unscheduled brief, and the standing handoff closeout rule added to
    section 4.

13. 2026-12-30: E2E-TRAP3-01 real-CLI Trap 3 proof & honesty trailing-dot fix -
    merged in [PR #75](https://github.com/carlitotate12160-tech/Genesis/pull/75) as
    squash `d3ee0cf5604b2980c94f188455832823b02eebf6` (candidate
    `c242f80f0e92456486e2dab5dac9d33e9e42d133`, tree
    `0e87aa268edc0a3198a573973abdbcf79b86fa77`). Owner GO 2026-12-30 with scope
    amendment A (authorized the `src/honesty.rs` `extract_tokens` trailing-dot
    fix plus regression tests). Verified PASS at the exact HEAD: retained RefGate
    log `OVERALL fail=0` with `MARKER_REFGATE_DONE`, all three required CI jobs
    green on the candidate head, and independent reruns on the same SHA
    (`--lib honesty` 28/28; Trap 3 E2E 2/2 with `GENESIS_LAB_REQUIRED=1`).
    Greptile P2 mock-server read hardening was deferred as non-blocking (see
    section 6). This documentation closeout updates Current and Next per the
    standing rule.

14. 2026-12-30: F1c typed audit and typed timeout/backoff decisions - merged in
    [PR #73](https://github.com/carlitotate12160-tech/Genesis/pull/73) as squash
    `a99ffe563407115dfbddfd4b45e71d80c4cee423`. The paused branch was resumed
    (owner-delegated PM decision), updated to main (`2ae33c2`, clean merge),
    and verified on the exact updated head: CI run #366 completed successfully,
    including the dirty-lab job with the Trap 3 E2E tests over typed audit.
    Work delta review found the 12-file F1c scope intact with additive tests.
    ADR-026 lands as PROPOSED pending owner acceptance.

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
- The `tests/cli.rs` loopback mock LLM server replies after a single read and
  can close with unread request bytes (Greptile P2, PR #75); accepted as a bounded
  flakiness risk pending a future test-infra hardening slice.
