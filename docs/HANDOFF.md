# HANDOFF — Genesis (living state board; read this first in a new session)

This file is the repo's single source of truth for current project state, kept as
a state board: what is in progress, what is next, and what awaits the owner.
Evidence (candidate SHAs, trees, CI runs, verification detail) lives in the PRs
and `git log`, not here. Update rules: section 4.

Language policy: code, ADRs, briefs, and repo docs in English (ADR-000).

## 1. State

- **Last completed slice**: F1c typed audit and typed timeout/backoff decisions
  ([PR #73](https://github.com/carlitotate12160-tech/Genesis/pull/73); ADR-026
  PROPOSED, owner acceptance pending, section 3).
- **In progress**: S19-LAB-01 lab origin policy and audited DNS binding (this PR;
  ADR-027 PROPOSED; lab-only, no live authorization).
- **Active product authorization**: None (lab-only S19-LAB-01 execution at pinned
  BASE; live mode remains unauthorized).
- **Lab**: 4 containers (`genesis-target`, `genesis-internal-svc`, `genesis-dmz`,
  `genesis-osint-sim`); offline, zero egress; health check gates lab runs.
- **Roadmap**: [docs/roadmap.md](roadmap.md) (Final v3.2, locked).
- **Local gate**: [scripts/refgate.ps1](../scripts/refgate.ps1); the active
  slice brief supplies the approved full BASE SHA.

## 2. Next queue (order)

1. **F2 - W3 OSINT Lab -> live + S19 Origin/DNS Binding**: NEXT, pending its own
   brief and owner GO. Lab-side sub-slice first; the live window additionally
   needs the W3 origin proposal go (section 3) and the live pilot mode decision.
2. **F3 - Egress Metering & Repeatability Baseline**: after F2.
3. **E1 - Realistic Offline Lab + Minimal Detection Harness**: start only after
   F1, F2, and F3 are complete (owner amendment 2026-12-19 supersedes earlier
   F1/E1 ordering clauses).

Batched follow-ups (not queue items; ride the next scorer/audit-touching PR per
the AGENTS.md §9 batching rule, never standalone PRs): argv-preserving audit
Action serialization for `exec_net` accuracy (S20 residual). The trailing-dot
token trim in `extract_tokens` (S20 residual) landed in PR #75. Conditional/later
per roadmap v3.2: S18 `auth_env_ref` only if two separate W3 evidence triggers
prove the CT pair insufficient; `tcp_probe`/`tcp_exchange`; S19 origin/DNS
binding (own ADR + lab DNS fixture); bounded initial access. E3 live only after
E4 passes (ADR-022).

This queue records sequencing only. Every slice requires its own brief and owner
GO. This queue does not authorize a live run.

## 3. Open owner decisions

- **W3 OSINT origin proposal** (PROPOSED, not approved): proposed
  `osint_allowlist` origins, per-origin pacing budgets, OPSEC redirect/query
  notes, and sequencing gates before any live W3 run. Needs owner go + a fresh
  window. Target names never belong in this or any repo file.
- **ADR-026 typed pacing and timeout audit**: PROPOSED; landed with PR #73.
  Owner acceptance pending.
- **Live pilot mode**: announced vs blind must be decided before the first live
  pilot (announced requires a post-window defender/owner log review agreement;
  blind reports must not claim "undetected").
- **E4 pre-registered thresholds**: seed count, heat units, circuit-breaker /
  stuck-detector thresholds, minimum completion rate, maximum false-claim bound,
  cost/latency bounds must be locked in writing before E4 runs.

## 4. Workflow rules (binding; see also AGENTS.md and ADR-023)

- **Hybrid delivery (ADR-023, ACCEPTED)**: design/ADR/brief authoring, the
  pre-push fresh-eyes adversarial pass, and PR delivery review live on the Work
  side; the Code tab (IDE) implements exactly one approved brief, runs the gate
  scripts, pushes the branch, opens the PR, then STOPs. The Code tab never
  merges and never polls CodeRabbit. The owner merges.
- **State board + rider rule (owner direction, 2026-12-30)**: HANDOFF is a state
  board, not an evidence ledger. It records the last completed slice (name +
  PR number), the queue, open owner decisions, and known limitations; it does
  not copy candidate SHAs, trees, or CI run URLs. Every slice PR carries its
  own HANDOFF rider commit: the status flip when the slice starts, and the state
  update (last completed slice, queue, decisions, limitations) as the last
  commit before merge. The rider may also carry the slice's ADR status flips.
  CI verifies the rider in the same run and the squash merge applies it
  atomically; there is no standalone post-merge closeout PR. If the PR is held
  or cancelled, the rider stays in its branch, so `main` is never out of sync.
  `docs/HANDOFF.md` is a normal allowed path in every slice brief, limited to
  that slice's state entries. A standalone docs change remains only for an
  owner decision with no open slice PR, and consecutive flips are batched into
  one change.
- **Handoff closeout rule (standing, satisfied by the rider)**: every slice PR
  rider updates State and Queue in the same documentation change. A completed
  slice must never remain NEXT. An unauthorized slice must be marked pending
  owner GO, never in progress.
- **One owner go per slice**, upfront, via the approved brief (allowed files, new
  deps, new scope fields). No per-step approvals inside a slice; genuine STOP
  codes only (brief §6).
- **New scope fields or new dependencies**: owner go + new ADR before any code.
- **ADR batching**: status flips ride the slice PR's rider commit, or several
  flips go into one small docs PR; never one standalone PR per ADR.
- **Squash convention**: PR title + `(#NN)`; `expectedHeadSha` = PR head.
- **Reviews**: CI (fmt + clippy + test --locked, lab, gitleaks) is the only
  verifier; the Work fresh-eyes review is the layer on top; the pre-push
  adversarial pass is mandatory on diffs touching parser/transport/scope/secret/authz.
- **Module rules**: one module = one responsibility (AGENTS.md §9); ~500 non-test
  production lines is a review trigger, not a limit; same-PR extraction; every
  PR description carries the Code Placement table.
- **OPSEC for this public repo**: no live target names, no secrets, no
  credential-bearing URLs, no query values, no target-named `run/recon-*`
  directories, in repo, PRs, logs, or prompts. Live target names stay only in
  the owner's private notes and are never copied into this repo. `gitleaks`
  runs in CI. Run directories are gitignored.

## 5. Known limitations (accepted, non-blocking)

- Egress via `exec` is not paced/metered and is invisible to the stealth columns;
  visible as append-only effect lines and reviewed in re-score (owner-accepted).
- Network binaries stay out of `BUILTIN_BLOCKED_COMMANDS`; live runs pin the
  command vocabulary per run via `scope.json` (owner-accepted).
- Bare numbers are not evidence tokens; a wrong quantity claim is invisible to
  the scorer (T3-advisory by design under ADR-008's relaxed recon rubric;
  flagging numeric contradictions would be an ADR-level rubric change, not a
  bug).
- `scope_sha256` uses a hand-rolled FIPS 180-4 SHA-256 with NIST vectors (no new
  dep); revisit if the hash-chain slice lands a vetted crate.
- The `tests/cli.rs` loopback mock LLM server replies after a single read and
  can close with unread request bytes (Greptile P2, PR #75); accepted as a
  bounded flakiness risk pending a future test-infra hardening slice.
