# ADR-023: Hybrid Work/Code delivery workflow (process decision)

- Status: PROPOSED (draft added 2026-12-17; owner-approved 2026-12-15 and in force
  since then, previously recorded only in the owner's private notes. Owner flips on
  merge of the next docs/slice PR per the Â§9 batching rule.)
- Note: this is a delivery-process decision, not a product-architecture decision. It
  is recorded here so the repo is self-contained for the implementation environment.

## Context

From R3 onward, Genesis slices are build-test-heavy (clippy/test/lab iterations:
`osint_allowlist`, rate limits/OPSEC, simulation sidecar in compose). Driving them from
the design side round-trips every gate over a remote bridge to the workstation. The
implementation environment (Code tab / IDE) can run the same gate scripts natively in
the local checkout.

## Decision

Hybrid split:

- **Work side (design)** owns: governing requirement + bounded context + assumptions +
  architecture-drift detection per slice; just-in-time ADR/PRD text; authoring one
  GENESIS SLICE BRIEF per slice; the fresh-eyes pre-push adversarial pass on the pushed
  branch diff; PR delivery review (READY/NOT READY) before owner merge; HANDOFF
  updates; owner-window/scope decisions.
- **Code tab (IDE)** owns IMPLEMENT only: one slice brief per slice, preflight
  (repo/branch/BASE/worktree), native gate execution (`scripts/refgate.ps1` and any
  run-local gate scripts), branch + PR, then STOP. Never merges, never polls
  CodeRabbit.
- **Owner**: merges after CodeRabbit; sole source of a new "go" (new deps, new scope
  fields, live windows). One go per slice, upfront, via the approved brief; no
  per-step approvals inside a slice.

## Rejected alternatives

- (A) All work from the design side over the remote bridge: slow gate round-trips
  (status-quo bottleneck).
- (B) All work in the Code tab: the IDE has no access to the owner's private context
  (secrets, target names, owner decisions) â drift and secret-boundary risk.
- (C) Adopt the DuskWeave document-first packet template wholesale: the pattern
  Genesis Â§9 explicitly rejects as what made DuskWeave slow; also forbidden to import
  DuskWeave authority (AGENTS.md Â§1). Only its drift anchor (PACKET/BASE/BRANCH
  header), exact allowed-files map, coded STOP conditions, preflight, and "execute
  directly, no new plan" rule were kept in the slice brief.

## Consequences

- Positive: native gate execution, faster build-test loops, clear custody (brief in,
  branch + PR out).
- Risks and mitigations: IDE lacks private context â brief + repo `AGENTS.md` must be
  self-contained and secret-free; base drift â brief carries the exact BASE SHA and
  preflight rejects a stale base (DESIGN_DRIFT); secret leakage â no
  secrets/target names in briefs or repo, `gitleaks` remains a hard gate; review
  dilution â the design side runs the pre-push fresh-eyes adversarial pass on
  security-relevant pushed diffs and the post-merge delivery review.
