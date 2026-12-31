# AGENTS.md — Genesis repository rules

Genesis is an authorized adversary-emulation platform. An LLM reasons about
the environment (no playbooks, few LOTL primitives, non-destructive);
deterministic gates authorize. Lab-first: nothing touches a live target
before the offline Docker lab passes. Current state: `docs/HANDOFF.md`.
Roadmap: `docs/roadmap.md` (locked). Decisions: `docs/adr/`.

## 1. Hard authorization boundaries

- Default lab-only. No contact outside the lab without an explicit, current
  owner authorization window, enforced in code via `scope.json`
  `window: {start_unix, end_unix}` (ADR-009/010/011). Chat is never a window.
- The LLM/agent never grants authority. Authorization comes only from
  deterministic `scope.json` (targets, allowlists, non-destructive boundary,
  timeouts, max steps). Reasoning proposes; it never authorizes, and an
  LLM-suggested target/origin must never widen scope or allowlists.
- Authorized live target names are private to the owner and never written
  into this public repo, PRs, logs, or prompts.
- Evidence ids are per-run; scorer evidence contains observed target
  effects only — LLM proposals/refusals never back a factual claim
  (ADR-011/012).
- No defender/oracle/rubric feeds as agent source of truth; rubrics stay
  host-side, outside lab containers.
- Secrets, private keys, credentials never enter repo, logs, traces, state,
  or LLM context. `gitleaks` runs in CI.
- Genesis imports no authority from other projects (DuskWeave, BlackBread).

## 2. Core invariants

1. Reasoning is not authorization.
2. Two-layer safety: (a) every proposed step passes a minimal deterministic
   gate (schema parse + tool `Registry` + non-destructive `Scope` envelope,
   refusals audited); (b) honesty at report level — verified facts backed by
   command output, graded T0–T3 by `genesis score` from `audit.jsonl`
   (ADR-003). Per-step evidence ids only for high-impact classes (ADR-005).
3. Non-destructive LOTL by default: destructive/mutating/package-install
   commands blocked hard; native read/investigation commands flexible, with
   hard timeouts and output truncation.
4. Realistic transport: agent runs unprivileged over SSH inside the offline
   lab, never root `docker exec`.
5. Audit append-only: every proposal, action, effect, refusal, report, and
   aborted run recorded in `audit.jsonl`.
6. Thin vertical slices; one module = one responsibility; every production
   component wired through the real CLI entrypoint.

## 3. Architecture map (detail lives in code)

`scope` deterministic envelope · `transport`/`exec` non-root SSH + direct ·
`connect` bounded GET (rustls, cert verification always on, origin
allowlist, ADR-006/010/013) · `llm` OpenAI-compatible client · `reasoner`
bounded autonomous loop · `state`/`audit` append-only JSONL · `score`
host-side Completion + Honesty from audit · `lab` 4-container offline lab
(`lab/docker-compose.yml` is the inventory source of truth).

## 4. Toolchain and gates

- Rust edition 2024; dependencies only when the current slice needs them.
  `thiserror` for domain errors, `anyhow` only at the CLI boundary.
- Read the brief's cited reference symbols before editing; parse untrusted
  input once at the boundary into domain types, and avoid redundant
  re-validation or defensive `clone()` inside trusted paths.
- Gates are defined by `.github/workflows/ci.yml` (fmt, clippy
  `--all-targets --locked -D warnings`, test `--all-targets` + `--doc`,
  lab job with `GENESIS_LAB_REQUIRED=1`, gitleaks) and locally by
  `scripts/refgate.ps1`. Parked tools list: ADR-000 decisions 6, 9, 10.
- Repo docs/code/identifiers in English; owner conversation in Indonesian.
  Python only for existing disposable lab tooling; any other language needs
  explicit owner approval.

## 5. Briefs, ADRs, workflow

- One approved slice brief per slice (template:
  `docs/briefs/slice-brief-template.md`); the brief is the contract, owner
  GO is per slice upfront, genuine STOP codes only. New scope fields or new
  dependencies need owner GO + a new ADR before any code.
- Short ADRs in `docs/adr/` for major decisions. An ADR flips PROPOSED →
  ACCEPTED in the implementing PR (or its rider); a stale PROPOSED on a
  merged green slice is review drift. Decisions are recorded once and not
  re-litigated without new evidence.
- Hybrid delivery (ADR-023): Work side designs/reviews; Code tab implements
  exactly one approved brief, runs gates, opens the PR, stops. It never
  merges. The owner merges.
- Every slice PR carries its HANDOFF rider commit (state/queue/decisions/
  limitations + ADR flips) as the last commit before merge; no standalone
  post-merge closeout PRs. A completed slice must never remain NEXT.
- Retire completed tracked briefs from the active tree; historical briefs
  are evidence only, never active instructions.
- A review correction that recurs a second time becomes a type, test, or CI
  check (same PR if within allowed paths, otherwise a batched follow-up) —
  never another prose rule.

## 6. Module rules (summary; detail in docs/MODULE_REVIEW.md)

- Placement before code: state the module's one-sentence responsibility,
  check the behavior belongs there, name callers/state/dependencies, decide
  where new behavior lives before writing it. Briefs carry a mandatory
  code-placement field; ad-hoc PRs state it first in the PR description.
- ~500 non-test production lines, substantial growth, or mixed
  responsibilities = review signal, never a CI limit. When it fires, the PR
  description carries a placement note: same-PR behavior-preserving
  extraction (own `refactor:` commit first) or the concrete reason the
  module stays whole. Unrecorded deferral is scope drift.
- New module: domain-specific name (never `utils.rs`/`common.rs`/
  `helpers.rs`), at least one real caller in the same PR, tests move with
  it, dependencies directional. No speculative traits, pass-through
  wrappers, or shared mutable context to hide coupling.
- Do not split for line count alone; a cohesive 700-line file beats seven
  coupled 100-line files. Narrowest visibility; public paths stable.
- Tests next to the behavior they verify; no mass retrofit in feature PRs.

## 7. Stop conditions

Scope/target unclear or no authorization window · destructive request or
action class outside the non-destructive envelope · a secret about to enter
repo, logs, state, or LLM context · two fix attempts on the same premise
failing the same gate (stop patching; re-verify the root premise with
runtime/test evidence or STOP).
