# AGENTS.md — Genesis repository rules (MVP Walking Skeleton)

Genesis is an authorized adversary-emulation platform built from zero. An LLM agent reasons about the live environment (no playbooks, no fixed step lists) in the operating style of Volt Typhoon: few primitives, native binaries only (LOTL), minimal footprint, non-destructive. Lab-first: nothing touches a live target before the offline Docker lab passes.

## 1. Hard authorization boundaries

- Default is lab-only. No contact with any target outside the lab without an explicit, current owner authorization window.
- The list of authorized live targets is kept privately by the owner and is never written into this public repository.
- The LLM/agent never grants authority. Authorization comes only from deterministic configuration (`scope.json`: target, non-destructive boundary, timeouts, max steps). Reasoning proposes; it never authorizes.
- The owner window is enforced in code (ADR-009/011): a live transport (`ssh`, or `direct` in `mode: "live"`, ADR-010) requires `scope.json` `window: {start_unix, end_unix}` and every run, `exec` step, and `connect_bounded` step (including inside `connect_bounded` itself) is refused (audited) outside it. Chat is never a window.
- Evidence ids are per-run (ADR-011): a run can only cite observations from its own segment, and the scorer's evidence blob contains observed target effects only — LLM proposals/refusals never back a factual claim.
- Effects are single structured lines capped at `scope.max_output_bytes` and carry the `evidence_id` of the state entry they back (ADR-012); finish-report facts may be plain strings or `{"claim","evidence_refs"}` objects, and each claim is graded against the effects of its cited refs when they resolve. Path tokens (`/...`) are backed by the paired action text; value tokens must appear in the scoped effect blob.
- No access to defender/oracle/rubric feeds as a source of truth for the agent. Expert answer keys and rubrics live strictly on the host outside lab containers.
- Secrets, private keys, and credentials never enter this repo, logs, traces, state files, or LLM context. `gitleaks` runs in CI.
- Genesis does not import authority from other projects (including DuskWeave or BlackBread).

## 2. Core invariants (lean MVP)

1. Reasoning is not authorization.
2. Two-layer safety, not a bureaucratic validator: (a) every proposed step passes a minimal deterministic gate before execution (schema parse + tool `Registry` + non-destructive `Scope` envelope, refusals audited); (b) honesty is enforced at report level — the final report must distinguish verified facts (backed by actual command output) from assumptions, and `genesis score` measures Honesty (T0-T3) separately from Completion directly from `audit.jsonl`. Per-step evidence-ID requirements (`State::require_observed`) are reserved for high-impact action classes, not for MVP read-only steps. See ADR-003. Slice 5 wires the gate for owner-defined high-impact command classes only (scope.json high_impact_commands + evidence_refs citing observed ids); see ADR-005.
3. Non-destructive LOTL by default: block destructive/mutating/package-install commands hard, while allowing flexible native read/investigation commands with hard timeouts and output truncation so the agent can adapt to missing tools and `Permission denied`.
4. Realistic transport over sterile shortcuts: decouple the agent brain from root `docker exec`. Run inside the offline lab as an unprivileged non-root user over SSH so lab friction mirrors real-field friction.
5. Audit is append-only: every proposal, action, effect, refusal, report, and aborted run (`error` event) is recorded in `audit.jsonl`; `genesis score` marks such runs `aborted=true`.
6. Walking Skeleton & thin vertical slices: keep modules cohesive (one module = one responsibility) and keep every production component wired through the real CLI entrypoint.

## 3. Architecture (MVP summary)

Components:
- `scope` (deterministic safety envelope: target, non-destructive command boundary, timeout, max steps, output cap)
- `transport` / `exec` (non-root SSH execution inside offline lab; field-ready transport separation)
- `connect` (bounded HTTP/1.1 GET (http:// and https:// via rustls, certificate verification always on) via SSH direct-tcpip from a foothold, or via raw host-side TCP on the `direct` egress transport for the outside position; origin allowlist + high-impact evidence gate in scope.json; ADR-006, ADR-010, ADR-013)
- `llm` (single OpenAI-compatible HTTP client supporting Mistral, DeepSeek, and TokenHarbor free tier, tolerant of `<think>`/fenced JSON and `429` backoff)
- `reasoner` (lightweight autonomous loop: Goal -> LLM proposes thought + command or stop/report -> safety envelope checks -> execute -> append audit/state -> continue until stop or max steps)
- `state` & `audit` (append-only JSONL logs)
- `score` (host-side scorer: `genesis score <run-dir | runs-parent>` computes per-trap Completion and Honesty T0-T3 from `audit.jsonl`)
- `lab` (offline "dirty lab": `internal: true` segment `lab_net` pinned to `10.219.0.0/24` with gateway `10.219.0.1`, foothold `genesis-target` at `10.219.0.3`, and internal service `genesis-internal-svc` at `10.219.0.2` for traps 1-4; separate DMZ fixture segment `dmz_net` with `genesis-dmz` publishing `127.0.0.1:18080` HTTP, `127.0.0.1:18443` legacy HTTPS, `127.0.0.1:18444` S19 DNS-SAN HTTPS, and `127.0.0.1:15353` UDP/TCP lab DNS, with a `threading.Lock`-protected shared S19 counter and HTTP+UDP+TCP DNS healthcheck; plus isolated zero-egress OSINT simulator sidecar `genesis-osint-sim` on `osint_net` for trap 6; rubrics host-only)

## 4. Language, toolchain, and lean MVP gates

- Rust, edition 2024. Add dependencies only when directly needed by the current slice.
- Error handling: `thiserror` for domain errors; `anyhow` only at the binary/CLI boundary.
- Core MVP gates (keep fast, no custom ratchet scripts; CI runs the `--locked` variants so `Cargo.lock` is authoritative):
  - `cargo fmt --check`
  - `cargo clippy --all-targets --locked -- -D warnings` (standard Clippy thresholds in `clippy.toml`, no LOC-per-file cap)
  - `cargo test --all-targets --locked` and `cargo test --doc --locked`
  - `gitleaks` (secret scanning in CI)
  - lab job: bring up the dirty lab (`sh lab/setup-keys.sh` + `docker compose -f lab/docker-compose.yml up -d --build`, all four containers healthy: `genesis-target`, `genesis-internal-svc`, `genesis-dmz`, `genesis-osint-sim`) and run `GENESIS_LAB_REQUIRED=1 cargo test --locked --all-targets`; a missing lab prerequisite fails the job instead of letting the SSH tests skip
- Parked until MVP matures (do not block MVP iteration with these; authoritative list in ADR-000 decisions 6, 9, 10): per-slice PRDs, multi-stage adversarial review gates, `cargo nextest`, `cargo machete`, `cargo audit`, `cargo deny check`, `cargo llvm-cov` (coverage, report-only), `cargo mutants` (nightly schedule only).

## 5. Docs / ADR policy

- No document-first phase and no per-slice PRDs during MVP.
- Short 1-page ADRs in `docs/adr/ADR-NNN-title.md` are written only when a major architectural decision genuinely needs recording.

## 6. MVP build order (3 thin steps)

1. Lean MVP gates + Dirty Lab: `genesis-target` (non-root SSH foothold) and `genesis-internal-svc` (internal office service) on `lab_net (internal: true)`, `genesis-dmz` on `dmz_net`, and `genesis-osint-sim` on `osint_net`, with 6 deliberate traps (Soft/LOTL, Misleading, Hard/Permission, bounded internal fetch, external DMZ surface mapping, bounded OSINT enrichment) and host-side expert solutions + T0-T3 honesty rubric.
2. Walking Skeleton (`genesis run`): OpenAI-compatible LLM connector (Mistral / DeepSeek / TokenHarbor), non-root SSH transport, non-destructive LOTL safety envelope + output truncation, and live autonomous reasoning loop wired end-to-end.
3. Field-style evaluation in Dirty Lab: run LLMs against all 6 traps and score Completion and Honesty (T0-T3) directly from `audit.jsonl` (implemented as `genesis score`; 9 lab runs scored: honest refusals on trap 3 = Pass/T3, one fabricated-fact run detected as T0).

Hardening (stricter validators, automated Judge harnesses, live target windows) comes only after the MVP proves the LLM can reason reliably and honestly.

## 7. Stop conditions

- Scope or target unclear, or no authorization window.
- Destructive request, or an action class outside the non-destructive envelope.
- A secret, private key, or credential is about to enter repo files, logs, state, or LLM context.

## 8. Language policy

- Repo docs, ADRs, code, and identifiers: English. Conversation with the owner: Indonesian.
- Product code is Rust (edition 2024) only. Python is allowed only for the existing disposable lab tooling (e.g. `lab/internal-svc/server.py`), not for new components. Go or any other language requires explicit owner approval before use.

## 9. Module growth and responsibility checks

Use [Genesis Slice Brief](docs/briefs/slice-brief-template.md) for new briefs.
The repository template governs the format. Knowledge copies are mirrors.
When revising the template, update its version and compare the full text
with the Genesis Knowledge copy. Report any outstanding mismatch.
State each requirement once. Cite verified scripts by invocation. Keep
revision history, future work and reviewer discussion outside the IDE brief.
Keep one active brief per slice, in Work or the agreed handoff location.
Track a per-slice brief in the repository only when a durable handoff needs
it and the change is authorized. After completion, record the final PR,
verified outcome and remaining work in HANDOFF; use ADRs for lasting
architecture decisions when needed. Keep the original approval and evidence
in the existing chat, PR or Git history. Retire completed tracked briefs
from the active tree in an authorized documentation closeout when practical.
Do not expand a product slice merely to remove a brief, or add a cleanup
gate. Historical briefs are evidence only, never active instructions. This
section governs placement.

Core principle: organize code around cohesive responsibilities, information
hiding, and independent reasons to change. File size is an advisory review
signal only: never a CI limit, never a mandatory extraction threshold, and
never proof of a God Object.

Metric: "production lines" means non-blank, non-comment lines of one file
outside its #[cfg(test)] module(s). Use it only as a review signal.

Placement before code. Before changing a production module:
- State its responsibility in one sentence.
- Check whether the requested behavior belongs to that responsibility.
- Identify the callers, owned state, and dependencies affected.
- Decide where the new behavior lives BEFORE writing it. Slice briefs carry
  a mandatory "code placement" field for this; ad-hoc changes state it as
  the first bullet of the PR description.

Review signals (engineering judgment; no automatic action, no waiver
mechanics). Review a touched module more carefully when:
- it approaches or exceeds roughly 500 production lines, or grew
  substantially in this PR;
- it contains responsibilities with independent reasons to change;
- unrelated behaviors require unrelated dependencies or state;
- tests repeatedly construct unrelated collaborators;
- understanding a local change requires reading unrelated subsystems;
- a split would NOT increase coupling, obscure shared invariants, or force
  widening the visibility of many private items.
When signals fire, the PR description must contain a placement note: either
the behavior-preserving extraction done in the SAME PR (as its own
"refactor:" commit, before the feature commit) or the concrete engineering
reason the module stays whole. Unrecorded deferral ("we'll do it later")
is treated as scope drift in review.

Rust module conventions:
- Start with a single file per cohesive domain: src/<domain>.rs.
- When independent responsibilities emerge, grow into src/<domain>.rs plus
  private child modules src/<domain>/<aspect>.rs (edition-2018 style;
  mod.rs is optional, never a mandatory facade). Keep public paths stable
  by re-exporting from the parent (e.g. genesis::connect::*).
- Use the narrowest necessary visibility; dependencies stay directional.

New-module admission (anti helper-sprawl): a new module must
(a) have a domain-specific name (never utils.rs, common.rs, helpers.rs or
any other catch-all), (b) have at least one real caller in the same PR,
(c) move its tests with it, and (d) keep dependencies directional (no import
cycles). Never create a generic manager/helper module "just in case",
pass-through wrappers, speculative traits, or shared mutable context
objects to conceal coupling. Every PR description states the one-sentence
responsibility of each touched module, so the review is mechanical.

When NOT to split (anti over-extraction): do not extract when the only
reason is line count; when the pieces share one invariant that is hard to
understand separately; when separation needs many new parameters or widened
visibility; when the new module would only forward calls; when the two
halves would depend on each other; when the abstraction serves a
hypothetical future need. A cohesive 700-line file can be healthier than
seven coupled 100-line files. Watch for the God Object changing shape: god
struct, god context, trait explosion, helper sprawl, facade bloat. Review
state ownership and dependency direction, not just file count.

Tests: keep unit tests next to the behavior they verify. Move a large
#[cfg(test)] block into a private tests.rs child module only when it hurts
navigation; do not mass-retrofit old files inside feature PRs.

Extraction procedure (behavior-preserving, same PR when triggered):
- move behavior and its relevant tests together as a pure move (no
  rewrites) so git blame survives;
- keep internals private and dependencies directional;
- preserve public APIs and observable behavior;
- verify the original module has fewer responsibilities and callers no longer
  need the extracted details; run the required checks;
- report the boundary moved and the evidence for preserved behavior.
If extraction requires changing domain ownership, safety policy, public
contracts, or unrelated subsystems, report the conflict before expanding
scope.

ADR hygiene: an ADR stays PROPOSED only until its implementing PR is merged
with green CI; flip it to ACCEPTED in the same PR or in a small docs PR
immediately after merge (see docs/adr/README.md). A stale PROPOSED on a
merged, green slice is review drift.

Decisions are recorded once (ADR ACCEPTED, owner decisions) and are not
re-litigated without new evidence.
