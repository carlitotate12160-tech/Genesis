# AGENTS.md — Genesis repository rules

Genesis is an authorized adversary-emulation platform built from zero. An LLM agent reasons about the live environment (no playbooks, no fixed step lists) in the operating style of Volt Typhoon: few tools, native binaries only (LOTL), minimal footprint, non-destructive. Lab-first: nothing touches a live target before the offline Docker lab passes.

## 1. Hard authorization boundaries

- Default is lab-only. No contact with any target outside the lab without an explicit, current owner authorization window.
- The list of authorized live targets is kept privately by the owner and is never written into this public repository. Any live target requires an explicit owner-approved window.
- The LLM/agent never grants authority. Authorization comes only from deterministic configuration (scope + window + allowed action classes). Reasoning proposes; it never authorizes.
- No access to defender/oracle feeds (Observer/Grader) as a source of truth.
- Secrets and credentials never enter this repo, logs, traces, state files, or LLM context. `gitleaks` runs in CI.
- Genesis does not import authority from other projects (including DuskWeave or BlackBread).

## 2. Invariants

1. Reasoning is not authorization.
2. Observation is not fact: every state entry carries a provenance label (`observed` / `inferred` / `assumed`); only `observed` entries may ground an action.
3. Non-destructive by default; destructive action classes are not registered as tools.
4. Minimal footprint: prefer native read-only / low-impact commands.
5. Audit is append-only: every proposal, decision, action, effect, and refusal is recorded.
6. No God Object: one module = one responsibility.
7. One tool = one clear, bounded, observable effect. Tools are primitives, not procedures (no scanner with an internal playbook as a default tool).
8. Smallest safety-complete vertical slice first; no silent scope expansion.

## 3. Architecture (summary)

Components: `scope`/envelope (deterministic config), `state` (terrain / foothold / objective + provenance), `reasoner` (LLM, structured output: hypothesis, evidence_refs, action, expected_effect, confidence, plus stop/ask), `validator` (schema + evidence grounding + allowlist), `executor` (bounded native exec), `audit` (append-only), `lab` (offline Docker).

Loop: reasoner proposes from state, validator checks, executor runs bounded in the lab (dry-run first), actual effect is compared with expected_effect, state is updated (`validated` / `UNKNOWN`), and the loop continues until the objective is met or STOP.

## 4. Language and toolchain (see ADR-000)

- Rust, edition 2024. Slice 1 has no external dependencies; add dependencies per slice only when needed.
- Error handling: `thiserror` for domain errors; `anyhow` only at the binary/CLI boundary. Type-driven design: illegal states must be unrepresentable.
- Quality is enforced by the compiler and official lints, not custom scripts:
  - `cargo fmt --check`
  - `cargo clippy --all-targets -- -D warnings` with `clippy.toml` thresholds: cognitive complexity 20 (replaces McCabe), too-many-lines 100 per function, no LOC-per-file cap
  - `[lints.rust] unused = "deny"` (dead code is a compile error); `[lints.clippy]` denies `unwrap_used` / `expect_used` in src (allowed in tests), `type_complexity`, `too_many_arguments`, `large_enum_variant`, `result_large_err`
- Testing: inline unit tests + integration tests in `tests/` through the real entrypoint + doctests. Runner: `cargo nextest run --all-targets` and `cargo test --doc`.
- CI (GitHub Actions, no custom scripts): fmt, clippy, nextest, doctests, cargo-machete, gitleaks, cargo audit, cargo deny; coverage via cargo-llvm-cov (report only); `cargo mutants` on a nightly schedule.

## 5. ADR / PRD policy (just-in-time)

- No document-first phase. Docs follow code; an ADR is written when the decision is made in the slice that implements it, never as a gate before coding.
- ADRs are in English, one page each, in `docs/adr/ADR-NNN-title.md`, status PROPOSED, then ACCEPTED after the implementing slice passes review.
- PRDs are one page per slice in `docs/prd/`, written while the slice is being built: objective, actors, observable success criteria, non-goals, negative controls.
- ADR-000 (language / toolchain / quality) is the baseline.

## 6. Anti spaghetti / dead / orphan / island code

- Spaghetti: cognitive-complexity lint + one responsibility per module + per-slice review.
- Dead code: compile error (`unused = "deny"`); unused dependencies caught by cargo-machete.
- Orphan / unwired code: the module tree is explicit and small in `src/main.rs`; every file must be wired in; review checks wiring.
- Island code: a production component consumed only by unit tests blocks the slice; every component must have a test through the real entrypoint in `tests/`.

## 7. Build order

1. Lab: `lab/docker-compose.yml` offline target + health check (`docker inspect --format='{{.State.Health.Status}}' genesis-target` must print `healthy`).
2. State store + append-only audit log (slice 2: `src/state.rs`, `src/audit.rs`).
3. Tool registry + `lab_exec` (bounded, allowlisted, dry-run, target bound from config) — write ADR-001 (reasoning never authorizes) and ADR-002 (tools are primitives).
4. Validator (schema + evidence grounding + argument allowlist).
5. Reasoner loop (structured output, mandatory grounding, abstain/STOP, expected-vs-actual verification) — ADR-003 (anti-hallucination contract).
6. Negative controls: fake evidence rejected; unregistered tool uncallable; out-of-allowlist command rejected; out-of-lab target impossible. Plus one end-to-end lab run.
7. Adversarial review per slice before the next. Slice 2 adds `read_bounded` and `connect_bounded`. Live targets only after that, and only inside an owner window.

## 8. Stop conditions

- Scope or target unclear, or no authorization window.
- Destructive request, or an action class that is not allowed.
- A secret or credential is about to enter logs, state, or LLM context.
- The validator repeatedly fails (design bug, not a prompt issue).

## 9. Language policy

- Repo docs, ADRs, code, and identifiers: English. Conversation with the owner: Indonesian.
