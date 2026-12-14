# ADR-005: require_observed wired only for owner-defined high-impact action classes

- Status: PROPOSED (owner queue approval 2026-12-14; flips to ACCEPTED after this slice passes review + CI)
- Date: 2026-12-14

## Context

ADR-003 reserved State::require_observed for post-MVP high-impact action classes and kept the MVP read-only loop on the minimal gate (schema + Registry + Scope), because a per-step evidence-ID requirement on every proposal (closed PR #3) is bureaucratic and chokes exploration. But an unwired require_observed is dead code, and some action classes genuinely are high-impact (e.g. network egress tools such as curl/wget/nc on a live target inside an owner window): those must never run on reasoning alone.

## Decision

Wire the grounding gate, but only for an owner-defined class of commands:

1. scope.json gains an optional deterministic list high_impact_commands (command base names). Default lab scope leaves it empty, so MVP read-only behavior is unchanged.
2. LLM exec proposals may carry an optional evidence_refs array of state entry ids. Each observation message now ends with its observed evidence id so the agent can cite it.
3. In the reasoner loop, after the minimal Scope gate passes, a proposal whose command base name is high-impact must cite at least one evidence_refs entry, and every cited id must pass State::require_observed (exists and is labeled observed). Otherwise the step is refused and the refusal is audited, exactly like a Scope refusal.

## Alternatives rejected

- Per-step evidence refs for every proposal (closed PR #3): rejected in ADR-003; chokes LLM exploration and duplicates the audit log.
- No wiring at all: leaves require_observed as dead code and gives high-impact classes no deterministic guard.
- Scorer-only enforcement: genesis score grades reports after the fact; it cannot prevent a high-impact action from executing.

## Consequences

- MVP read-only runs are byte-for-byte behaviorally unchanged (empty high_impact_commands means the gate never fires).
- High-impact classes get a hard deterministic guard: no observed evidence, no execution; refusals are audited and visible to genesis score.
- The agent can comply because observations now carry their evidence ids.
- Covered by unit tests (parse, scope matching, full loop with refusals) and an integration test through the public API (tests/reasoner_gate.rs).
