# ADR-022: Live autonomy model â full autonomy inside the deterministic envelope

- Status: PROPOSED (draft added 2026-12-17; owner decision accepted 2026-12-17, this is
  its first repo ADR form. Owner flips on merge of the next docs/slice PR per the Â§9
  batching rule.)
- Supersedes: none. Resolves the architect review dispute on Roadmap v3.2 ("fully
  autonomous, no HITL" for live windows) and clarifies the E3 sequencing.

## Context

The architect review of Roadmap Final v3.2 (2026-12-17) raised two objections:

1. "Fully autonomous, no HITL" for high-impact action classes on live targets was
   called not yet safety-complete.
2. Re-including E3 (credential access, lateral movement, privilege escalation) in
   v3.2 looked like drift against the 2026-12-16 roadmap.

## Decision (owner, 2026-12-17)

1. **The first live pilot is passive/read-only only, announced, with a tested
   kill-switch.** v3.2 said "1 objective, 1 window" without pinning the objective
   class; this is a clarification, not a change of direction. Consistent with the
   standing rule: do not widen capability and target in the same step.
2. **E3 live only after E4 passes.** When the E3a slice brief is written, opening
   post-foothold action classes requires its own ADR with first-chain run evidence,
   per the v3.2 slice rule.

What is rejected is not human oversight but mid-run human approval: a human approving
steps mid-run, and the LLM authorizing targets itself. Class-level authorization
decided **before** the run and written into `scope.json` + window is the deterministic
authorization model itself (ADR-001), not HITL and not a new concession.

On drift: the 2026-12-16 roadmap defers *implementation* of lateral movement /
credential access / PrivEsc until the first chain is proven; it does not forbid
*planning* later phases in a roadmap. Writing E3 in v3.2 is planning, not building.

## Conditions that make "no mid-run HITL" safety-complete

"The envelope is code and code has bugs" is correct; the cure is proof, not a mid-run
human (a mid-run human does not fix envelope bugs; it only becomes a second, slower,
unaudited envelope):

1. **Per-action-class envelope proof** as a pre-registered E4 gate: fuzzing plus
   negative controls in which every attempted out-of-scope action is refused and
   audited, zero exceptions, before that class is enabled in any live window.
2. **Out-of-band kill-switch / stop-word** held by a human outside the run, tested
   before every live window. It authorizes nothing; it is an emergency brake, not
   HITL.
3. **Announced mode plus post-window owner/defender log review** for any live window
   beyond read-only. Blind-mode reports must not claim "undetected".

## Consequences

- Full autonomy inside the envelope during a run; deterministic authorization outside
  the LLM (`scope.json` + window + action classes); no human approval mid-run.
- E4 pass criteria are extended with per-action-class envelope fuzzing (hard gate).
- The architect endorses the model with conditions 1â3 accepted as hard gates.
- Roadmap v3.2's Owner Decision Addendum is normative; this ADR is its record.
