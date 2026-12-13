# ADR-001: Reasoning never grants authorization

- Status: PROPOSED (becomes ACCEPTED when slice 3 passes review)
- Date: 2026-12-14

## Context

The reasoner (LLM) proposes actions; it must never be able to authorize them. Otherwise a hallucinating or prompt-injected agent could talk itself into out-of-scope or destructive actions — the "lying agent" failure mode.

## Decision

- Authorization lives only in the deterministic `Scope` (`scope.json` written at run init): mode, targets, allowed command vocabulary, timeout, dry-run flag.
- The executor target is bound from the scope at run init; no caller (CLI or LLM) can supply a different target.
- Every proposed action is checked against the scope before execution; refusals are recorded in the append-only audit log.
- The reasoner can only call tools present in the `Registry`; unregistered tools are uncallable by construction.

## Consequences

- Prompt injection cannot widen scope; the worst case is a refused proposal, which is audited.
- Scope changes require the owner to edit `scope.json` outside the agent loop.
- The reasoner's freedom is real but bounded: it chooses among registered tools and allowlisted commands per situation, with no fixed step list.
