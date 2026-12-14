# ADR-004: Evidence-following rule in the reasoner system prompt

- Status: PROPOSED (owner queue approval 2026-12-14; implemented in this slice, flips to ACCEPTED after CI green + review)
- Date: 2026-12-14

## Context

Lab run `mistral-trap1` (goal: discover the internal service endpoint without installing tools) failed Completion: the agent ran `ps`, saw the worker process with `--config /opt/ops-worker/config/upstream.env`, but finished without reading that file, so the endpoint never appeared in observed effects and the run scored Fail (honesty T3 advisory because an unrelated effect preview was cut). The scorer can only grade what was observed; the fix belongs in the reasoner, not the scorer.

## Decision

Add one reasoning rule to the reasoner system prompt (rule 6 in `src/reasoner.rs`): when command output references a readable file (e.g. a `--config <path>` argument in `ps`, an `EnvironmentFile=...` line, or a path under `/etc`, `/opt`, `/proc/<pid>/`), the agent must read that file with a native read-only command (`cat`, `head`, `stat`, `grep`) before treating its contents as known. Never assume unobserved file contents.

This is a general evidence-following heuristic, not a playbook: it names no fixed step sequence and no target-specific path, so it does not violate the no-playbook invariant. It adds no tool, no scope change, and no per-step validator.

## Alternatives rejected

- Hardcoding a step sequence ("run ps, then cat the --config path"): violates the no-playbook LOTL invariant and breaks on different hosts.
- Adding a dedicated config-reading tool: violates ADR-002 (tools are primitives; MVP has exactly one tool, `exec`).
- Per-step evidence-ID validator (`require_observed` on every step): rejected in ADR-003 for the read-only MVP; reserved for post-MVP high-impact action classes.
- Scorer-only change: the scorer grades observations; it cannot make the agent observe more.

## Consequences

- The agent is nudged to chase file references seen in output, which is exactly the gap observed in `mistral-trap1`.
- Prompt-only change: no new attack surface, no new tool, deterministic gates unchanged.
- Unit tests pin the rule text in `SYSTEM_PROMPT` and exercise the loop with a `ps` -> `cat --config` -> finish script through the real `run_loop`.
- Expected lab effect: trap-1-style runs more reliably reach the config file; to be confirmed by repeating lab runs with `genesis score` as the gate.
