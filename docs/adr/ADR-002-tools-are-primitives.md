# ADR-002: Tools are primitives, not playbooks

- Status: PROPOSED (becomes ACCEPTED when slice 3 passes review)
- Date: 2026-12-14

## Context

Scanner-style tools (nmap, nuclei, and similar) embed their own procedures; registering them would move the playbook inside the tool and reduce the LLM to a button-presser. Volt Typhoon's operating style is living-off-the-land: the target OS already provides the tools, so the platform needs few primitives and a strong reasoner.

## Decision

- The registry contains only primitives with one clear, bounded, observable effect. Slice 3 registers exactly one: `lab_exec` — a bounded native command execution inside the lab container via `docker exec`, no shell, hard timeout, command vocabulary taken from the scope allowlist.
- The command vocabulary (allowlist) lives in `scope.json` and grows only by owner decision based on lab evidence, never by the LLM.
- A new tool is added only when a lab run demonstrates that a hypothesis cannot be tested with the existing primitives.

## Consequences

- The agent reasons about which primitive to use in the current situation; there is no fixed step list anywhere in the system.
- Tool count stays small; what grows is the allowlisted native vocabulary, under deterministic control.
