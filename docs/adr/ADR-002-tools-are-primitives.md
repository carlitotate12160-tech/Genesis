# ADR-002: Tools are primitives, not playbooks

- Status: ACCEPTED (implemented in slices 3-4, CI green; owner review 2026-12-14)
- Date: 2026-12-14

## Context

Scanner-style tools (nmap, nuclei, and similar) embed their own procedures; registering them would move the playbook inside the tool and reduce the LLM to a button-presser. Volt Typhoon's operating style is living-off-the-land: the target OS already provides the tools, so the platform needs few primitives and a strong reasoner.

## Decision

- The registry contains only primitives with one clear, bounded, observable effect. The MVP registers exactly one: `exec` — a bounded native command execution on the scoped target over the scope-bound transport, with safe POSIX single-quoting, hard per-command timeout, and deterministic output truncation.
- The primary transport is non-root SSH into the offline lab container (`TransportConfig::SshLab`, `sshd -i` behind a `docker exec` ProxyCommand, unprivileged user), so lab friction mirrors real-field friction. Plain SSH (`TransportConfig::Ssh`) is for authorized non-lab hosts in post-MVP owner windows; direct `docker exec` (`TransportConfig::DockerExec`, no shell) is kept only for isolated tests.
- The command boundary lives in `scope.json`: the built-in non-destructive blocklist (destructive, mutating, privilege-escalation, package-install, and shell/interpreter binaries) plus owner-defined `blocked_commands`, or a strict `allowed_commands` allowlist when `command_policy` is `allowlist`. It grows only by owner decision based on lab evidence, never by the LLM.
- A new tool is added only when a lab run demonstrates that a hypothesis cannot be tested with the existing primitives.

## Consequences

- The agent reasons about which primitive to use in the current situation; there is no fixed step list anywhere in the system.
- Tool count stays small; what grows is the policy-controlled native vocabulary, under deterministic control.
