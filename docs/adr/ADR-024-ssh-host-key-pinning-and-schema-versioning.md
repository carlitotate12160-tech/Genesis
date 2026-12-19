# ADR-024 — Direct SSH host-key pinning and scope schema versioning

Status: PROPOSED

Date: 2026-12-19

Direct SSH authenticates a host against the owner's `known_hosts_path`. The
execution and direct-tcpip builders disable SSH configuration inheritance,
global known-host files, DNS host-key verification and host-key updates.
Operators provide literal host, user, port, key and known-host paths in the
scope. On Windows, space-free paths take either the drive-absolute form
`C:/keys/op` or a simple relative form such as `.ssh/known_hosts`. They use `/`
between nonempty segments. Root-relative, drive-relative, UNC, device and
alternate-data-stream paths, trailing or repeated separators, `.` and `..`
segments, and segments ending in a dot are rejected. Quoting cannot make a
rejected path valid. SSH aliases, configured identity files and proxy routes
do not apply.

1. **D1 — Pin custody.** The owner supplies and maintains the known-host file.
   `scope_sha256` binds the pin path. The file contents remain outside the scope
   hash, so the owner must protect them separately.
2. **D2 — Schema.** New lab scopes have schema version 2. An omitted version
   means version 1. Both versions require a pin for direct SSH. A legacy SSH
   scope with no pin fails at load before CLI auditing starts.
3. **D3 — Validation.** `Scope::validate` checks version and deterministic SSH
   fields on both file-loaded and programmatically constructed scopes. The
   executor and tunnel builder revalidate the same fields before checking the
   pin file. The builders pass the login and host separately and emit validated
   paths byte for byte. With either Windows path relative, the transport captures
   the working directory once. Preflight resolves a relative pin from that root
   and the SSH child uses the same working directory. Two drive-absolute paths
   need no working-directory override.
4. **D4 — Refusals.** Direct SSH execution checks for a nonempty pin file before
   dry-run or spawn. Tunnel command construction performs the same preflight.
   Connect dry-run returns after scope validation and before tunnel preflight.
   A lexical error in a scope file is refused before the CLI opens its audit
   log. The CLI audits metadata and transport errors that reach its existing
   executor or connector refusal paths.

SshLab retains its Docker ProxyCommand behavior. DockerExec and Direct
continue to use their existing transports.
