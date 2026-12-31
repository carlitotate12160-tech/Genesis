Genesis Slice Brief v4.4

Slice ID and title | Mode (FIX, IMPLEMENT or REFACTOR) | Status (HOLD, READY FOR OWNER REVIEW or explicit owner GO)
Repository | Workspace and shell | Full BASE SHA | Branch and starting revision
Capability class | Action classes enabled | E2E link moved (n/a for docs-only or refactor-only slices)

1. Outcome

Describe one observable result, what stays unchanged and the scope boundary. Name the end-to-end link this slice moves (authorized scope, proposed action, deterministic gate, bounded execution, observed effect, client proof, scored report) and the run or command that demonstrates it.

2. Preconditions

Cite the governing decision and verified prerequisites. State the class promotion state: fixture-proven with its evidence, or first enablement with its owner decision. State any `apt_profile` or `objectives` delta. Preserve user changes and require a clean start. For a new branch verify absence and create from BASE. For an existing PR verify the branch and reviewed HEAD. Include only the applicable path.

3. Architecture and change map

Trace entrypoint, owning symbol, consumer and result. Name the concrete Rust types, enums, or newtypes that lock invariants at compile time (parsing untrusted input once at the boundary) and cite exact existing `path::symbol` idioms to reuse verbatim. For each writable path state its responsibility, required edit or conditional trigger, and permitted tests. Other paths are read-only. Identify state ownership, affected callers, dependencies and reuse. Apply AGENTS.md section 6 and docs/MODULE_REVIEW.md. Explain why to keep or split. For extraction name the private child, parent wiring and real caller. Move behavior and tests together in a separate refactor commit first.

4. Implementation contract

Specify settled decisions, compatibility, failure behavior and allowed API or dependency changes. Note any dead path or existing code to delete or reuse first, and for non-trivial design choices state the one rejected alternative and why. Leave routine implementation choices to the IDE. Keep the deterministic envelope thin; neither the brief author nor the IDE may silently narrow enabled action classes or block valid LOTL commands or arguments without an owner decision.

5. Acceptance and verification

Give the fixture, entrypoint, expected outcome and relevant failure case, ordering positive capability proof before negative controls. Distinguish existing from proposed tests. Prove the fix, new behavior or refactor equivalence as applicable. Verify production reachability beyond unit tests. For docs or CI validate the actual consumer.

Add only the blocks this slice needs:

- Realness control: the case where fabricated narration or a copied fixture answer passes a weak check, and where the executor artifact check must fail it.
- LOTL / usability regression: valid LOTL commands and ordinary arguments that must remain usable without false refusal, when the slice adds or changes a gate or parser.
- Client proof: artifact, byte length, timestamp and time source, SHA-256, manifest, redaction or preview rule, reproduction steps derived from the audit record, and the client-visible path outside the repository.
- Constraint compliance: egress bytes, native binary count, writes, wall-clock and heat, when the slice claims APT-pattern behavior.

Reference verified gate scripts by path and invocation. Include only missing slice-specific commands, inputs and pass criteria. Preserve mandatory local and CI checks. Use targeted tests during iteration. For PR delivery verify ancestry from the approved start and bind final results to the clean candidate SHA and tree. Recheck after gates.

6. Stop conditions and live authorization

List concrete blockers for authorization, secrets, baseline drift, scope (`STOP-SCOPE`, including unapproved action-class narrowing) or prerequisites. Tests stay non-destructive and fixture-bound; a live run is never a test. Preserve private data. Fix routine in-scope failures and retest.

A live slice is HOLD unless all six are present: the owner authorization window; the target set by engagement identifier only; the enabled action classes; the non-destructive limits and blast-radius contract; the kill-switch test; the cleanup inventory with verified removal. Every out-of-scope attempt is refused and audited.

7. Delivery

Review the full diff and isolate the new delta. Check wiring, unused code, duplication and scope. Report changed paths, placement rationale, deviations, findings and sanitized evidence. Reference proof artifacts by hash; never paste raw client data or secrets. Mark unverified results explicitly. Stop at the authorized boundary. For PR delivery stop after opening or updating the PR. The owner merges.
