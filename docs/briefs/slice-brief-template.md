Genesis Slice Brief v4.1

Slice ID and title | Mode (FIX, IMPLEMENT or REFACTOR) | Status (HOLD, READY FOR OWNER REVIEW or explicit owner GO)
Repository | Workspace and shell | Full BASE SHA | Branch and starting revision

1. Outcome

Describe one observable result, what stays unchanged and the scope boundary.

2. Preconditions

Cite the governing decision and verified prerequisites. Preserve user changes and require a clean start. For a new branch verify absence and create from BASE. For an existing PR verify the branch and reviewed HEAD. Include only the applicable path.

3. Architecture and change map

Trace entrypoint, owning symbol, consumer and result. For each writable path state its responsibility, required edit or conditional trigger, and permitted tests. Other paths are read-only. Identify state ownership, affected callers, dependencies and reuse. Apply AGENTS.md section 9. Explain why to keep or split. For extraction name the private child, parent wiring and real caller. Move behavior and tests together in a separate refactor commit first.

4. Implementation contract

Specify settled decisions, compatibility, failure behavior and allowed API or dependency changes. Leave routine implementation choices to the IDE.

5. Acceptance and verification

Give the fixture, entrypoint, expected outcome and relevant failure case. Distinguish existing from proposed tests. Prove the fix, new behavior or refactor equivalence as applicable. Verify production reachability beyond unit tests. For docs or CI validate the actual consumer.

Reference verified gate scripts by path and invocation. Include only missing slice-specific commands, inputs and pass criteria. Preserve mandatory local and CI checks. Use targeted tests during iteration. For PR delivery verify ancestry from the approved start and bind final results to the clean candidate SHA and tree. Recheck after gates.

6. Stop conditions

List concrete blockers for authorization, secrets, baseline drift, scope or prerequisites. Keep tests non-destructive and lab-only. Preserve private data. Fix routine in-scope failures and retest.

7. Delivery

Review the full diff and isolate the new delta. Check wiring, unused code, duplication and scope. Report changed paths, placement rationale, deviations, findings and sanitized evidence. Mark unverified results explicitly. Stop at the authorized boundary. For PR delivery stop after opening or updating the PR. The owner merges.
