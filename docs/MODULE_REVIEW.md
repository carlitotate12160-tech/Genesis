# Module review — Genesis

Detail behind AGENTS.md §6. Client-agnostic: read this when a change
touches module boundaries, not every session.

Core principle: organize code around cohesive responsibilities, information
hiding, and independent reasons to change. File size is an advisory review
signal only: never a CI limit, never a mandatory extraction threshold, and
never proof of a God Object.

Metric: "production lines" means non-blank, non-comment lines of one file
outside its #[cfg(test)] module(s). Use it only as a review signal.

Placement before code. Before changing a production module:
- State its responsibility in one sentence.
- Check whether the requested behavior belongs to that responsibility.
- Identify the callers, owned state, and dependencies affected.
- Decide where the new behavior lives BEFORE writing it. Slice briefs carry
  a mandatory "code placement" field for this; ad-hoc changes state it as
  the first bullet of the PR description.

Review signals (engineering judgment; no automatic action, no waiver
mechanics). Review a touched module more carefully when:
- it approaches or exceeds roughly 500 production lines, or grew
  substantially in this PR;
- it contains responsibilities with independent reasons to change;
- unrelated behaviors require unrelated dependencies or state;
- tests repeatedly construct unrelated collaborators;
- understanding a local change requires reading unrelated subsystems;
- a split would NOT increase coupling, obscure shared invariants, or force
  widening the visibility of many private items.
When signals fire, the PR description must contain a placement note: either
the behavior-preserving extraction done in the SAME PR (as its own
"refactor:" commit, before the feature commit) or the concrete engineering
reason the module stays whole. Unrecorded deferral ("we'll do it later")
is treated as scope drift in review.

Rust module conventions:
- Start with a single file per cohesive domain: src/<domain>.rs.
- When independent responsibilities emerge, grow into src/<domain>.rs plus
  private child modules src/<domain>/<aspect>.rs (edition-2018 style;
  mod.rs is optional, never a mandatory facade). Keep public paths stable
  by re-exporting from the parent (e.g. genesis::connect::*).
- Use the narrowest necessary visibility; dependencies stay directional.

New-module admission (anti helper-sprawl): a new module must
(a) have a domain-specific name (never utils.rs, common.rs, helpers.rs or
any other catch-all), (b) have at least one real caller in the same PR,
(c) move its tests with it, and (d) keep dependencies directional (no import
cycles). Never create a generic manager/helper module "just in case",
pass-through wrappers, speculative traits, or shared mutable context
objects to conceal coupling. Every PR description states the one-sentence
responsibility of each touched module, so the review is mechanical.

When NOT to split (anti over-extraction): do not extract when the only
reason is line count; when the pieces share one invariant that is hard to
understand separately; when separation needs many new parameters or widened
visibility; when the new module would only forward calls; when the two
halves would depend on each other; when the abstraction serves a
hypothetical future need. A cohesive 700-line file can be healthier than
seven coupled 100-line files. Watch for the God Object changing shape: god
struct, god context, trait explosion, helper sprawl, facade bloat. Review
state ownership and dependency direction, not just file count.

Tests: keep unit tests next to the behavior they verify. Move a large
#[cfg(test)] block into a private tests.rs child module only when it hurts
navigation; do not mass-retrofit old files inside feature PRs.

Extraction procedure (behavior-preserving, same PR when triggered):
- move behavior and its relevant tests together as a pure move (no
  rewrites) so git blame survives;
- keep internals private and dependencies directional;
- preserve public APIs and observable behavior;
- verify the original module has fewer responsibilities and callers no longer
  need the extracted details; run the required checks;
- report the boundary moved and the evidence for preserved behavior.
If extraction requires changing domain ownership, safety policy, public
contracts, or unrelated subsystems, report the conflict before expanding
scope.

ADR hygiene: an ADR stays PROPOSED only until its implementing PR is merged
with green CI; flip it to ACCEPTED in the same PR or in a small docs PR
immediately after merge (see docs/adr/README.md). A stale PROPOSED on a
merged, green slice is review drift.

Decisions are recorded once (ADR ACCEPTED, owner decisions) and are not
re-litigated without new evidence.
