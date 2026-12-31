## Slice / brief

- Slice ID:
- Brief (path or link):
- BASE SHA:

## Code placement

| Module touched | One-sentence responsibility | Why this behavior belongs here |
|---|---|---|
|  |  |  |

- Existing pattern reused (`path::symbol`):
- Net LOC (`+X / -Y`) and justification for any new file/abstraction (or `none`):

Placement note (required when a touched module is ~500+ production lines,
grew substantially, or mixes responsibilities — see docs/MODULE_REVIEW.md):
extraction done in this PR as its own `refactor:` commit, or the concrete
reason the module stays whole.

## Gates

- [ ] `cargo fmt --check`
- [ ] `cargo clippy --all-targets --locked -- -D warnings`
- [ ] `cargo test --all-targets --locked` and `cargo test --doc --locked`
- [ ] Lab job green, or not applicable because:
- [ ] `scripts/refgate.ps1` receipt (HEAD-final):

## Closeout rider

- [ ] HANDOFF rider commit is the last commit (state, queue, decisions,
      limitations; no SHA/CI ledger)
- [ ] ADR status flips included (PROPOSED only if listed in HANDOFF §3)
- [ ] Completed tracked brief retired, or none was tracked
- [ ] Comments explain why (not what); any recurring review fix promoted to
      type/test/CI (or logged as batched follow-up)
- [ ] No live target names, secrets, or credential-bearing URLs anywhere
