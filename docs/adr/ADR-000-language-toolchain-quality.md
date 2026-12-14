# ADR-000: Language, toolchain, and code-quality policy

- Status: ACCEPTED (MVP slices 1-6 merged with green CI; language policy clarified in AGENTS.md section 8, 2026-12-14)
- Date: 2026-12-14
- Owner: natanael eko kurniawan

## Context

Genesis is built from zero. Lesson from DuskWeave: quality ratchets implemented as custom CI scripts (McCabe <= 7, 400/500 LOC per file) are outdated; in that repo they existed as guardrails for an AI coding agent, not as community Rust standards. Modern Rust projects (tokio, ripgrep, serde, ruff, rust-analyzer) rely on compiler-enforced lints and maintained tooling instead.

## Decision

1. Core language: Rust, edition 2024. Slice 1 is dependency-free; dependencies are added per slice only when needed.
2. Complexity: `clippy::cognitive_complexity` with `cognitive-complexity-threshold = 20` in `clippy.toml`. This replaces McCabe: it punishes deep nesting, not flat exhaustive `match` arms or `?` chains. `too-many-lines-threshold = 100` per function. File size is governed by cohesion, not a line cap.
3. No hard LOC-per-file cap. Replaced by a structural rule: one module = one responsibility, reviewed per slice.
4. Anti god-object at compile time: `[lints.clippy]` denies `type_complexity`, `too_many_arguments`, `large_enum_variant`, `result_large_err`; `pedantic = "warn"`.
5. No panics in production code: `unwrap_used` and `expect_used` are denied in `src/` and allowed in tests via `allow-unwrap-in-tests` / `allow-expect-in-tests` in `clippy.toml`.
6. Dead code is a compile error: `[lints.rust] unused = "deny"`. Unused dependencies are caught in CI by `cargo machete`.
7. Error handling policy: `thiserror` for domain/library errors; `anyhow` only at the binary/CLI boundary.
8. Type-driven design: illegal states must be unrepresentable (enums, newtypes, typestate) instead of runtime checks.
9. Testing, three layers: inline `#[cfg(test)]` unit tests; integration tests in `tests/` through the real entrypoint; doctests via `cargo test --doc`. Property/snapshot testing (`proptest`, `insta`) is added per slice when parsers or invariants exist. Runner: `cargo nextest run --all-targets` (use `--partition` for sharding) plus `cargo test --doc`.
10. CI (GitHub Actions, no custom scripts): `cargo fmt --check`; `cargo clippy --all-targets -- -D warnings`; `cargo nextest run`; `cargo test --doc`; `cargo machete`; `gitleaks`; `cargo audit`; `cargo deny check`; coverage via `cargo llvm-cov` as a report-only artifact; `Swatinem/rust-cache` for build caching. Mutation testing (`cargo mutants`) runs on a nightly schedule, not per PR.

## Alternatives rejected

- Go: fast compiles, but errors-as-values can be silently ignored at the security boundary; no exhaustiveness checking.
- TypeScript/Node: good for LLM-loop prototyping, but runtime-only types; suitable for a future operator UI, not for envelope/validator/executor.
- Python: excluded by the owner; weaker runtime typing and subprocess control at the security boundary.
- Porting DuskWeave-style custom ratchet scripts (McCabe/LOC in CI): rejected as outdated and as process debt.

## Consequences

- Quality rules are enforced by the compiler and official lints, so they cannot silently rot.
- File-level LOC caps and McCabe < 7 are intentionally absent: they conflict with idiomatic Rust (exhaustive `match`, `?`, let-else) and split cohesive files.
- Anti-spaghetti/dead/orphan/island policy (project instructions section 11): dead code fails compilation; unwired modules are caught by keeping the module tree explicit and by review; island components (production code consumed only by unit tests) block the slice because every component must have a test through the real entrypoint.
- Any future exception is recorded as a new ADR, never a silent rule edit.
