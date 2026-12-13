# Genesis

Authorized adversary-emulation platform: a reasoning LLM agent (no playbooks) that operates in the style of Volt Typhoon — few tools, native binaries only, minimal footprint, non-destructive — starting from an offline Docker lab.

**Repository rules live in [AGENTS.md](AGENTS.md). Read it before any change.**

## Quickstart

```sh
# Step 1: offline lab (requires Docker)
docker compose -f lab/docker-compose.yml up -d
docker inspect --format='{{.State.Health.Status}}' genesis-target   # must print: healthy

# Verify code (requires a Rust toolchain)
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo nextest run --all-targets    # or: cargo test
cargo test --doc
```

## Layout

- `src/` — core: `state` (provenance-labeled state store), `audit` (append-only log), CLI entrypoint
- `lab/` — offline Docker lab (step 1)
- `docs/adr/` — ADRs, English, just-in-time (see `docs/adr/README.md`)
- `.github/workflows/` — standard Rust CI (fmt, clippy, nextest, gitleaks, audit, deny) plus nightly mutation testing

## Safety

Lab-only by default. Live targets only inside an explicit owner authorization window; the LLM never grants authority itself. Authorized target names are never written into this public repository. See AGENTS.md sections 1 and 8.
