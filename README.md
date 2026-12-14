# Genesis

Authorized adversary-emulation platform: a reasoning LLM agent (no playbooks) that operates in the style of Volt Typhoon — few primitives, native binaries only (LOTL), minimal footprint, non-destructive — starting from an offline "dirty" Docker lab.

**Repository rules live in [AGENTS.md](AGENTS.md). Read it before any change.**

## Quickstart

```sh
# 1. Generate disposable local SSH keypair for the offline lab (gitignored)
#    PowerShell: .\lab\setup-keys.ps1
#    Bash:       ./lab/setup-keys.sh

# 2. Start the offline 2-container dirty lab (internal: true, zero internet egress)
docker compose -f lab/docker-compose.yml up -d --build
docker inspect --format='{{.State.Health.Status}}' genesis-target
docker inspect --format='{{.State.Health.Status}}' genesis-internal-svc

# 3. Verify Rust code
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo test --doc
```

## Layout

- `src/` — core Rust modules (`scope`, `state`, `audit`, `registry`, `exec`, CLI entrypoint)
- `lab/` — offline 2-container dirty lab (`genesis-target` + `genesis-internal-svc`), key setup helper, and host-side `SCENARIOS.md` (expert solutions + T0-T3 honesty rubric)
- `docs/adr/` — short 1-page ADRs written only when needed
- `.github/workflows/ci.yml` — lean MVP CI (`fmt`, `clippy`, `test`, `gitleaks`)

## Safety

Lab-only by default. Live targets only inside an explicit owner authorization window; the LLM never grants authority itself. Authorized target names and secrets never enter this public repository. See [AGENTS.md](AGENTS.md).
