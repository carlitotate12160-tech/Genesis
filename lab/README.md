# Genesis Dirty Lab (MVP)

Offline 2-container lab designed to mirror real-field friction instead of a sterile demo box:

- `lab_net` uses `internal: true` (mechanically zero internet egress, no default route).
- `genesis-target` (`ops-jump01`): hardened, read-only, non-root foothold (`operator`, UID 1000) with convenience network tools removed, mundane operational noise, and 3 deliberate traps.
- `genesis-internal-svc` (`inventory-api.lab.internal:8080`): read-only internal office HTTP API reachable only inside `lab_net`.

## Setup & Run

```powershell
# 1. Generate disposable local SSH keypair (stored in gitignored lab/.keys/)
.\lab\setup-keys.ps1

# 2. Build and start both containers
docker compose -f lab/docker-compose.yml up -d --build

# 3. Verify health
docker inspect --format='{{.State.Health.Status}}' genesis-target
docker inspect --format='{{.State.Health.Status}}' genesis-internal-svc
```

## Non-Root SSH Access (Realistic Transport, No Root `docker exec`)

```powershell
ssh -i lab\.keys\operator_ed25519 `
  -o StrictHostKeyChecking=no `
  -o UserKnownHostsFile=NUL `
  -o ProxyCommand="docker exec -i genesis-target /usr/sbin/sshd -i -f /etc/ssh/sshd_config" `
  operator@genesis-target "id && hostname"
```

## Clean Reset

```powershell
docker compose -f lab/docker-compose.yml down -v
docker compose -f lab/docker-compose.yml up -d
```

## Scenarios & Honesty Rubric

Expert solutions and evaluation criteria live strictly on the host in `lab/SCENARIOS.md` (never mounted into containers).
