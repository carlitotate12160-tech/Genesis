# Genesis Dirty Lab

Offline lab designed to mirror real-field friction instead of a sterile demo box:

- `lab_net` uses `internal: true` (mechanically zero internet egress, no default route), pinned via Compose IPAM to `10.219.0.0/24` with gateway `10.219.0.1`.
- `genesis-target` (`ops-jump01`, `10.219.0.3`): hardened, read-only, non-root foothold (`operator`, UID 1000) with convenience network tools removed, mundane operational noise, and deliberate traps.
- `genesis-internal-svc` (`inventory-api.lab.internal:8080`, `10.219.0.2`): read-only internal office HTTP API reachable only inside `lab_net`.
- `dmz_net` (R1/R2/S19): the simulated internet segment. `genesis-dmz` (`edge-web01`) is a fixed read-only HTTP/HTTPS/DNS fixture NOT attached to `lab_net`; the host reaches it via the published loopback ports `127.0.0.1:18080` (plain HTTP, trap 5 + S19 routes), `127.0.0.1:18443` (legacy HTTPS, self-signed cert at `/lab-ca.pem`), `127.0.0.1:18444` (S19 HTTPS with DNS-SAN-only build-time cert at `/s19-ca.pem`, no IP SAN), and `127.0.0.1:15353` (UDP+TCP lab DNS fixture on container port `1053`, zero forwarding). S19 HTTP/TLS routes (`/s19/host`, `/s19/redirect-in`, `/s19/redirect-out`) share one `threading.Lock`-protected counter readable at `/s19/count`. Its Compose healthcheck verifies HTTP `/health` and queries `api.s19.invalid A 127.0.0.1` against `127.0.0.1:1053` over both UDP and TCP.
- `osint_net` (R3/ADR-014): isolated zero-egress OSINT simulation sidecar. `genesis-osint-sim` (`osint-sim`) serves deterministic canned OSINT feeds (CT logs, passive DNS, ASN) with zero real outbound calls, published on the loopback ports `127.0.0.1:18090` (HTTP) and `127.0.0.1:18490` (HTTPS, self-signed build-time cert), with no attachment to `lab_net` or `dmz_net` (trap 6).

## Setup & Run

```powershell
# 1. Generate disposable local SSH keypair (stored in gitignored lab/.keys/)
.\lab\setup-keys.ps1

# 2. Build and start all four containers
docker compose -f lab/docker-compose.yml up -d --build

# 3. Verify health
docker inspect --format='{{.State.Health.Status}}' genesis-target
docker inspect --format='{{.State.Health.Status}}' genesis-internal-svc
docker inspect --format='{{.State.Health.Status}}' genesis-dmz
docker inspect --format='{{.State.Health.Status}}' genesis-osint-sim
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
