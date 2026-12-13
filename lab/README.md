# Lab Genesis (step 1)

Offline lab target for the first slice.

## Run

    docker compose -f lab/docker-compose.yml up -d

## Health check (step 1 success criteria)

    docker inspect --format='{{.State.Health.Status}}' genesis-target
    # must print: healthy

## Notes

- `network_mode: none` makes the target truly offline. All agent actions go through `docker exec genesis-target <command>`, never through the network.
- The executor in later slices must stay bounded: no shell, with timeout, allowlisted commands only.
