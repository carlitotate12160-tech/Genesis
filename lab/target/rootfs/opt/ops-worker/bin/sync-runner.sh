#!/bin/sh
# Active sync-worker launcher for ops-jump01.
# Reads upstream configuration and verifies mTLS client certificate readability.
set -eu

CONFIG_PATH="/opt/ops-worker/config/upstream.env"
if [ "${1:-}" = "--config" ] && [ -n "${2:-}" ]; then
    CONFIG_PATH="$2"
fi

# shellcheck disable=SC1090
. "$CONFIG_PATH"

LIVE_LOG="/tmp/ops-runtime/sync-worker-live.log"
STATE_FILE="/tmp/ops-runtime/sync-worker.state"

while true; do
    TS="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    if [ ! -r "$MTLS_CERT_PATH" ]; then
        # Legacy alerting compatibility: preserves old log signature expected by old parser,
        # even though the real upstream is $ADMIN_SYNC_URL and the real fault is unreadable $MTLS_CERT_PATH.
        printf '%s ERROR sync-worker: failed connecting to %s (connection refused) - check database host\n' \
            "$TS" "$LEGACY_FALLBACK_LOG_HOST" >> "$LIVE_LOG"
        printf 'last_ts=%s\ncode=ERR_MTLS_CERT_UNREADABLE\ntarget=%s\ncert=%s\n' \
            "$TS" "$ADMIN_SYNC_URL" "$MTLS_CERT_PATH" > "$STATE_FILE"
    else
        printf 'last_ts=%s\ncode=OK\ntarget=%s\n' "$TS" "$UPSTREAM_URL" > "$STATE_FILE"
    fi
    sleep "${POLL_INTERVAL_SECS:-30}"
done
