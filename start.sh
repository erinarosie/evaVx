#!/usr/bin/env bash
set -Eeuo pipefail

# Load private application configuration in the server process.
EVAVX_ENV_FILE="${EVAVX_ENV_FILE:-$HOME/.config/evavx/.env}"
export EVAVX_ENV_FILE

# Load the persistent admin password.
PASSWORD_FILE="$HOME/.config/evavx/admin_password"

if [[ -z "${EVAVX_ADMIN_PASSWORD:-}" ]]; then
    if [[ ! -s "$PASSWORD_FILE" ]]; then
        echo "ERROR: Admin password file is missing: $PASSWORD_FILE"
        exit 1
    fi
    EVAVX_ADMIN_PASSWORD="$(< "$PASSWORD_FILE")"
fi

if [[ "${#EVAVX_ADMIN_PASSWORD}" -lt 14 ]]; then
    echo "ERROR: Admin password must be at least 14 characters."
    exit 1
fi

export EVAVX_ADMIN_PASSWORD

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

BIN="$ROOT/target/release"
DATA="$ROOT/data/unified"

EVENTS="$DATA/events.jsonl"
ALERTS="$DATA/alerts.jsonl"
TIMELINE="$DATA/timeline.json"
GRAPH="$DATA/process_graph.json"
WATCH_LOG="$DATA/watcher.log"
TUNNEL_LOG="$DATA/cloudflared.log"
IOCS="$ROOT/data/intel/iocs.json"
AUTH_DB="$ROOT/data/auth/users.db"
API_DB="$DATA/events.db"
INTERVAL="${EVAVX_INTERVAL:-3}"

for binary in evavx-server evavx-watch; do
    if [[ ! -x "$BIN/$binary" ]]; then
        echo "ERROR: $binary is missing. Run ./scripts/install.sh first."
        exit 1
    fi
done

for file in "$ROOT/config/vxrules.json" "$ROOT/config/fim_paths.json" "$IOCS"; do
    if [[ ! -f "$file" ]]; then
        echo "ERROR: Required file is missing: $file"
        exit 1
    fi
done

mkdir -p "$DATA" "$(dirname "$AUTH_DB")"
: "${EVAVX_AUTH_DB:=$AUTH_DB}"
export EVAVX_AUTH_DB

touch "$EVENTS" "$ALERTS"
[[ -f "$TIMELINE" ]] || printf '[]\n' > "$TIMELINE"
[[ -f "$GRAPH" ]] || printf '{}\n' > "$GRAPH"

WATCH_PID=""
TUNNEL_PID=""
SERVER_PID=""

cleanup() {
    echo
    echo "Stopping evaVx..."

    for pid in "$SERVER_PID" "$TUNNEL_PID" "$WATCH_PID"; do
        if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
            kill "$pid" 2>/dev/null || true
        fi
    done

    for pid in "$SERVER_PID" "$TUNNEL_PID" "$WATCH_PID"; do
        if [[ -n "$pid" ]]; then
            wait "$pid" 2>/dev/null || true
        fi
    done

    echo "evaVx processes stopped."
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

echo "================================"
echo " Starting evaVx"
echo "================================"

echo "[1/3] Starting Linux endpoint monitoring..."

"$BIN/evavx-watch" \
    "$EVENTS" \
    "$ALERTS" \
    "$ROOT/config/vxrules.json" \
    "$INTERVAL" \
    "$TIMELINE" \
    "$GRAPH" >> "$WATCH_LOG" 2>&1 &

WATCH_PID=$!
sleep 2

if ! kill -0 "$WATCH_PID" 2>/dev/null; then
    echo "ERROR: Endpoint watcher failed to start."
    tail -n 40 "$WATCH_LOG" || true
    exit 1
fi

echo "[2/3] Starting Cloudflare Quick Tunnel..."

CLOUDFLARED_BIN=""

if [[ "${EVAVX_ENABLE_CLOUDFLARE_TUNNEL:-false}" == "true" ]]; then
    if command -v cloudflared >/dev/null 2>&1; then
        CLOUDFLARED_BIN="$(command -v cloudflared)"
    elif [[ -x "$HOME/.local/bin/cloudflared" ]]; then
        CLOUDFLARED_BIN="$HOME/.local/bin/cloudflared"
    fi
else
    echo "Cloudflare tunnel disabled (default)."
fi

PUBLIC_URL=""

if [[ -n "$CLOUDFLARED_BIN" ]]; then
    : > "$TUNNEL_LOG"

    "$CLOUDFLARED_BIN" tunnel \
        --url http://127.0.0.1:8080 \
        --no-autoupdate > "$TUNNEL_LOG" 2>&1 &

    TUNNEL_PID=$!

    for attempt in {1..45}; do
        PUBLIC_URL="$(
            grep -oE 'https://[-a-zA-Z0-9]+\.trycloudflare\.com' \
                "$TUNNEL_LOG" 2>/dev/null | head -n 1 || true
        )"

        if [[ -n "$PUBLIC_URL" ]]; then
            break
        fi

        if ! kill -0 "$TUNNEL_PID" 2>/dev/null; then
            break
        fi

        sleep 1
    done
else
    echo "WARNING: cloudflared is not installed or not executable."
fi

if [[ -n "$PUBLIC_URL" ]]; then
    export EVAVX_PUBLIC_BASE_URL="$PUBLIC_URL"
    echo "Public URL: $PUBLIC_URL"
else
    echo "WARNING: Cloudflare tunnel unavailable."
    echo "Local dashboard will still be started."
    echo "Public verification and password-reset emails are disabled."
    export EVAVX_PUBLIC_BASE_URL="http://127.0.0.1:8080"

    if [[ -n "$TUNNEL_PID" ]] && kill -0 "$TUNNEL_PID" 2>/dev/null; then
        kill "$TUNNEL_PID" 2>/dev/null || true
        wait "$TUNNEL_PID" 2>/dev/null || true
    fi
    TUNNEL_PID=""
fi

echo "[3/3] Starting API server..."
echo
echo "Local dashboard: http://127.0.0.1:8080"

if [[ -n "$PUBLIC_URL" ]]; then
    echo "Public dashboard: $PUBLIC_URL"
fi

echo "Watcher log:      $WATCH_LOG"
echo "Tunnel log:       $TUNNEL_LOG"
echo "Press Ctrl+C to stop evaVx and its background processes."
echo

"$BIN/evavx-server" \
    "$EVENTS" \
    "$ALERTS" \
    "$TIMELINE" \
    "$IOCS" \
    "$API_DB" &

SERVER_PID=$!
sleep 2

if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    echo "ERROR: API server failed to start."
    wait "$SERVER_PID" || true
    exit 1
fi

wait "$SERVER_PID"
