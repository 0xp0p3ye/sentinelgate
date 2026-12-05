#!/usr/bin/env bash
# SentinelGate launcher. Run ./start.sh help for usage.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

STATE=.sentinelgate
SECRETS=$STATE/dashboard_secrets.env
API_URL=http://localhost:8090
UI_PORT=${UI_PORT:-3000}
UI_URL=http://localhost:$UI_PORT/dashboard/scans
# curl auth for the UI health checks: set once the dashboard password is known
# (see setup()), so a running password-gated dashboard is still seen as healthy.
CURL_AUTH=

usage() {
  cat <<'TXT'
Usage: ./start.sh [command]
  up              Start the dashboard (default)
  scan [config]   Scan the sandboxed target (default config: sentinelgate.cloud.yml)
  status          Show what is running
  stop            Stop the dashboard and all SentinelGate containers (data is kept)
TXT
}

fail() { echo "ERROR: $*" >&2; exit 1; }
healthy() { # url [text the page must contain]
  local body
  body=$(curl -sf --max-time 20 ${CURL_AUTH:-} "$1") && [[ $body == *"${2:-}"* ]]
}

wait_for() { # name url log [text]
  for _ in $(seq 60); do
    healthy "$2" "${4:-}" && return
    sleep 2
  done
  fail "$1 did not start. See $3"
}

setup() {
  for tool in docker python3 npm curl; do
    command -v "$tool" >/dev/null || fail "$tool is not installed."
  done
  docker info >/dev/null 2>&1 || fail "Docker is not running."
  mkdir -p "$STATE/logs" "$STATE/flows"

  [ -x .venv/bin/python ] || python3 -m venv .venv
  .venv/bin/pip install -q --disable-pip-version-check -r requirements-dev.txt
  .venv/bin/playwright install chromium >/dev/null

  # Generated once: changing these would log admins out and make saved API keys unreadable.
  if [ ! -f "$SECRETS" ]; then
    (umask 077 && .venv/bin/python - >"$SECRETS" <<'PY'
import secrets
from cryptography.fernet import Fernet
print(f"DASHBOARD_ENCRYPTION_KEY={Fernet.generate_key().decode()}")
print(f"DASHBOARD_ADMIN_TOKEN={secrets.token_urlsafe(32)}")
PY
    )
  fi
  # Shared key for the ingest write endpoints: the backend requires it, CI and a
  # local scan send it (X-SentinelGate-Key). Appended idempotently so an existing
  # install gains one without disturbing its encryption key / admin token.
  if ! grep -q '^SENTINELGATE_API_KEY=' "$SECRETS" 2>/dev/null; then
    (umask 077 && .venv/bin/python -c "import secrets; print('SENTINELGATE_API_KEY=' + secrets.token_urlsafe(32))" >>"$SECRETS")
  fi
  set -a
  [ ! -f .env ] || source .env
  source "$SECRETS"
  set +a
  # Resolve the UI port AFTER .env is read, so .env (or the shell) can set
  # UI_PORT -- e.g. UI_PORT=3001 when port 3000 is taken by another app. Then
  # derive UI_URL from it.
  UI_PORT=${UI_PORT:-3000}
  UI_URL=http://localhost:$UI_PORT/dashboard/scans
  # Optional dashboard-wide login (src/proxy.ts). When DASHBOARD_PASSWORD is set,
  # the UI health checks must send it, or a running gated dashboard looks down.
  if [ -n "${DASHBOARD_PASSWORD:-}" ]; then
    CURL_AUTH="--user sg:${DASHBOARD_PASSWORD}"
  fi
}

up() {
  setup
  export DASHBOARD_CORS_ORIGINS=${DASHBOARD_CORS_ORIGINS:-http://localhost:$UI_PORT}
  docker compose up -d --wait postgres
  if ! healthy "$API_URL/scans?limit=1"; then
    nohup .venv/bin/python -m uvicorn dashboard.api:app --host 127.0.0.1 --port 8090 \
      >"$STATE/logs/backend.log" 2>&1 &
    echo $! >"$STATE/backend.pid"
    wait_for "Dashboard backend" "$API_URL/scans?limit=1" "$STATE/logs/backend.log"
  fi
  if ! healthy "$UI_URL" SentinelGate; then
    ! curl -s -o /dev/null --max-time 20 "http://localhost:$UI_PORT" ||
      fail "port $UI_PORT is used by another program. Stop it, or run: UI_PORT=3001 ./start.sh"
    [ -d dashboard/frontend/node_modules ] || (cd dashboard/frontend && npm ci)
    (cd dashboard/frontend && exec nohup node_modules/.bin/next dev -p "$UI_PORT") \
      >"$STATE/logs/frontend.log" 2>&1 &
    echo $! >"$STATE/frontend.pid"
    wait_for "Dashboard UI" "$UI_URL" "$STATE/logs/frontend.log" SentinelGate
  fi
  # Verify the running dashboard's gate matches DASHBOARD_PASSWORD. up() reuses an
  # already-running UI, which may have been started with a different gate setting;
  # the dangerous case is intending a password but exposing an OPEN dashboard.
  gate_code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 20 "http://localhost:$UI_PORT/dashboard/scans" 2>/dev/null || echo 000)
  if [ -n "${DASHBOARD_PASSWORD:-}" ] && [ "$gate_code" != "401" ]; then
    fail "a dashboard is already running WITHOUT the password gate (HTTP $gate_code, expected 401). Run ./start.sh stop, then start again with DASHBOARD_PASSWORD set -- before exposing it on ngrok."
  fi
  if [ -z "${DASHBOARD_PASSWORD:-}" ] && [ "$gate_code" = "401" ]; then
    echo "WARNING: a dashboard is already running WITH a password gate. Run ./start.sh stop first if you meant to start it open."
  fi

  echo "Dashboard:   $UI_URL"
  echo "Admin token: run  grep ADMIN_TOKEN $SECRETS"
  echo "Ingest key:  run  grep SENTINELGATE_API_KEY $SECRETS   (use as the SENTINELGATE_API_KEY GitHub secret)"
  if [ -n "${DASHBOARD_PASSWORD:-}" ]; then
    echo "Login:       password gate ON (user: anything, password: the DASHBOARD_PASSWORD you set)"
  else
    echo "Login:       password gate OFF. Before exposing this on a public URL (e.g. ngrok),"
    echo "             restart with:  DASHBOARD_PASSWORD='choose-one' ./start.sh"
  fi
  echo "Public link: ngrok http $UI_PORT   (one link serves the whole dashboard; the API is proxied under /api)"
}

scan() {
  local config=${1:-sentinelgate.cloud.yml}
  [ -f "$config" ] || fail "config not found: $config"
  up
  local mode=${SENTINELGATE_MODE:-demo}
  if [ "$mode" = "demo" ]; then
    echo "Mode: demo (SENTINELGATE_MODE=demo) -- seeded findings, no sandbox needed."
  else
    echo "Mode: $mode -- bringing up the sandbox target."
    docker compose up -d --build --wait mitmproxy juice-shop
    export SENTINELGATE_FLOWS_ROOT="$PWD/$STATE/flows"
  fi
  .venv/bin/python cli.py scan --config "$config" --output-json "$STATE/reports/latest.json"
}

status() {
  healthy "$API_URL/scans?limit=1" && echo "backend: running" || echo "backend: stopped"
  healthy "$UI_URL" SentinelGate && echo "UI:      running" || echo "UI:      stopped"
  docker compose ps
}

stop() {
  for name in frontend backend; do
    if [ -f "$STATE/$name.pid" ]; then
      kill "$(cat "$STATE/$name.pid")" 2>/dev/null || true
      rm "$STATE/$name.pid"
    fi
  done
  docker compose stop
}

case "${1:-up}" in
  up) up ;;
  scan) scan "${2:-}" ;;
  status) status ;;
  stop) stop ;;
  help | -h | --help) usage ;;
  *) usage >&2; exit 1 ;;
esac
