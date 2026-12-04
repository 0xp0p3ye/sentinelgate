#!/usr/bin/env bash
# SentinelGate launcher. Run ./start.sh help for usage.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

STATE=.sentinelgate
SECRETS=$STATE/dashboard_secrets.env
API_URL=http://localhost:8090
UI_URL=http://localhost:3000/dashboard/scans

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
healthy() { curl -sf -o /dev/null --max-time 20 "$1"; }

wait_for() { # name url log
  for _ in $(seq 60); do
    healthy "$2" && return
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
  set -a
  [ ! -f .env ] || source .env
  source "$SECRETS"
  set +a
}

up() {
  setup
  docker compose up -d --wait postgres
  if ! healthy "$API_URL/scans?limit=1"; then
    nohup .venv/bin/python -m uvicorn dashboard.api:app --host 127.0.0.1 --port 8090 \
      >"$STATE/logs/backend.log" 2>&1 &
    echo $! >"$STATE/backend.pid"
    wait_for "Dashboard backend" "$API_URL/scans?limit=1" "$STATE/logs/backend.log"
  fi
  if ! healthy "$UI_URL"; then
    [ -d dashboard/frontend/node_modules ] || (cd dashboard/frontend && npm ci)
    (cd dashboard/frontend && exec nohup node_modules/.bin/next dev -p 3000) \
      >"$STATE/logs/frontend.log" 2>&1 &
    echo $! >"$STATE/frontend.pid"
    wait_for "Dashboard UI" "$UI_URL" "$STATE/logs/frontend.log"
  fi
  echo "Dashboard:   $UI_URL"
  echo "Admin token: run  grep ADMIN_TOKEN $SECRETS"
}

scan() {
  local config=${1:-sentinelgate.cloud.yml}
  [ -f "$config" ] || fail "config not found: $config"
  up
  docker compose up -d --build --wait mitmproxy juice-shop
  export SENTINELGATE_FLOWS_ROOT="$PWD/$STATE/flows"
  .venv/bin/python cli.py scan --config "$config" --output-json "$STATE/reports/latest.json"
}

status() {
  healthy "$API_URL/scans?limit=1" && echo "backend: running" || echo "backend: stopped"
  healthy "$UI_URL" && echo "UI:      running" || echo "UI:      stopped"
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
