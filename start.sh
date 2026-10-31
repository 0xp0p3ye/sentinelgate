#!/usr/bin/env bash
# start.sh -- one-command bring-up for the LOCAL SentinelGate DASHBOARD stack.
#
# Scope: this brings up dashboard/api.py (FastAPI, port 8090) and
# dashboard/frontend/ (Vite dev server, port 5173) plus the ONE infrastructure
# service they actually need -- Postgres. It leaves the stack running and
# ready to receive evidence reports POSTed to it later (e.g. by a separate
# GitHub Actions run, or by `python3 cli.py scan ...` / the orchestrator API,
# neither of which this script starts -- see docker-compose.yml's own header
# comment and README.md "Running the full stack" for THAT, separate, stack).
#
# WHY ONLY POSTGRES (checked, not assumed): docker-compose.yml's own
# per-service comments say so directly -- `redis` is "Job queue: scan
# requests, budget/circuit-breaker bookkeeping" and `qdrant` is the "RAG
# vector store". Both belong to the scan-orchestrator/agents half of this
# project (guardrails/budgets.py, rag/retrieve.py) -- grepping
# dashboard/*.py and db/repository.py for "redis"/"qdrant"/"Redis"/"Qdrant"
# turns up nothing; neither package imports either client. `docker compose
# up -d <services>` only starts the services actually named (README.md's own
# documented behavior, re-verified here) -- so naming only `postgres` below
# never also brings up qdrant/redis/mitmproxy/juice-shop/dvwa, even though
# they are all defined in the same docker-compose.yml / its `include:`d
# fragments.
#
# SECRETS STABILITY (the gap this script fixes): dashboard/crypto.py and
# dashboard/auth.py each generate a fresh, random DASHBOARD_ENCRYPTION_KEY /
# DASHBOARD_ADMIN_TOKEN on every process start when those env vars are
# unset -- by design, per their own docstrings, for a bare `uvicorn` dev
# invocation. That is exactly what would invalidate a saved admin
# session/bookmark on every restart if nothing persisted them. This script
# generates both ONCE and persists them to .sentinelgate/dashboard_secrets.env
# (gitignored -- see .gitignore's own `.sentinelgate/` entry), then exports
# the SAME values on every later run instead of regenerating.
#
# USAGE:
#   ./start.sh            -- bring the stack up (idempotent; safe to re-run)
#   ./start.sh up         -- same as above, explicit
#   ./start.sh status     -- report health without starting/stopping anything
#   ./start.sh stop       -- stop the backend + frontend this script started
#                            (does NOT stop Postgres -- it holds durable scan
#                            data; `docker compose stop postgres` yourself if
#                            you really want that too)
#
# IDEMPOTENCY: re-running this script detects an already-healthy backend/
# frontend (verified against OUR persisted admin token for the backend, not
# merely "something answers on the port") and reuses it rather than starting
# a duplicate process. A stale/dead PID file is cleaned up automatically. A
# port already held by something that is NOT this script's own dashboard
# fails loudly, naming the PID, rather than silently colliding with it.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$REPO_ROOT"

STATE_DIR="$REPO_ROOT/.sentinelgate"
LOG_DIR="$STATE_DIR/logs"
SECRETS_FILE="$STATE_DIR/dashboard_secrets.env"
BACKEND_PID_FILE="$STATE_DIR/dashboard_backend.pid"
FRONTEND_PID_FILE="$STATE_DIR/dashboard_frontend.pid"

# DASHBOARD_BIND_HOST (what uvicorn's --host literally binds to) vs. DASHBOARD_HOST (what
# every curl/health-check/displayed-URL below uses) are DELIBERATELY different literals, not
# the same value repeated -- checked empirically in this task's own session, not assumed:
# "localhost" resolves to ::1 (IPv6) FIRST on this dev host (confirmed via
# `python3 -c "socket.getaddrinfo('localhost', ...)"`), and a plain throwaway Python HTTP
# server bound ONLY to the literal 127.0.0.1 (no IPv6 listener at all) was confirmed directly
# reachable via `curl http://localhost:<port>/` anyway -- curl (and, by the same standard
# dual-stack/"Happy Eyeballs" socket-connect behavior, a real browser's fetch()) tries ::1,
# gets an immediate connection-refused (nothing listens there), and falls back to 127.0.0.1
# near-instantly. Binding uvicorn to the literal 127.0.0.1 (not 0.0.0.0) keeps this dev
# server -- whose /ingest and /reviews write endpoints have no authentication at all, see
# dashboard/auth.py's own docstring -- off every OTHER network interface (LAN, VPN, etc.);
# using the "localhost" hostname for every check/URL below is what makes that bind choice
# transparent to curl/the browser/this script's own health polling, exactly matching how a
# person would actually type this dashboard's URL into a browser (every one of this project's
# own docs -- dashboard/frontend/.env.example, dashboard/api.py's DEFAULT_CORS_ORIGINS -- says
# "localhost", never "127.0.0.1").
DASHBOARD_BIND_HOST="127.0.0.1"
DASHBOARD_HOST="localhost"
DASHBOARD_PORT="${DASHBOARD_PORT:-8090}"
# Hardcoded to vite.config.js's own `server.port` (5173) unless overridden --
# changing this without ALSO updating DASHBOARD_CORS_ORIGINS/dashboard/frontend's
# VITE_API_BASE breaks CORS; see dashboard/api.py's DEFAULT_CORS_ORIGINS. No separate
# "bind host" for the frontend: vite.config.js sets no `server.host` of its own, and this
# script does not pass --host either, matching how this project's frontend has always been
# started -- whatever vite's own default binding is (confirmed, in this same session, to
# still be transparently reachable via "localhost" either way).
FRONTEND_PORT="${FRONTEND_PORT:-5173}"

mkdir -p "$LOG_DIR"

log() { printf '[start.sh] %s\n' "$*"; }
fail() {
  printf '\n[start.sh] ERROR: %s\n' "$*" >&2
  exit 1
}

# ============================================================================
# Preconditions
# ============================================================================

check_prerequisites() {
  command -v docker >/dev/null 2>&1 || fail "docker is not installed or not on PATH."
  docker info >/dev/null 2>&1 || fail "the Docker daemon is not running -- start Docker Desktop / dockerd and retry."
  docker compose version >/dev/null 2>&1 || fail "'docker compose' (the v2 plugin) is not available."
  command -v python3 >/dev/null 2>&1 || fail "python3 is not installed or not on PATH."
  command -v npm >/dev/null 2>&1 || fail "npm is not installed or not on PATH."
  command -v curl >/dev/null 2>&1 || fail "curl is not installed or not on PATH (needed for health polling)."
  if ! command -v lsof >/dev/null 2>&1; then
    log "warning: lsof not found -- port-conflict diagnostics below will be limited (advisory only, not fatal)."
  fi
}

# ============================================================================
# Secrets: generate ONCE, persist, reuse -- never regenerate an existing value.
# ============================================================================

ensure_secrets_file() {
  mkdir -p "$STATE_DIR"
  touch "$SECRETS_FILE"
  chmod 600 "$SECRETS_FILE"

  # shellcheck disable=SC1090
  set -a
  source "$SECRETS_FILE"
  set +a

  local changed=0
  if [ -z "${DASHBOARD_ENCRYPTION_KEY:-}" ]; then
    DASHBOARD_ENCRYPTION_KEY="$(python3 -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())')"
    changed=1
  fi
  if [ -z "${DASHBOARD_ADMIN_TOKEN:-}" ]; then
    DASHBOARD_ADMIN_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
    changed=1
  fi

  if [ "$changed" = "1" ]; then
    umask 077
    {
      echo "# Generated once by start.sh -- already gitignored (.sentinelgate/); do not commit."
      echo "# These two values must stay STABLE across restarts: regenerating"
      echo "# DASHBOARD_ADMIN_TOKEN invalidates every saved admin session/bookmark, and"
      echo "# regenerating DASHBOARD_ENCRYPTION_KEY makes every already-'encrypted' vendor"
      echo "# API key permanently undecryptable (dashboard/crypto.py, dashboard/auth.py)."
      echo "DASHBOARD_ENCRYPTION_KEY=${DASHBOARD_ENCRYPTION_KEY}"
      echo "DASHBOARD_ADMIN_TOKEN=${DASHBOARD_ADMIN_TOKEN}"
    } >"$SECRETS_FILE"
    chmod 600 "$SECRETS_FILE"
    log "generated and persisted DASHBOARD_ENCRYPTION_KEY/DASHBOARD_ADMIN_TOKEN -> $SECRETS_FILE (first run)."
  else
    log "reusing persisted DASHBOARD_ENCRYPTION_KEY/DASHBOARD_ADMIN_TOKEN from $SECRETS_FILE."
  fi

  export DASHBOARD_ENCRYPTION_KEY
  export DASHBOARD_ADMIN_TOKEN
}

# ============================================================================
# Postgres (docker compose) + db/schema.sql (idempotent -- IF NOT EXISTS
# throughout, safe to run again against an already-initialized database).
# ============================================================================

start_postgres() {
  log "bringing up postgres via docker compose (only postgres -- see this script's header comment for why redis/qdrant are deliberately not started here)..."
  if ! docker compose up -d --wait --wait-timeout 90 postgres >"$LOG_DIR/compose_up.log" 2>&1; then
    cat "$LOG_DIR/compose_up.log" >&2
    fail "docker compose could not bring postgres up and healthy within 90s -- see $LOG_DIR/compose_up.log, or run 'docker compose logs postgres'."
  fi
  log "postgres is up and healthy (docker compose --wait)."
}

apply_schema() {
  log "applying db/schema.sql (idempotent -- CREATE TABLE/INDEX ... IF NOT EXISTS throughout; safe on an already-initialized database)..."
  local pg_user="${POSTGRES_USER:-sentinelgate}"
  local pg_db="${POSTGRES_DB:-sentinelgate}"
  if ! docker compose exec -T postgres psql -U "$pg_user" -d "$pg_db" -v ON_ERROR_STOP=1 \
    <db/schema.sql >"$LOG_DIR/schema_apply.log" 2>&1; then
    cat "$LOG_DIR/schema_apply.log" >&2
    fail "applying db/schema.sql failed -- see $LOG_DIR/schema_apply.log"
  fi
  log "db/schema.sql applied (or already present)."
}

# ============================================================================
# Python dependencies -- exactly dashboard/api.py's own documented install
# line (its module docstring). Cheap/idempotent to rerun (pip no-ops on
# already-satisfied requirements).
# ============================================================================

install_python_deps() {
  log "installing/verifying Python dependencies (dashboard, db, guardrails, agents)..."
  python3 -m pip install \
    -r dashboard/requirements.txt \
    -r db/requirements.txt \
    -r guardrails/requirements.txt \
    -r agents/requirements.txt \
    || fail "pip install failed -- see output above."
}

# ============================================================================
# Health checks
# ============================================================================

backend_healthz_code() {
  curl -s -o /dev/null -w '%{http_code}' "http://$DASHBOARD_HOST:$DASHBOARD_PORT/healthz" 2>/dev/null || echo 000
}

backend_healthy() {
  # /healthz alone does not touch Postgres (dashboard/api.py's own doc comment on that route) --
  # GET /scans?limit=1 is what actually proves the pool/DB path works end to end, not just that
  # the uvicorn process itself is alive.
  [ "$(backend_healthz_code)" = "200" ] || return 1
  local scans_code
  scans_code=$(curl -s -o /dev/null -w '%{http_code}' "http://$DASHBOARD_HOST:$DASHBOARD_PORT/scans?limit=1" 2>/dev/null || echo 000)
  [ "$scans_code" = "200" ]
}

frontend_healthy() {
  local code
  code=$(curl -s -o /dev/null -w '%{http_code}' "http://localhost:$FRONTEND_PORT/" 2>/dev/null || echo 000)
  [ "$code" = "200" ]
}

poll_until_healthy() {
  local description="$1" check_fn="$2" timeout_seconds="${3:-60}"
  local waited=0
  while ! "$check_fn"; do
    if [ "$waited" -ge "$timeout_seconds" ]; then
      fail "$description did not become healthy within ${timeout_seconds}s. Check the logs under $LOG_DIR/."
    fi
    sleep 2
    waited=$((waited + 2))
  done
  log "$description is healthy."
}

pid_is_alive() {
  local pid="${1:-}"
  [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null
}

# ============================================================================
# Backend (uvicorn dashboard.api:app)
# ============================================================================

start_backend() {
  log "starting dashboard backend (uvicorn dashboard.api:app) bound to $DASHBOARD_BIND_HOST:$DASHBOARD_PORT..."
  (
    cd "$REPO_ROOT"
    set -a
    # .env (GROQ_API_*/NVIDIA_NIM_API_KEY, if present) -- same "source it" convention
    # dashboard/crypto.py's own module docstring documents as an alternative to
    # --env-file; needed so an api_key_source='env_var' vendor's POST /config/vendors/{id}/test
    # can actually resolve its named env var inside THIS process.
    if [ -f "$REPO_ROOT/.env" ]; then
      source "$REPO_ROOT/.env"
    fi
    source "$SECRETS_FILE"
    set +a
    nohup python3 -m uvicorn dashboard.api:app --host "$DASHBOARD_BIND_HOST" --port "$DASHBOARD_PORT" \
      >>"$LOG_DIR/dashboard_backend.log" 2>&1 &
    echo $! >"$BACKEND_PID_FILE"
  )
  log "dashboard backend starting (pid $(cat "$BACKEND_PID_FILE")); log: $LOG_DIR/dashboard_backend.log"
}

# Every `lsof -ti tcp:PORT` call below adds `-sTCP:LISTEN` deliberately, not just `-ti tcp:PORT`
# alone -- confirmed as a real, reproduced bug in this task's own testing session, not a
# theoretical worry: plain `lsof -ti tcp:PORT` matches ANY socket referencing that port,
# including a CLIENT's own established/closed connection TO it (e.g. a browser tab with this
# dashboard open has a socket whose REMOTE port is 8090/5173, which this flag-less form also
# returns). Without `-sTCP:LISTEN`, `./start.sh stop` was observed killing a Chrome network
# helper process that merely had the dashboard open in a tab -- never the intent, and a false
# "port already in use" failure is just as possible the other way (a client reconnecting while
# the real server is briefly down). `-sTCP:LISTEN` restricts every one of these checks to an
# actual bound/listening socket, the only thing that can mean "something is occupying this port".
ensure_backend_running() {
  if backend_healthy; then
    local config_code
    config_code=$(curl -s -o /dev/null -w '%{http_code}' \
      -H "Authorization: Bearer $DASHBOARD_ADMIN_TOKEN" \
      "http://$DASHBOARD_HOST:$DASHBOARD_PORT/config" 2>/dev/null || echo 000)
    if [ "$config_code" = "200" ]; then
      log "dashboard backend already running and healthy on $DASHBOARD_HOST:$DASHBOARD_PORT, and it accepts our persisted admin token -- reusing it."
      return
    fi
    local occupant="unknown"
    if command -v lsof >/dev/null 2>&1; then
      occupant="$(lsof -ti "tcp:$DASHBOARD_PORT" -sTCP:LISTEN 2>/dev/null | head -1 || echo unknown)"
    fi
    fail "something is already listening on $DASHBOARD_HOST:$DASHBOARD_PORT and answers /healthz, but it rejected our persisted admin token (GET /config -> http $config_code) -- it is NOT this launcher's dashboard process (likely started before $SECRETS_FILE existed, or with a different DASHBOARD_ADMIN_TOKEN). Stop it first (pid: $occupant; './start.sh stop' or 'kill $occupant'), or set DASHBOARD_PORT to a different value and re-run."
  fi

  if [ -f "$BACKEND_PID_FILE" ]; then
    local old_pid
    old_pid="$(cat "$BACKEND_PID_FILE")"
    if pid_is_alive "$old_pid"; then
      log "a previously-started backend process (pid $old_pid) is alive but not answering healthily -- stopping it before starting a fresh one."
      kill "$old_pid" 2>/dev/null || true
      sleep 1
    fi
    rm -f "$BACKEND_PID_FILE"
  fi

  start_backend
}

# ============================================================================
# Frontend (vite dev server, dashboard/frontend/)
# ============================================================================

start_frontend() {
  if [ ! -d "$REPO_ROOT/dashboard/frontend/node_modules" ]; then
    log "dashboard/frontend/node_modules missing -- running npm install (first run only)..."
    (cd "$REPO_ROOT/dashboard/frontend" && npm install) || fail "npm install failed in dashboard/frontend."
  fi
  log "starting dashboard frontend (vite) on port $FRONTEND_PORT..."
  (
    cd "$REPO_ROOT/dashboard/frontend"
    # Invoke vite's own binary directly, NOT `npm run dev` -- so the PID captured below is
    # vite's real PID, not an npm wrapper process (killing the npm wrapper alone can orphan
    # the real vite child, e.g. on macOS). --strictPort: fail loudly if $FRONTEND_PORT is
    # taken rather than silently moving to 5174 (which would break CORS -- dashboard/api.py's
    # DEFAULT_CORS_ORIGINS only allows 5173 -- and this script's own health poll below, which
    # only ever checks 5173).
    nohup node_modules/.bin/vite --port "$FRONTEND_PORT" --strictPort \
      >>"$LOG_DIR/dashboard_frontend.log" 2>&1 &
    echo $! >"$FRONTEND_PID_FILE"
  )
  log "dashboard frontend starting (pid $(cat "$FRONTEND_PID_FILE")); log: $LOG_DIR/dashboard_frontend.log"
}

ensure_frontend_running() {
  if frontend_healthy; then
    log "dashboard frontend already running and healthy on port $FRONTEND_PORT -- reusing it."
    return
  fi

  if [ -f "$FRONTEND_PID_FILE" ]; then
    local old_pid
    old_pid="$(cat "$FRONTEND_PID_FILE")"
    if pid_is_alive "$old_pid"; then
      log "a previously-started frontend process (pid $old_pid) is alive but not answering healthily -- stopping it before starting a fresh one."
      kill "$old_pid" 2>/dev/null || true
      sleep 1
    fi
    rm -f "$FRONTEND_PID_FILE"
  fi

  if command -v lsof >/dev/null 2>&1; then
    local occupant
    occupant="$(lsof -ti "tcp:$FRONTEND_PORT" -sTCP:LISTEN 2>/dev/null | head -1 || true)"
    if [ -n "$occupant" ]; then
      fail "port $FRONTEND_PORT is already in use by pid $occupant, and it is not answering as a healthy dashboard frontend. Stop it first ('lsof -i :$FRONTEND_PORT') or set FRONTEND_PORT to a different value, then re-run."
    fi
  fi

  start_frontend
}

# ============================================================================
# stop / status
# ============================================================================

cmd_stop() {
  log "stopping dashboard backend/frontend (postgres is left running -- it holds durable scan data; 'docker compose stop postgres' yourself if you really want that too)."
  local pidfile port pid leftover already_handled
  for spec in "$BACKEND_PID_FILE:$DASHBOARD_PORT" "$FRONTEND_PID_FILE:$FRONTEND_PORT"; do
    pidfile="${spec%%:*}"
    port="${spec##*:}"
    already_handled=""
    if [ -f "$pidfile" ]; then
      pid="$(cat "$pidfile")"
      if pid_is_alive "$pid"; then
        log "stopping pid $pid (port $port)..."
        kill "$pid" 2>/dev/null || true
        already_handled="$pid"
      fi
      rm -f "$pidfile"
    fi
    if command -v lsof >/dev/null 2>&1; then
      # Belt-and-suspenders: also sweep anything ELSE still listening on this documented
      # port (a process started outside this script, or a pidfile that was already stale)
      # -- but skip the pid already killed just above so the log doesn't claim to stop the
      # same process twice.
      for leftover in $(lsof -ti "tcp:$port" -sTCP:LISTEN 2>/dev/null || true); do
        [ "$leftover" = "$already_handled" ] && continue
        log "also stopping leftover listener on port $port (pid $leftover)..."
        kill "$leftover" 2>/dev/null || true
      done
    fi
  done
  log "stopped."
}

cmd_status() {
  if backend_healthy; then
    echo "dashboard backend:  healthy  (http://$DASHBOARD_HOST:$DASHBOARD_PORT)"
  else
    echo "dashboard backend:  NOT healthy / not running"
  fi
  if frontend_healthy; then
    echo "dashboard frontend: healthy  (http://localhost:$FRONTEND_PORT)"
  else
    echo "dashboard frontend: NOT healthy / not running"
  fi
  if docker compose ps postgres 2>/dev/null | grep -qi "running\|healthy\|Up"; then
    echo "postgres (docker):  running"
  else
    echo "postgres (docker):  NOT running"
  fi
}

# ============================================================================
# main
# ============================================================================

cmd_up() {
  check_prerequisites
  ensure_secrets_file # must happen before any health/identity probing below
  start_postgres
  apply_schema
  install_python_deps

  ensure_backend_running
  poll_until_healthy "dashboard backend" backend_healthy 60

  ensure_frontend_running
  poll_until_healthy "dashboard frontend" frontend_healthy 60

  echo
  echo "================================================================================"
  echo "SentinelGate dashboard is up."
  echo
  echo "  Dashboard UI:     http://localhost:${FRONTEND_PORT}"
  echo "  Backend API:      http://${DASHBOARD_HOST}:${DASHBOARD_PORT}"
  echo
  echo "  Admin token (paste into the dashboard's Config page):"
  echo
  echo "      ${DASHBOARD_ADMIN_TOKEN}"
  echo
  echo "  Persisted at ${SECRETS_FILE} -- stays stable across restarts of this script."
  echo "  Backend health:  OK  (GET /healthz, GET /scans)"
  echo "  Frontend health: OK  (http://localhost:${FRONTEND_PORT}/)"
  echo
  echo "  This stack is now ready to receive evidence reports ingested into it"
  echo "  separately (POST /ingest) -- it does not itself run or trigger any scan."
  echo
  echo "  './start.sh status' to re-check health later; './start.sh stop' to stop"
  echo "  the backend+frontend (postgres is left running)."
  echo "================================================================================"
}

main() {
  local cmd="${1:-up}"
  case "$cmd" in
  up) cmd_up ;;
  stop) cmd_stop ;;
  status) cmd_status ;;
  *)
    echo "usage: $0 [up|stop|status]" >&2
    exit 2
    ;;
  esac
}

main "$@"
