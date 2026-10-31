# SentinelGate

An autonomous, LLM-driven web-application security scanner with an independent telemetry-based
Verifier (never trusts an agent's own self-report as proof of exploitation -- see
`guardrails/POLICY.md`) and a human-in-the-loop review gate for inconclusive/low-confidence
findings.

This file documents how to actually bring the local dev stack up. For the scan-request contract,
see `docs/api-contract.md`; for the sandbox targets' isolation design, see
`sandbox/ISOLATION.md` and `sandbox/README.md`; for the mitmproxy flow-log format a Verifier
reads, see `telemetry/mitmproxy/FLOW_LOG_FORMAT.md`.

## Running the full stack

Per `docker-compose.yml`'s own header comment, that file covers infrastructure services only
(sandbox targets, the mitmproxy egress bridge, Qdrant, Postgres, Redis). The orchestrator/API/CLI
(`uvicorn api.main:app`, or `python3 cli.py scan ...`) runs **natively on the host**, not in
Compose -- it needs native Ollama for Metal/GPU acceleration, and iterating on it is far easier
without a rebuild-the-image loop.

1. Bring up every container this host-native process needs to reach, naming each explicitly --
   `docker compose up -d <services>` only starts the services actually named (plus their own
   `depends_on`, e.g. `dvwa` pulls up `dvwa-db`); it does not start every service `include:`
   pulled into the project:

   ```
   docker compose up -d qdrant postgres redis mitmproxy juice-shop dvwa
   ```

   Omit `postgres`/`redis`, or `juice-shop`/`dvwa`, for a narrower bring-up if a particular task
   at hand doesn't need them (e.g. a schema migration only needs `postgres`; a telemetry-only
   check only needs `mitmproxy` + one sandbox target).

2. **Export `SENTINELGATE_FLOWS_ROOT` before starting the host-native orchestrator.** This is the
   one env var that ties the two halves of this project's telemetry story together:

   - `docker-compose.yml`'s `mitmproxy` service bind-mounts a **host** directory,
     `./.sentinelgate/flows` (relative to this repo's root -- gitignored; real captured HTTP
     traffic from the sandbox targets, not something to commit), at the container's `/flows`.
     `telemetry/mitmproxy/addons/sentinelgate_policy.py` writes every flow-log JSONL record and
     captured request/response body under that exact in-container path (confirmed: the
     Dockerfile's `ENV SENTINELGATE_FLOW_LOG_DIR=/flows` matches the mount target; see
     `tests/integration/test_docker_compose_flows_mount.py`, which fails if either side of that
     equality ever drifts).
   - `api/main.py` reads `SENTINELGATE_FLOWS_ROOT` **raw**, with no relative-path resolution of
     its own, and passes it straight through to `orchestrator.graph.run_scan(flows_root=...)`.
     Without it set, every scan's non-confirmed findings degrade to
     `inconclusive_reason=telemetry_failure` -- not because mitmproxy failed to log anything, but
     because nothing told the orchestrator where to look.

   Run this from the repo root, in the same shell that starts the orchestrator (`uvicorn`,
   `cli.py`, or anything else that imports `api.main`):

   ```
   export SENTINELGATE_FLOWS_ROOT="$(pwd)/.sentinelgate/flows"
   ```

   An absolute path, not a relative one -- `api/main.py` does not resolve it against this repo's
   root for you, only against whatever the orchestrator process's own cwd happens to be at
   startup.

3. On Linux (not macOS/Docker Desktop -- see `docker-compose.yml`'s own comment on the
   `mitmproxy` service's `volumes:` entry for why this differs by platform), create the
   bind-mount source directory AND hand it to uid 1000 before the first `docker compose up`.
   A plain `mkdir -p` alone is not enough on Linux -- Docker auto-creates a missing bind-mount
   source as `root:root` mode `0755`, and `0755` only grants "other" (which uid 1000 is, inside
   this container) read+execute, not write; a `mkdir -p` run by some other non-root host user
   has the identical problem, just with that user's uid in place of root's:

   ```
   mkdir -p .sentinelgate/flows && sudo chown 1000:1000 .sentinelgate/flows
   ```

   No `sudo` available (a locked-down CI runner)? `chmod 777 .sentinelgate/flows` instead --
   world-writable, but this directory only ever holds this project's own disposable
   sandbox-target telemetry (never anything from a real deployment), so that's an acceptable
   trade for not needing root.

   Confirmed live what skipping this step actually does: mitmproxy's addon fails to create
   `/flows/bodies`, mitmweb logs the real `PermissionError` traceback, and the **whole container
   exits** (exit code 1) rather than continuing to proxy with no policy addon loaded -- this
   fails CLOSED (a subsequent proxied request gets connection-refused), not open, but it does
   mean the proxy is simply down and every scan fails loudly until this step is done. This step
   was NOT needed on this project's own dev host (Docker Desktop on macOS) in either form --
   pre-created with plain `mkdir -p`, or left for Docker to auto-create entirely -- but do it
   anyway on Linux/CI.

4. Start the orchestrator natively:

   ```
   ollama pull qwen2.5:7b-instruct && ollama pull nomic-embed-text   # one-time
   uvicorn api.main:app --reload
   ```

   or, for a one-shot CLI scan against a local target config (`cli.py` imports and runs the same
   `api.main:app` in-process, so the env var above applies identically to both paths):

   ```
   export SENTINELGATE_FLOWS_ROOT="$(pwd)/.sentinelgate/flows"
   python3 cli.py scan --config sentinelgate.yml
   ```

### Debugging a sandbox target directly

Neither `juice-shop` nor `dvwa` publishes a host port (by design -- see `sandbox/ISOLATION.md`).
See `sandbox/README.md` Sec6 for the supported ways to reach one anyway: an ephemeral probe
container on the same Docker network, or a local, gitignored `docker-compose.override.yml`. Never
add a `ports:` mapping to the committed `docker-compose.yml`/fragment files themselves.
