# syntax=docker/dockerfile:1
#
# The `sentinelgate` CLI/orchestrator image, run by action.yml's `docker run` step.
#
# ENTRYPOINT is `python3 /app/cli.py` in exec form with no CMD: action.yml always appends the full
# `scan --config <path> --output-json <path> ...` argument list.
#
# action.yml passes `-w /workspace`, which overrides WORKDIR with the calling repo's checkout, so
# data files (api/*.json, api/openapi.yaml, guardrails/*.json) must be resolved from each module's
# `__file__`, never from cwd. Keep each package's relative layout under /app.
#
# The egress proxy is a separate image: see telemetry/mitmproxy/Dockerfile.
#
# Base image is pinned by digest (a multi-arch manifest list covering linux/amd64 and linux/arm64).
# Python 3.11 matches the version every component's pinned requirements are tested against.
ARG BASE_IMAGE=python:3.11-slim-bookworm@sha256:94a8fee35252d06ab75856f15f12c7bae67b10e8a6da93c7fded82b2610926cd

# ---------------------------------------------------------------------------
# Stage 1/2: builder -- installs every component's requirements.txt fragment into one venv,
# so the runtime stage below never needs pip/build tooling at all.
# ---------------------------------------------------------------------------
FROM ${BASE_IMAGE} AS builder

# build-essential: a safety net for any pinned package without a prebuilt wheel for this
# exact platform/Python combination. Discarded with this whole stage -- never reaches the
# runtime image below.
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential \
    && rm -rf /var/lib/apt/lists/*

RUN python3 -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

WORKDIR /build

# Every requirements.txt fragment this repo has, copied into their own layer (cache-invalidated
# only when a requirements file itself changes, independent of any source-code edit below).
# db/requirements.txt is included to match the project's full install line, even though cli.py never
# imports db/ and its source is not copied into the runtime stage.
COPY requirements.txt ./requirements.txt
COPY agents/requirements.txt ./agents-requirements.txt
COPY api/requirements.txt ./api-requirements.txt
COPY orchestrator/requirements.txt ./orchestrator-requirements.txt
COPY guardrails/requirements.txt ./guardrails-requirements.txt
COPY rag/requirements.txt ./rag-requirements.txt
COPY verifier/requirements.txt ./verifier-requirements.txt
COPY db/requirements.txt ./db-requirements.txt

RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir \
         -r requirements.txt \
         -r agents-requirements.txt \
         -r api-requirements.txt \
         -r orchestrator-requirements.txt \
         -r guardrails-requirements.txt \
         -r rag-requirements.txt \
         -r verifier-requirements.txt \
         -r db-requirements.txt

# `uri-reference` validation must work through rfc3986-validator (MIT), without GPL-licensed rfc3987.
RUN python3 -c "\
from jsonschema import Draft202012Validator as V; \
assert 'uri-reference' in V.FORMAT_CHECKER.checkers, 'uri-reference format checker missing'; \
print('uri-reference format checker OK without rfc3987:', V.FORMAT_CHECKER.checkers['uri-reference'])"

# ---------------------------------------------------------------------------
# Stage 2/2: runtime -- the actual image action.yml/ci-cd.yml run.
# ---------------------------------------------------------------------------
FROM ${BASE_IMAGE} AS runtime

LABEL org.opencontainers.image.title="sentinelgate" \
      org.opencontainers.image.description="Autonomous multi-agent web-security gate -- proves exploitability in a sandbox before a build ships." \
      org.opencontainers.image.source="https://github.com/sentinelgate/sentinelgate"

# git + ca-certificates:
#   git -- cli.py's _resolve_commit_sha() reads GITHUB_SHA first, but action.yml does not forward it
#   into the container by default, so the `git rev-parse HEAD` fallback against /workspace is the
#   normal path. Without git, cli.py would exit 2 on every such run.
#   ca-certificates -- this image's own httpx calls (BYOK cloud LLM APIs, the dashboard-
#   report-url POST) are all plain HTTPS; without this, TLS verification has nothing to
#   validate against.
#
# safe.directory: action.yml bind-mounts the CALLER's own checkout read-write at /workspace
# and this image runs as root (see the no-USER note near this file's bottom) against files
# very likely owned by a DIFFERENT UID (the runner's own checkout user) -- modern git refuses
# "dubious ownership" in exactly that mismatch unless safe.directory allows it. Set
# system-wide (`--system`, i.e. /etc/gitconfig) rather than per-user, so it applies regardless
# of which UID ends up running this container.
RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && git config --system --add safe.directory '*' \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

# Playwright: verifier/playwright_check.py degrades to status="unavailable" (never raises) when browser
# binaries are missing, so an image without them would silently be unable to confirm DOM-executed
# XSS. Only chromium is used. `--with-deps` installs Chromium's runtime libraries via apt, which
# avoids maintaining a separate package list here.
ENV PLAYWRIGHT_BROWSERS_PATH=/opt/playwright-browsers
RUN apt-get update \
    && playwright install --with-deps chromium \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Only the first-party source that cli.py imports, directly or lazily (agents/grounding.py imports
# rag.* inside ground_with_rag()). db/, dashboard/, sandbox/, docs/, tests/ and evaluation/ are not
# needed at runtime and are deliberately not copied.
COPY cli.py ./cli.py
COPY agents/ ./agents/
COPY api/ ./api/
COPY orchestrator/ ./orchestrator/
COPY guardrails/ ./guardrails/
COPY rag/ ./rag/
COPY verifier/ ./verifier/
COPY telemetry/mitmproxy/addons/ ./telemetry/mitmproxy/addons/

# Deliberately root -- no USER directive. action.yml's `docker run` passes no `--user` and bind-mounts
# both $PWD and $RUNNER_TEMP; cli.py writes the evidence JSON to the latter and agent_traces/ to the
# former. A fixed non-root UID would only match the owner of those host paths by coincidence. To run
# unprivileged, pass `--user "$(id -u):$(id -g)"` from the caller and handle ownership there.

ENTRYPOINT ["python3", "/app/cli.py"]
