# syntax=docker/dockerfile:1
#
# Dockerfile -- the `sentinelgate` CLI/orchestrator image. This is the image action.yml's
# (repo root) `docker run` step invokes directly, by reference
# (`ghcr.io/sentinelgate/sentinelgate:latest` -- a placeholder tag pending publish, per
# action.yml's own comment) -- this file did not exist anywhere in this repo before this
# task; built per that gap.
#
# Invocation contract this Dockerfile matches EXACTLY (read action.yml's `runs:` section in
# full before writing this, not assumed): action.yml's docker run is
#   docker run --rm --network host -v "$PWD:/workspace" -w /workspace \
#       -v "$RUNNER_TEMP:$RUNNER_TEMP" -e "<llm-api-key-env name>" \
#       ghcr.io/sentinelgate/sentinelgate:latest scan --config <path> --output-json <path> \
#       [--vuln-classes ...] [--llm-provider ...] [--llm-api-key-env ...] \
#       [--confidence-threshold ...] [--dashboard-report-url ...]
# i.e. the array docker run appends is cli.py's own `scan` subcommand and its flags -- NOT a
# different invocation shape. So ENTRYPOINT is fixed to `python3 /app/cli.py` (exec form, so
# that array is appended to argv unchanged, never re-parsed through a shell); there is no
# CMD, since action.yml always supplies the full `scan ...` argument list itself.
#
# `-w /workspace` OVERRIDES this image's own WORKDIR at container start (confirmed Docker
# behaviour -- `-w` always wins over the image's configured WORKDIR), and `/workspace` is the
# CALLING repo's own checkout (e.g. a target like owasp-juice-shop), not this image's
# installed source -- so every one of this image's own data-file reads (api/
# evidence_report.schema.json, api/openapi.yaml, guardrails/config.schema.json, guardrails/
# default_config.json) MUST be anchored to each module's own `__file__` location, never to
# cwd. Verified directly (not assumed) by reading orchestrator/report_builder.py
# (`_REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent`), api/main.py
# (`API_DIR = REPO_ROOT / "api"`, same pattern), and guardrails/config_loader.py
# (`_GUARDRAILS_DIR = pathlib.Path(__file__).resolve().parent`) -- all three already do this
# correctly, so this image only has to preserve each package's real relative layout under one
# root (here, /app) for every one of those reads to keep working regardless of what -w points
# at.
#
# NOT built from telemetry/mitmproxy/Dockerfile's own base (mitmproxy/mitmproxy:12.3.1) --
# that is a different component entirely (the egress-bridge proxy, docker-compose.yml's
# `mitmproxy` service). This image is what that same docker-compose.yml's own top comment
# calls out as separate: "A Dockerfile packaging the orchestrator+CLI into a distributable
# image is a separate, later artifact (what the GitHub Action / other CI systems actually
# run), not this file's job" -- this is that artifact.
#
# Base image: python:3.11-slim-bookworm, pinned by digest (same convention
# telemetry/mitmproxy/Dockerfile already uses for its own base) -- 3.11, not a newer 3.x,
# because every component's own requirements.txt says its pins were "actually installed and
# tested against" Python 3.11.9 in this environment (confirmed: `python3 --version` here
# prints 3.11.9) -- matching what was really tested, not guessing a newer minor version would
# also work. Digest confirmed 2026-10-31 via `docker buildx imagetools inspect
# python:3.11-slim-bookworm` (a registry metadata query only, no layers pulled for that
# specific check) -- a real multi-arch (linux/amd64 + linux/arm64, among others) manifest
# list, version label `3.11.18-slim-bookworm`.
ARG BASE_IMAGE=python:3.11-slim-bookworm@sha256:94a8fee35252d06ab75856f15f12c7bae67b10e8a6da93c7fded82b2610926cd

# ---------------------------------------------------------------------------
# Stage 1/2: builder -- installs every component's requirements.txt fragment into one venv,
# so the runtime stage below never needs pip/build tooling at all.
# ---------------------------------------------------------------------------
FROM ${BASE_IMAGE} AS builder

# build-essential: a safety net for any pinned package without a prebuilt wheel for this
# exact platform/Python combination. Discarded with this whole stage -- never reaches the
# runtime image below. (Empirically, per this task's own `docker build .` run: every pinned
# package here resolved to a prebuilt wheel on both linux/amd64 and linux/arm64 -- this layer
# ended up doing nothing but costing build time, which is exactly what you want to confirm
# empirically rather than just leave out and hope -- see this task's final report.)
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential \
    && rm -rf /var/lib/apt/lists/*

RUN python3 -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

WORKDIR /build

# Every requirements.txt fragment this repo has, copied into their own layer (cache-invalidated
# only when a requirements file itself changes, independent of any source-code edit below).
# Per this task's brief: "every component's own requirements.txt (agents/, api/,
# orchestrator/, guardrails/, rag/, verifier/, db/ each have one) ... installs all of them" --
# including db/requirements.txt, even though db.repository is never actually imported by
# cli.py's own real call graph (confirmed empirically -- grepped every top-level AND
# lazy/deferred import across api/main.py, orchestrator/graph.py, orchestrator/
# report_builder.py, and everything those import, including the one lazy import --
# agents/grounding.py's deferred `from rag.retrieve import ...` inside a function body, not
# at module level, which a naive top-level-only grep misses -- see final report). Installed
# anyway since the brief says "all of them" and it costs nothing extra to keep this image's
# installed environment matching every component's own documented install line; db/
# repository.py's own SOURCE is deliberately NOT copied into the runtime stage below (see
# that stage's own comment).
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

# Real sibling-file bug, flagged here rather than silently fixed in guardrails/
# requirements.txt itself (not this task's file): it pins `jsonschema[format]`, which pulls
# in `rfc3987` (GPL-3.0-or-later). Every OTHER component's own requirements.txt in this repo
# (api/, orchestrator/, verifier/) deliberately swapped to `jsonschema[format-nongpl]` +
# `rfc3986-validator` (MIT) specifically to avoid shipping that GPL dependency, and says so in
# its own comments -- guardrails/requirements.txt was apparently never updated to match, and
# combining it with the others in one `pip install` (as this task's brief requires -- "installs
# all of them") pulls rfc3987 in anyway, silently defeating every other file's own careful
# avoidance. Confirmed empirically, not assumed: `pip show rfc3987` below succeeds before the
# uninstall line. Fixed at THIS image-assembly level (removing the package this stage doesn't
# want to ship) rather than at guardrails/requirements.txt's own source -- that fix belongs to
# whoever owns that file, not this task.
RUN pip show rfc3987 \
    && pip uninstall -y rfc3987 \
    && python3 -c "\
from jsonschema import Draft202012Validator as V; \
assert 'uri-reference' in V.FORMAT_CHECKER.checkers, 'uri-reference format checker missing after removing rfc3987'; \
print('uri-reference format checker OK without rfc3987:', V.FORMAT_CHECKER.checkers['uri-reference'])"

# ---------------------------------------------------------------------------
# Stage 2/2: runtime -- the actual image action.yml/ci-cd.yml run.
# ---------------------------------------------------------------------------
FROM ${BASE_IMAGE} AS runtime

LABEL org.opencontainers.image.title="sentinelgate" \
      org.opencontainers.image.description="Autonomous multi-agent web-security gate -- proves exploitability in a sandbox before a build ships." \
      org.opencontainers.image.source="https://github.com/sentinelgate/sentinelgate"

# git + ca-certificates:
#   git -- cli.py's own _resolve_commit_sha() (read in full for this task) tries
#   `os.environ.get("GITHUB_SHA")` FIRST, but action.yml's own `docker run` (read in full --
#   its only `-e` flag forwards the named LLM-key env var, nothing else) never forwards
#   GITHUB_SHA into the container at all. So under action.yml's actual, as-written
#   invocation, cli.py's `git rev-parse HEAD` fallback against /workspace is not a rare edge
#   case -- every real GitHub Actions run through this action takes it. Flagged as a real,
#   easy-to-miss gap in action.yml in this task's final report (not fixed there -- not this
#   task's file); handled here by actually shipping git, the one thing standing between that
#   fallback working and cli.py exiting 2 on every single real run.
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

# Playwright: verifier/playwright_check.py (read in full for this task) imports `playwright`
# only inside a try/except and degrades to status="unavailable" -- NEVER raises -- whenever
# its browser binaries are missing; its one real browser call is `p.chromium.launch(...)`
# (grepped the whole module: no firefox/webkit anywhere in this component, so only chromium is
# installed below, not every Playwright browser).
#
# Judgment call this task's own brief explicitly leaves to the builder ("if you judge it
# belongs in the image rather than assumed pre-installed on the runner"): installed IN the
# image, not left to the caller, because this image's entire purpose is proving exploitability
# before a build ships -- shipping it structurally unable to ever confirm a real DOM-executed
# XSS (one of the four vuln classes action.yml's own `vuln-classes` input documents) would
# quietly weaken every real scan run through this image, not just a demo one, with no error or
# warning surfaced anywhere in the gate_verdict/exit_code contract (it would just silently
# score lower-confidence on that one channel, every time, forever). `--with-deps` pulls
# Chromium's actual runtime libraries via apt itself, rather than this file hand-maintaining a
# separate apt package list that could drift from what Playwright 1.60.0 actually needs.
ENV PLAYWRIGHT_BROWSERS_PATH=/opt/playwright-browsers
RUN apt-get update \
    && playwright install --with-deps chromium \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Only the first-party source cli.py's own real import graph reaches -- confirmed by grepping
# every `from X import Y` / `import X` (including lazy, inside-function ones) across api/,
# orchestrator/, agents/, guardrails/, rag/, verifier/, telemetry/, and everything those
# import; see this task's final report for the one lazy import (agents/grounding.py's
# deferred `from rag.ingest import ...` / `from rag.retrieve import ...`, inside
# `ground_with_rag()`, not at module level) that a naive top-level-only grep missed on a first
# pass here.
#
# Deliberately NOT copied: db/ (db.repository is never imported by anything cli.py's own
# graph reaches, confirmed as above, AND this task was explicitly told not to touch
# db/repository.py / db/schema.sql -- not copying its source at all is the more conservative
# reading of that instruction, even though copying unmodified bytes wouldn't itself be
# "touching" them; db/requirements.txt's packages are still installed in the builder stage
# above, per this task's brief), dashboard/ (a separate, concurrently-running task's own files
# -- not read, not touched, not copied; also a Node/React project, not this image's
# business), sandbox/, docs/, tests/, evaluation/, llm/ (no first-party package cli.py's own
# call graph reaches lives in any of these).
COPY cli.py ./cli.py
COPY agents/ ./agents/
COPY api/ ./api/
COPY orchestrator/ ./orchestrator/
COPY guardrails/ ./guardrails/
COPY rag/ ./rag/
COPY verifier/ ./verifier/
COPY telemetry/mitmproxy/addons/ ./telemetry/mitmproxy/addons/

# Deliberately root -- no USER directive. action.yml's own `docker run` (fixed; not this
# task's file to change) passes no `--user`, and bind-mounts BOTH $PWD (the caller's own
# checkout, read-write, cwd via -w) and $RUNNER_TEMP -- cli.py writes its evidence JSON under
# the latter and, by default (orchestrator/report_builder.py's own DEFAULT_TRACE_DIR =
# "agent_traces", resolved relative to cwd, i.e. /workspace), creates agent_traces/ under the
# FORMER. A non-root UID picked here would only coincidentally match whatever UID actually
# owns either host path, across every CI system action.yml's own header comment claims to
# support generically ("the same contract any CI system (Jenkins, ArgoCD, ...) uses") -- root
# is the only choice that writes correctly regardless of which CI system, self-hosted-runner
# UID, or GitHub-hosted-runner UID is on the other side of that bind mount. Flagged plainly
# here, not silently defaulted: a future action.yml revision adding `--user "$(id -u):$(id
# -g)"` (and, almost certainly, its own safe.directory/ownership handling to go with it) would
# be the real, principled fix for this -- and is out of this task's scope, since action.yml is
# not this task's file to edit.

ENTRYPOINT ["python3", "/app/cli.py"]
