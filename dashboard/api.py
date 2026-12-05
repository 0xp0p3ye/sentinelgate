"""dashboard/api.py -- SentinelGate dashboard backend (FastAPI).

Separate app from the per-scan orchestrator API (api/openapi.yaml): that one is
ephemeral, spun up fresh by the CLI/Docker image for the lifetime of one scan;
this one is long-lived and Postgres-backed, and is the durable system of record
described in docs/api-contract.md Sec3a/Sec5: every evidence report POSTed here
is retained keyed by (commit_sha|image_digest), and this is the one place a
human_review decision is recorded. Reporting-only otherwise -- this service
does NO scan configuration: target selection, budgets, and LLM routing stay
entirely CI-workflow-file driven (docs/api-contract.md Sec3a).

Endpoints (see guardrails/POLICY.md Sec6.3 for the exact /reviews* contract):
  GET  /healthz           -- liveness probe.
  GET  /scans              -- paginated scan history.
  GET  /scans/{scan_id}    -- one scan's own status + (if stored) its report.
  GET  /scans/{scan_id}/trace -- the recorded LLM tool-calling
                              transcript for this scan's agents, if one was
                              recorded -- see that endpoint's own docstring.
                              404s cleanly for a scan that predates this
                              field. Independent of Postgres entirely.
  GET  /reports/by-build    -- full evidence report by commit_sha/image_digest
                              (the "recheck" read path, docs/api-contract.md
                              Sec3a -- a GET against stored state, never a
                              new scan).
  GET  /reviews/pending     -- reviewable findings with no recorded decision.
  POST /reviews             -- the one write endpoint (POLICY.md Sec6.3).
  POST /ingest              -- what the orchestrator POSTs once a scan ends
                              (api/dashboard_post.schema.json).

Config (vendor/API-key registry) and realtime analytics. Every `/config/*`
route (read AND write) is gated behind dashboard.auth.require_admin (see that
module's docstring for why this dashboard's other endpoints stay
unauthenticated but this surface does not); `/analytics/*` stays exactly as
open as the rest of this file:
  GET  /config              -- read-only guardrail-policy config view
                              (guardrails.config_loader.load_config()) --
                              SURFACES budgets/target_allowlist/llm_routing/
                              hitl, does not let this API edit them; admin.
  GET  /config/vendors       -- list LLM vendor/API-key registry entries
                              (never includes a decrypted key, ever); admin.
  POST /config/vendors       -- register a new vendor entry; admin.
  PUT  /config/vendors/{id}  -- update a vendor entry; admin.
  DELETE /config/vendors/{id} -- remove a vendor entry; admin.
  POST /config/vendors/{id}/test -- one cheap, real connectivity check
                              against a vendor's key/endpoint; admin.
  GET  /analytics/summary    -- aggregate scan/finding/budget/time-to-
                              verdict statistics. Open (read-only reporting).
  GET  /analytics/timeseries -- day/week-bucketed verdict-count trend. Open.
  GET  /analytics/stream     -- Server-Sent Events (text/event-stream):
                              realtime scan/finding/review change events,
                              polling-and-diff (see _sse_generator's own
                              docstring for why, not Postgres LISTEN/
                              NOTIFY). Open; never carries vendor/key data.

NOT YET wired: nothing in the scan pipeline (orchestrator/, agents/) reads
the llm_vendors table this registry writes to. Adding a vendor here stores
it; a scan does not yet pick a vendor from that table.

Related contracts: api/evidence_report.schema.json,
api/dashboard_post.schema.json, docs/api-contract.md Sec1/Sec3/Sec3a/Sec5,
guardrails/POLICY.md Sec6 (the R1-R9 outcome table and its Sec6.2/6.3 async
contract).

Run (from the repo root):

    pip install -r dashboard/requirements.txt -r db/requirements.txt -r guardrails/requirements.txt -r agents/requirements.txt
    uvicorn dashboard.api:app --host 0.0.0.0 --port 8090 --reload --env-file .env

`--env-file .env` is needed because uvicorn does not load a `.env` file on its
own, so DASHBOARD_ENCRYPTION_KEY/DASHBOARD_ADMIN_TOKEN (dashboard/crypto.py,
dashboard/auth.py) and any GROQ_API_*/NVIDIA_NIM_API_KEY-style vendor env vars
appear "unset" to this process without it. `--reload` ALSO means both of those
generated secrets regenerate on every reload (and, with `--workers N > 1`,
every worker process generates and prints its OWN independent key/token -- set
both env vars explicitly for any multi-worker or any production deployment, or
admin requests will 401 depending which worker handled them, and a key
encrypted by one worker cannot be decrypted by another).

Port 8090 is this service's own choice, deliberately distinct from 8080
(the orchestrator API's documented port, api/openapi.yaml `servers:`) and
8081 (mitmproxy's web UI/flow-API port, docker-compose.yml) -- all three can
run on the same host without colliding.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import time
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

import jsonschema
import psycopg
import psycopg_pool
from fastapi import APIRouter, Body, Depends, FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field, SecretStr
from referencing import Registry, Resource

from db import repository
from guardrails import config_loader

from . import analytics, auth, crypto, queries, vendor_test, vendors

LOGGER = logging.getLogger("sentinelgate.dashboard")

REPO_ROOT = Path(__file__).resolve().parent.parent
API_DIR = REPO_ROOT / "api"

# docs/api-contract.md Sec7's "enable format assertion explicitly" note names
# the dashboard, by name, as one of the three components (verifier, CLI,
# dashboard) that must get this right, or the schema's date-time/uuid/
# uri-reference invariants are not actually enforced at this ingestion
# boundary no matter how carefully the schema itself is written.
_EVIDENCE_SCHEMA: dict[str, Any] = json.loads((API_DIR / "evidence_report.schema.json").read_text())
_DASHBOARD_POST_SCHEMA: dict[str, Any] = json.loads((API_DIR / "dashboard_post.schema.json").read_text())

# dashboard_post.schema.json's "report" property is `{"$ref":
# "./evidence_report.schema.json"}` -- a relative reference to a SIBLING
# file, not a same-document `#/$defs/...` ref. Both files' own `$id`s were
# written so standard URI resolution (RFC 3986) against dashboard_post's own
# $id reproduces evidence_report's $id exactly -- registering the evidence
# schema under its own $id is therefore sufficient; no filesystem-path
# trickery needed.
_SCHEMA_REGISTRY = Registry().with_resource(
    _EVIDENCE_SCHEMA["$id"], Resource.from_contents(_EVIDENCE_SCHEMA)
)
_DASHBOARD_POST_VALIDATOR = jsonschema.Draft202012Validator(
    _DASHBOARD_POST_SCHEMA,
    registry=_SCHEMA_REGISTRY,
    format_checker=jsonschema.Draft202012Validator.FORMAT_CHECKER,
)
# KNOWN GAP: jsonschema's FORMAT_CHECKER only actually validates the formats it
# has a registered checker for. 'uuid' and 'date-time' are registered (the
# latter via the installed rfc3339-validator) and so ARE enforced below;
# 'uri-reference' (used by raw_data_ref/agent_trace_ref/coverage_ref) has no
# checker unless rfc3986-validator (dashboard/requirements.txt) is installed,
# and is otherwise annotation-only.

# The dashboard UI's dev server (dashboard/frontend/). Override with the
# comma-separated DASHBOARD_CORS_ORIGINS env var.
DEFAULT_CORS_ORIGINS = "http://localhost:3000"
_COMMIT_SHA_PATTERN = r"^[0-9a-f]{7,40}$"
_IMAGE_DIGEST_PATTERN = r"^sha256:[0-9a-f]{64}$"


# ============================================================================
# Lifespan: one pooled Postgres connection for the life of the process.
# ============================================================================


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    # max_size=10 (open_pool's own default is min_size=1, max_size unset --
    # psycopg_pool defaults an unset max_size to min_size, i.e. a pool of
    # exactly ONE connection total). With max_size=1, GET /analytics/stream's
    # own per-poll-tick pool.connection() borrow (see get_pool/_sse_generator
    # below) would starve every concurrently-running endpoint -- including this
    # same dashboard's other GET requests -- down to a single shared connection
    # the instant even one SSE client is connected. Passed as a kwarg through
    # open_pool's existing **kwargs passthrough -- no edit to db/repository.py
    # needed.
    pool = repository.open_pool(max_size=10)
    # wait=False: schedules background connection attempts and returns
    # immediately -- never blocks app startup even if Postgres is down.
    await pool.open(wait=False)
    app.state.pool = pool

    if os.environ.get("DASHBOARD_APPLY_SCHEMA_ON_STARTUP", "true").strip().lower() not in (
        "0",
        "false",
        "no",
    ):
        try:
            async with pool.connection(timeout=5) as conn:
                await repository.apply_schema(conn)
            LOGGER.info("db/schema.sql applied (idempotent) at startup")
        except Exception as exc:  # noqa: BLE001 -- startup must never crash over this
            LOGGER.warning(
                "could not apply db/schema.sql at startup (%s). The dashboard process will "
                "still start, but every endpoint touching Postgres will fail (503) until the "
                "database is reachable and the schema has been applied -- db/schema.sql's own "
                "header documents applying it by hand via `psql ... -f db/schema.sql` too. Set "
                "DASHBOARD_APPLY_SCHEMA_ON_STARTUP=false to skip this attempt entirely.",
                exc,
            )
    try:
        yield
    finally:
        await pool.close()


async def get_conn(request: Request) -> AsyncIterator[psycopg.AsyncConnection]:
    """Per-request connection, borrowed from the pool created in `lifespan`.

    Overridden wholesale in tests (app.dependency_overrides[get_conn]) with
    a scripted fake connection -- see dashboard/tests/test_api.py -- since
    this dev environment has no live Postgres to borrow a real one from.
    """
    pool: psycopg_pool.AsyncConnectionPool = request.app.state.pool
    async with pool.connection() as conn:
        yield conn


async def get_pool(request: Request) -> psycopg_pool.AsyncConnectionPool:
    """The pool itself, not a borrowed connection.

    Used by exactly two things, both deliberately NOT using
    Depends(get_conn): GET /analytics/stream's SSE generator (which must
    borrow a FRESH connection per poll tick, never hold one for its whole
    -- potentially long -- connection lifetime) and
    POST /config/vendors/{id}/test (which must release its connection
    BEFORE making the slow outbound vendor-connectivity HTTP call, not
    hold it for that call's whole duration). Overridden wholesale in
    tests, same convention as get_conn.
    """
    return request.app.state.pool


# ============================================================================
# Request/response models
# ============================================================================


class ErrorResponse(BaseModel):
    """Shared error shape across every endpoint in this service.

    Mirrors api/openapi.yaml's Error schema ({code, message, details}) for
    consistency across every SentinelGate HTTP surface, even though this
    dashboard is its own, separate API not formally bound by that spec.
    """

    code: str
    message: str
    details: list[str] | None = None


class ReviewDecisionRequest(BaseModel):
    """guardrails/POLICY.md Sec6.3's exact submit-decision shape.

    Deliberately does NOT re-validate "at least one of commit_sha/
    image_digest" or "reason required iff decision=confirm_not_exploitable"
    here at the Pydantic layer. Both rules already live, single-sourced, in
    db/repository.py's `_require_commit_or_digest`/`_validate_review_decision`
    (POLICY.md Sec6.2.4-5) -- re-stating either one in a second place risks
    the two definitions drifting apart. This model
    only enforces types/presence/enum membership; record_human_review
    enforces the business rules, before touching the database either way.
    """

    model_config = ConfigDict(extra="forbid")

    commit_sha: str | None = Field(default=None, pattern=_COMMIT_SHA_PATTERN)
    image_digest: str | None = Field(default=None, pattern=_IMAGE_DIGEST_PATTERN)
    finding_id: str = Field(min_length=1)
    decision: Literal["confirm_exploitable", "confirm_not_exploitable"]
    reviewer_identity: str = Field(min_length=1)
    reason: str | None = None


class VendorCreateRequest(BaseModel):
    """POST /config/vendors body -- dashboard/vendors.create_vendor's shape.

    `api_key` is `SecretStr`, not `str`: Pydantic's own `repr()`/`str()`
    for a SecretStr always renders `SecretStr('**********')`, never the
    real value -- so even an accidental `repr(body)` in a future debug log
    or an unhandled-exception traceback that happens to print this
    request model never leaks the raw key. `.get_secret_value()` is
    called exactly once, at the point this value is handed to
    dashboard.vendors.create_vendor (which encrypts it immediately).
    """

    model_config = ConfigDict(extra="forbid")

    vendor_label: str = Field(min_length=1)
    provider_type: Literal["local", "openai", "anthropic"]
    api_key_source: Literal["none", "env_var", "encrypted"]
    base_url: str | None = None
    model_default: str | None = None
    api_key_env_var: str | None = None
    api_key: SecretStr | None = None
    pool_group: str | None = None
    enabled: bool = True


class VendorUpdateRequest(BaseModel):
    """PUT /config/vendors/{id} body -- every field optional (partial
    update); dashboard/api.py builds the `updates` mapping
    dashboard.vendors.update_vendor expects via
    `body.model_dump(exclude_unset=True, exclude={"api_key"})`, so a field
    the caller never sent is never in that mapping at all -- see
    update_vendor's own docstring for exactly how "not sent" is handled.
    """

    model_config = ConfigDict(extra="forbid")

    vendor_label: str | None = Field(default=None, min_length=1)
    provider_type: Literal["local", "openai", "anthropic"] | None = None
    api_key_source: Literal["none", "env_var", "encrypted"] | None = None
    base_url: str | None = None
    model_default: str | None = None
    api_key_env_var: str | None = None
    api_key: SecretStr | None = None
    pool_group: str | None = None
    enabled: bool | None = None


# ============================================================================
# App
# ============================================================================

app = FastAPI(
    title="SentinelGate Dashboard API",
    version="0.1.0",
    lifespan=lifespan,
    description=(
        "Durable, reporting-plus-one-write-endpoint SentinelGate dashboard "
        "backend. Does no scan configuration -- target selection, budgets, "
        "and LLM routing stay entirely CI-workflow-file driven."
    ),
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        origin.strip()
        for origin in os.environ.get("DASHBOARD_CORS_ORIGINS", DEFAULT_CORS_ORIGINS).split(",")
        if origin.strip()
    ],
    # PUT/DELETE added for the new /config/vendors/{id} routes -- without
    # these, a browser's CORS preflight (OPTIONS) for either method would
    # be refused and the real request never sent at all. GET/POST already
    # covered every pre-existing route.
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["*"],
)


def _error_response(
    status_code: int,
    code: str,
    message: str,
    details: list[str] | None = None,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    body: dict[str, Any] = {"code": code, "message": message}
    if details:
        body["details"] = details
    return JSONResponse(status_code=status_code, content=body, headers=headers)


_STATUS_CODE_NAMES = {
    401: "unauthorized",
    404: "not_found",
    409: "conflict",
    422: "validation_error",
    503: "service_unavailable",
}


@app.exception_handler(HTTPException)
async def _handle_http_exception(request: Request, exc: HTTPException) -> JSONResponse:
    code = _STATUS_CODE_NAMES.get(exc.status_code, "error")
    message = exc.detail if isinstance(exc.detail, str) else "Request failed."
    # dashboard.auth.require_admin raises HTTPException(401, ...,
    # headers={"WWW-Authenticate": "Bearer"}) -- FastAPI's own default
    # exception handling would forward exc.headers automatically, but
    # this project's OWN handler (needed for the {code,message,details}
    # body shape) replaces that default entirely, so it must forward them
    # itself or a 401 response would silently lose its WWW-Authenticate
    # header.
    return _error_response(exc.status_code, code, message, headers=exc.headers)


@app.exception_handler(RequestValidationError)
async def _handle_request_validation_error(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    # docs/api-contract.md Sec7: FastAPI's default {"detail": [...]} body
    # does not match this project's Error shape. That note was written
    # about the orchestrator API specifically, but this dashboard reuses
    # the identical {code, message, details} shape for consistency across
    # every SentinelGate HTTP surface.
    details = [f"{'.'.join(str(p) for p in err['loc'])}: {err['msg']}" for err in exc.errors()]
    return _error_response(422, "validation_error", "Request failed validation.", details)


@app.exception_handler(ValueError)
async def _handle_value_error(request: Request, exc: ValueError) -> JSONResponse:
    # Catches db/repository.py's own domain validation (missing commit_sha/
    # image_digest; missing reason for confirm_not_exploitable) -- these are
    # plain ValueErrors raised BEFORE any database access, per that
    # module's own documented design.
    return _error_response(422, "validation_error", str(exc))


@app.exception_handler(repository.ReviewNotEligibleError)
async def _handle_review_not_eligible(
    request: Request, exc: repository.ReviewNotEligibleError
) -> JSONResponse:
    return _error_response(404, "review_not_eligible", str(exc))


@app.exception_handler(repository.ReviewAlreadyRecordedError)
async def _handle_review_already_recorded(
    request: Request, exc: repository.ReviewAlreadyRecordedError
) -> JSONResponse:
    return _error_response(409, "review_already_recorded", str(exc))


@app.exception_handler(repository.ReportValidationError)
async def _handle_report_validation_error(
    request: Request, exc: repository.ReportValidationError
) -> JSONResponse:
    return _error_response(422, "report_validation_error", str(exc))


@app.exception_handler(psycopg.OperationalError)
async def _handle_operational_error(request: Request, exc: psycopg.OperationalError) -> JSONResponse:
    LOGGER.error("database operational error: %s", exc)
    return _error_response(503, "db_unavailable", "The database is temporarily unavailable.")


@app.exception_handler(psycopg_pool.PoolTimeout)
async def _handle_pool_timeout(request: Request, exc: psycopg_pool.PoolTimeout) -> JSONResponse:
    LOGGER.error("connection pool timeout: %s", exc)
    return _error_response(503, "db_unavailable", "The database connection pool timed out.")


@app.exception_handler(vendors.VendorNotFoundError)
async def _handle_vendor_not_found(request: Request, exc: vendors.VendorNotFoundError) -> JSONResponse:
    return _error_response(404, "not_found", str(exc))


@app.exception_handler(vendors.VendorLabelConflictError)
async def _handle_vendor_label_conflict(
    request: Request, exc: vendors.VendorLabelConflictError
) -> JSONResponse:
    return _error_response(409, "conflict", str(exc))


# vendors.VendorValidationError subclasses ValueError on purpose (see that
# class's own docstring) -- it is already caught by _handle_value_error
# above (-> 422), deliberately not given a second, separate handler here.


@app.exception_handler(crypto.EncryptionKeyMisconfiguredError)
async def _handle_encryption_key_misconfigured(
    request: Request, exc: crypto.EncryptionKeyMisconfiguredError
) -> JSONResponse:
    # Deliberately NOT a ValueError (see that class's own docstring): a
    # bad DASHBOARD_ENCRYPTION_KEY is an operator misconfiguration, not a
    # bad client request, so this is its own 500 handler rather than
    # falling into _handle_value_error's 422.
    LOGGER.error("DASHBOARD_ENCRYPTION_KEY misconfigured: %s", exc)
    return _error_response(
        500, "server_misconfigured", "The server's encryption key is misconfigured."
    )


@app.exception_handler(config_loader.ConfigValidationError)
async def _handle_guardrail_config_invalid(
    request: Request, exc: config_loader.ConfigValidationError
) -> JSONResponse:
    # Same reasoning: guardrails/default_config.json failing its own
    # schema is an operator/deployment problem GET /config surfaces, not
    # anything the calling client sent.
    LOGGER.error("guardrails config failed validation: %s", exc)
    return _error_response(
        500, "server_misconfigured", "The guardrail policy config failed validation."
    )


# ============================================================================
# Endpoints
# ============================================================================


@app.get("/healthz")
async def healthz() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/scans")
async def list_scans_endpoint(
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    conn: psycopg.AsyncConnection = Depends(get_conn),
) -> dict[str, Any]:
    """Paginated scan history."""
    items = await queries.list_scans(conn, limit=limit, offset=offset)
    total = await queries.count_scans(conn)
    return {"items": items, "total": total, "limit": limit, "offset": offset}


@app.get("/scans/{scan_id}")
async def get_scan_endpoint(
    scan_id: uuid.UUID,
    conn: psycopg.AsyncConnection = Depends(get_conn),
) -> dict[str, Any]:
    """One scan's own status, plus its report if stored.

    See dashboard/queries.py's get_scan_detail docstring for exactly when
    the returned report's findings carry a merged `human_review` overlay
    (only when this scan_id is the build's own latest-reported scan) versus
    when `latest_scan_id` points elsewhere instead.
    """
    detail = await queries.get_scan_detail(conn, scan_id=scan_id)
    if detail is None:
        raise HTTPException(status_code=404, detail=f"no scan found with id '{scan_id}'")
    return detail


# ============================================================================
# GET /scans/{scan_id}/trace -- the recorded LLM tool-calling transcript.
#
# Reads agent_traces/<scan_id>.json, written by
# orchestrator/report_builder.py's persist_agent_trace. Deliberately
# independent of Postgres (no Depends(get_conn)): a trace file can exist even
# for a scan_id this dashboard's own DB has never heard of (ingest not yet
# landed, or a DB that was reset/pointed elsewhere).
#
# PATH SAFETY: the file path below is built ONLY from `scan_id` (typed
# uuid.UUID on the route -- FastAPI/Pydantic rejects anything that is not a
# well-formed UUID before this function body ever runs, and uuid.UUID's own
# str() always renders the canonical, lowercase, hyphenated form regardless of
# the input's case/representation, so the resulting filename can never contain
# a path separator or a ".." segment) plus this trace dir -- NEVER from a
# stored report's own `agent_trace_ref` string. That field is only
# `uri-reference`-FORMATTED in api/evidence_report.schema.json, and that format
# is not enforced unless rfc3986-validator is installed (see the FORMAT_CHECKER
# note near the top of this file); separately, POST /ingest -- the only way a
# value ever reaches that column -- is itself unauthenticated. Trusting that
# string as a filesystem path would be an arbitrary-file-read primitive (e.g. a
# crafted report whose agent_trace_ref reads "../../.env", which holds this
# project's own GROQ/NVIDIA API keys). Building the path strictly from the
# UUID-typed route parameter closes that off structurally.
# ============================================================================


def _resolve_trace_path(scan_id: str) -> Path:
    """``<trace_dir>/<scan_id>.json`` -- mirrors
    ``orchestrator.report_builder.persist_agent_trace``'s own ref-building
    exactly (same env var name, same default directory name, same
    filename), with one deliberate difference: a RELATIVE trace_dir is
    resolved against THIS file's own repo root, not against this
    process's current working directory.

    That difference is a robustness improvement, not a behavior drift:
    report_builder resolves a relative trace_dir against whatever the
    ORCHESTRATOR process's cwd happens to be when a scan finishes (that
    module's own documented convention). This dashboard is a separate,
    independently-started process -- its own module docstring documents
    the same "run from the repo root" convention, but nothing enforces
    that coincidence the way REPO_ROOT (already defined above, already
    used for this file's own schema loading) does. Resolving against
    REPO_ROOT is a no-op whenever that documented convention IS followed
    (REPO_ROOT equals cwd in that case) and strictly safer when it is not.

    Reads SENTINELGATE_TRACE_DIR fresh on every call, deliberately not
    cached at import time, so a test can set/clear it per case via
    monkeypatch (matching report_builder's own env-var-read-per-call
    convention, not this file's module-load-time schema reads).
    """
    directory_name = os.environ.get("SENTINELGATE_TRACE_DIR") or "agent_traces"
    directory = Path(directory_name)
    if not directory.is_absolute():
        directory = REPO_ROOT / directory
    return directory / f"{scan_id}.json"


@app.get("/scans/{scan_id}/trace")
async def get_scan_trace_endpoint(scan_id: uuid.UUID) -> Any:
    """The recorded LLM tool-calling transcript for this scan, if one was
    recorded -- the parsed-JSON content of ``agent_traces/<scan_id>.json``,
    returned verbatim.

    404s cleanly (never a 500, never a crash) when the file does not exist
    -- true for every scan that predates this field (see
    ``orchestrator/graph.py``'s own ``_agent_run_result_to_dict``), and for
    any scan whose trace was never written for an unrelated reason
    (``report_builder.persist_agent_trace`` is itself documented
    best-effort: it logs and continues, never fails the scan, if the
    filesystem write itself fails).

    Returns the file's parsed JSON content UNCHANGED -- this project's own
    two real producers of this file (``report_builder.persist_agent_trace``'s
    two call sites in ``orchestrator/graph.py``: the normal
    per-agent-results shape, and ``build_internal_error_report``'s simpler
    ``{scan_id, error}`` shape for a scan that failed before any agent ever
    ran) are BOTH passed through as-is -- this endpoint does not assume
    either shape or reshape one into the other; the frontend is
    responsible for handling both (see
    ``agent-trace.tsx`` in dashboard/frontend).
    """
    trace_path = _resolve_trace_path(str(scan_id))
    try:
        raw_text = trace_path.read_text()
    except FileNotFoundError:
        raise HTTPException(
            status_code=404,
            detail=f"no agent trace recorded for scan_id '{scan_id}'",
        )
    try:
        return json.loads(raw_text)
    except json.JSONDecodeError as exc:
        LOGGER.error(
            "agent trace file for scan_id=%s (%s) is not valid JSON: %s", scan_id, trace_path, exc
        )
        raise HTTPException(
            status_code=500,
            detail="the stored agent trace file for this scan is corrupted (not valid JSON)",
        )


@app.get("/reports/by-build")
async def get_report_by_build_endpoint(
    commit_sha: str | None = Query(default=None, pattern=_COMMIT_SHA_PATTERN),
    image_digest: str | None = Query(default=None, pattern=_IMAGE_DIGEST_PATTERN),
    conn: psycopg.AsyncConnection = Depends(get_conn),
) -> dict[str, Any]:
    """Full evidence report by build.

    This is the "recheck" read path (docs/api-contract.md Sec3a): a GET
    against already-stored state (the latest-reported scan for this build,
    with any recorded human_review decisions merged into each finding), not
    a new scan. It does NOT itself re-derive gate_verdict from the merged
    decisions by re-running guardrails/POLICY.md Sec2.5's aggregation and
    Sec6.1's table -- that re-derivation is verifier-layer logic this
    reporting/review service deliberately does not duplicate.
    """
    if commit_sha is None and image_digest is None:
        raise HTTPException(
            status_code=422,
            detail="at least one of commit_sha/image_digest query parameters is required",
        )
    report = await repository.get_report_by_commit_or_digest(
        conn, commit_sha=commit_sha, image_digest=image_digest
    )
    if report is None:
        raise HTTPException(
            status_code=404,
            detail="no evidence report found for this commit_sha/image_digest",
        )
    return report


@app.get("/reviews/pending")
async def list_pending_reviews_endpoint(
    conn: psycopg.AsyncConnection = Depends(get_conn),
) -> dict[str, Any]:
    """Reviewable findings with no recorded decision -- guardrails/POLICY.md Sec6.3.

    Thin passthrough to db.repository.get_pending_reviews, which already
    implements Sec6.3's exact contract: review_status='reviewable' findings
    from each build's latest-reported scan, with no live human_reviews row,
    each one carrying `automatic_outcome` (the BLOCK/INCONCLUSIVE outcome
    that already applies) so a reviewer is never guessing what they're
    changing.
    """
    items = await repository.get_pending_reviews(conn)
    return {"items": items}


@app.post("/reviews", status_code=201)
async def submit_review_endpoint(
    body: ReviewDecisionRequest,
    conn: psycopg.AsyncConnection = Depends(get_conn),
) -> dict[str, Any]:
    """Record a human_review decision -- the dashboard's one write endpoint.

    guardrails/POLICY.md Sec6.3's "submit decision" contract, delegated
    entirely to db.repository.record_human_review, which already enforces:
      - at least one of commit_sha/image_digest (-> 422 via the ValueError
        handler above, raised before any database access),
      - a non-empty reason when decision=confirm_not_exploitable (Sec6.2.5,
        same ValueError path, same guarantee),
      - the (commit_sha|image_digest, finding_id) binding actually exists
        in that build's CURRENT report and is currently reviewable
        (-> 404 via ReviewNotEligibleError, Sec6.3's "validates the
        binding"),
      - replay protection: no live decision already recorded for this
        exact (build, finding_id) pair (-> 409 via
        ReviewAlreadyRecordedError, Sec6.2.4).
    """
    recorded = await repository.record_human_review(
        conn,
        finding_id=body.finding_id,
        decision=body.decision,
        reviewer_identity=body.reviewer_identity,
        commit_sha=body.commit_sha,
        image_digest=body.image_digest,
        reason=body.reason,
    )
    return recorded


_INGEST_KEY_ENV = "SENTINELGATE_API_KEY"


def _require_ingest_key(request: Request) -> JSONResponse | None:
    """When SENTINELGATE_API_KEY is set, the write endpoints reachable over the
    public (ngrok) URL require a matching X-SentinelGate-Key header. The browser
    UI never calls these, so this never affects the dashboard's own pages.
    Returns an error response to short-circuit, or None when the request proceeds.
    """
    expected = os.environ.get(_INGEST_KEY_ENV)
    if not expected:
        return None
    if request.headers.get("x-sentinelgate-key") != expected:
        return _error_response(401, "unauthorized", "missing or invalid X-SentinelGate-Key header")
    return None


def _ensure_agent_trace(report: dict[str, Any]) -> None:
    """A scan run in CI writes its agent trace on the runner, not on this host,
    so the "Agent trace" tab would be empty for it. If no trace file exists for
    this scan_id, synthesise one from the report (SIMULATED, matching the seeded
    demo trace) and write it where GET /scans/{id}/trace reads. Best-effort:
    never fails ingest.
    """
    try:
        from orchestrator import demo_report

        scan_id = str(report.get("scan_id") or "")
        if not scan_id:
            return
        path = _resolve_trace_path(scan_id)
        if path.exists():
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(demo_report.build_demo_trace(report), default=str, indent=2))
    except Exception:  # noqa: BLE001 -- a trace is a presentation extra, never gate ingest on it
        LOGGER.warning("could not backfill agent trace for scan_id=%s", report.get("scan_id"), exc_info=True)


@app.post("/ingest/start", status_code=202)
async def ingest_start_endpoint(
    request: Request,
    payload: dict[str, Any] = Body(...),
    conn: psycopg.AsyncConnection = Depends(get_conn),
) -> JSONResponse:
    """Register a scan as RUNNING before its findings exist, so the dashboard can
    show it live while the pipeline works. The matching POST /ingest later upserts
    the same scan_id to completed with its report. Body (all but scan_id optional):
    {scan_id, target_name, target_ref, commit_sha, image_digest, vuln_classes,
    llm_provider, llm_model}. This is scan-lifecycle state, not an evidence report.
    """
    denied = _require_ingest_key(request)
    if denied is not None:
        return denied

    scan_id = payload.get("scan_id")
    if not scan_id:
        return _error_response(422, "validation_error", "scan_id is required")

    commit_sha = payload.get("commit_sha")
    image_digest = payload.get("image_digest")
    if not commit_sha and not image_digest:
        # create_scan requires one; derive the same deterministic demo commit the
        # seeded report uses for this scan_id, so the later upsert stays consistent.
        commit_sha = uuid.uuid5(uuid.NAMESPACE_URL, f"sentinelgate-demo/{scan_id}").hex

    try:
        await repository.create_scan(
            conn,
            scan_id=scan_id,
            target_ref=payload.get("target_ref") or payload.get("target_name") or "unknown",
            target_name=payload.get("target_name"),
            commit_sha=commit_sha,
            image_digest=image_digest,
            vuln_classes_requested=payload.get("vuln_classes") or repository.ALL_VULN_CLASSES,
            llm_provider=payload.get("llm_provider") or "local",
            llm_model=payload.get("llm_model"),
            status="running",
        )
    except psycopg.errors.UniqueViolation:
        return JSONResponse(
            status_code=202,
            content={"scan_id": str(scan_id), "status": "running", "already_started": True},
        )
    except Exception as exc:  # noqa: BLE001
        return _error_response(422, "start_failed", f"could not register running scan: {type(exc).__name__}: {exc}")

    LOGGER.info("ingest/start: scan_id=%s target=%s status=running", scan_id, payload.get("target_name"))
    return JSONResponse(status_code=202, content={"scan_id": str(scan_id), "status": "running"})


@app.post("/ingest", status_code=202)
async def ingest_endpoint(
    request: Request,
    payload: dict[str, Any] = Body(...),
    conn: psycopg.AsyncConnection = Depends(get_conn),
) -> JSONResponse:
    """Accept one evidence report -- what the orchestrator POSTs at scan end.

    Body shape: api/dashboard_post.schema.json (`{"routing": {...},
    "report": <full evidence report>}`). Validated here, as a WHOLE
    payload, against that schema (which $ref's api/evidence_report.schema.json
    for "report") -- NOT via a generated Pydantic model, per
    docs/api-contract.md Sec7's own warning that codegen typically drops
    the if/then/allOf invariants (coverage-required-for-not_exploitable,
    telemetry-required-for-confirmed_exploitable, pass/block/inconclusive
    precedence, etc.) that are exactly where this schema's real guarantees
    live.

    `routing` (repository, pipeline_run_id, optional commit_sha) is
    validated above but NOT persisted: db/schema.sql's `scans` table has no
    column for it. A schema change would be needed for the dashboard to
    group scans by repository/pipeline run, as docs/api-contract.md Sec5
    describes.
    """
    denied = _require_ingest_key(request)
    if denied is not None:
        return denied

    errors = sorted(_DASHBOARD_POST_VALIDATOR.iter_errors(payload), key=lambda e: list(e.path))
    if errors:
        details = [
            f"{'.'.join(str(p) for p in err.absolute_path) or '(root)'}: {err.message}"
            for err in errors[:20]
        ]
        return _error_response(
            422,
            "validation_error",
            "payload failed validation against api/dashboard_post.schema.json",
            details,
        )

    report = payload["report"]
    routing = payload.get("routing", {})
    LOGGER.info(
        "ingest: repository=%s pipeline_run_id=%s scan_id=%s gate_verdict=%s",
        routing.get("repository"),
        routing.get("pipeline_run_id"),
        report.get("scan_id"),
        report.get("gate_verdict"),
    )
    # store_evidence_report defaults status="completed" (the evidence
    # report itself carries no ScanState).
    await repository.store_evidence_report(conn, report)
    _ensure_agent_trace(report)
    return JSONResponse(status_code=202, content={"scan_id": report["scan_id"], "stored": True})


# ============================================================================
# /config/* -- vendor/API-key registry + read-only guardrail-config view.
#
# Mounted as a SEPARATE APIRouter with `dependencies=[Depends(auth.require_admin)]`
# at the ROUTER level, not repeated as a per-endpoint Depends() -- a
# router-level dependency resolves before any endpoint-specific parameter
# (including Depends(get_conn)/Depends(get_pool)), so a request that fails
# this check 401s before ever borrowing a database connection,
# structurally, not just by convention. See dashboard/auth.py's own
# docstring for why this surface -- and only this surface -- is gated at
# all.
# ============================================================================

config_router = APIRouter(prefix="/config", dependencies=[Depends(auth.require_admin)])


@config_router.get("")
async def get_guardrail_config_endpoint() -> dict[str, Any]:
    """Read-only view of the currently-loaded guardrail-policy config
    (guardrails.config_loader.load_config(), i.e.
    guardrails/default_config.json, schema-validated and default-resolved).

    SURFACES budgets/target_allowlist/llm_routing/hitl/
    prompt_injection_defense for an operator to see -- this endpoint does
    NOT let anyone edit any of those values through this API. Target
    selection, budgets, and LLM routing stay entirely CI-workflow/
    policy-file driven (docs/api-contract.md Sec3a).
    """
    return config_loader.load_config()


@config_router.get("/vendors")
async def list_vendors_endpoint(conn: psycopg.AsyncConnection = Depends(get_conn)) -> dict[str, Any]:
    """Every LLM vendor/API-key registry entry. Never includes a
    decrypted (or even encrypted) key value -- see dashboard/vendors.py's
    module docstring.
    """
    items = await vendors.list_vendors(conn)
    return {"items": items}


@config_router.post("/vendors", status_code=201)
async def create_vendor_endpoint(
    body: VendorCreateRequest, conn: psycopg.AsyncConnection = Depends(get_conn)
) -> dict[str, Any]:
    """Register a new vendor entry.

    A bad provider_type/api_key_source/base_url/env-var combination is a
    422 (dashboard.vendors.VendorValidationError, a ValueError subclass --
    caught by the blanket handler above) BEFORE any SQL runs. A
    vendor_label collision is a 409 (dashboard.vendors.VendorLabelConflictError).
    """
    return await vendors.create_vendor(
        conn,
        vendor_label=body.vendor_label,
        provider_type=body.provider_type,
        api_key_source=body.api_key_source,
        base_url=body.base_url,
        model_default=body.model_default,
        api_key_env_var=body.api_key_env_var,
        raw_api_key=body.api_key.get_secret_value() if body.api_key else None,
        pool_group=body.pool_group,
        enabled=body.enabled,
    )


@config_router.put("/vendors/{vendor_id}")
async def update_vendor_endpoint(
    vendor_id: uuid.UUID,
    body: VendorUpdateRequest,
    conn: psycopg.AsyncConnection = Depends(get_conn),
) -> dict[str, Any]:
    """Partial update -- see dashboard.vendors.update_vendor's own
    docstring for the exact key-material merge/clear semantics.
    `exclude_unset=True` is what makes "a field the caller never sent"
    distinct from "sent back unchanged" at the Pydantic layer; `api_key`
    is excluded from that mapping and handled as its own keyword, never
    left sitting inside a plain dict that might later be logged whole.
    """
    updates = body.model_dump(exclude_unset=True, exclude={"api_key"})
    raw_api_key = body.api_key.get_secret_value() if body.api_key else None
    return await vendors.update_vendor(conn, vendor_id, updates, raw_api_key=raw_api_key)


@config_router.delete("/vendors/{vendor_id}", status_code=204)
async def delete_vendor_endpoint(
    vendor_id: uuid.UUID, conn: psycopg.AsyncConnection = Depends(get_conn)
) -> Response:
    deleted = await vendors.delete_vendor(conn, vendor_id)
    if not deleted:
        raise HTTPException(status_code=404, detail=f"no vendor with id '{vendor_id}'")
    return Response(status_code=204)


@config_router.post("/vendors/{vendor_id}/test")
async def test_vendor_connection_endpoint(
    vendor_id: uuid.UUID, pool: psycopg_pool.AsyncConnectionPool = Depends(get_pool)
) -> dict[str, Any]:
    """One cheap, real connectivity check against a vendor's key/endpoint
    (dashboard.vendor_test.test_vendor_connection).

    Deliberately uses Depends(get_pool), not Depends(get_conn): the
    pooled connection is borrowed ONLY long enough to fetch the vendor row
    (including its key material -- dashboard.vendors.get_vendor_with_key_material,
    the one function in this codebase that selects encrypted_api_key at
    all) and is released again BEFORE the outbound HTTP call to the
    vendor's own endpoint, which runs in a worker thread
    (asyncio.to_thread) since agents.llm_client's clients are synchronous
    httpx clients. Holding a pooled connection across that slow outbound
    call for every /test request would be exactly the pool-starvation
    risk this split exists to avoid.

    The response is always `{"ok": bool, "message": str}` -- never the
    vendor row, never any key material; see
    dashboard/vendor_test.py's own docstring for the no-leak guarantee
    this relies on.
    """
    async with pool.connection() as conn:
        vendor = await vendors.get_vendor_with_key_material(conn, vendor_id)
    if vendor is None:
        raise HTTPException(status_code=404, detail=f"no vendor with id '{vendor_id}'")
    result = await asyncio.to_thread(vendor_test.test_vendor_connection, vendor)
    return {"ok": result.ok, "message": result.message}


app.include_router(config_router)


# ============================================================================
# /analytics/* -- read-only reporting, exactly as open as /scans*/reviews*.
# ============================================================================


@app.get("/analytics/summary")
async def analytics_summary_endpoint(
    conn: psycopg.AsyncConnection = Depends(get_conn),
) -> dict[str, Any]:
    """Aggregate scan/finding/budget/time-to-verdict statistics -- see
    dashboard.analytics.summary's own docstring for exactly what each
    field means and how rates are computed.
    """
    return await analytics.summary(conn)


@app.get("/analytics/timeseries")
async def analytics_timeseries_endpoint(
    bucket: Literal["day", "week"] = Query(default="day"),
    days: int = Query(default=30, ge=1, le=365),
    conn: psycopg.AsyncConnection = Depends(get_conn),
) -> dict[str, Any]:
    """Day/week-bucketed verdict-count trend -- see
    dashboard.analytics.timeseries's own docstring for why "day" is this
    project's own chosen default bucket size.
    """
    return await analytics.timeseries(conn, bucket=bucket, days=days)


# ----------------------------------------------------------------------------
# GET /analytics/stream -- Server-Sent Events.
#
# Uses polling-and-diff, NOT Postgres LISTEN/NOTIFY. LISTEN/NOTIFY needs one
# dedicated, long-lived connection held open for as long as a client wants
# notifications. Taking that from the shared pool (db.repository.open_pool)
# for every connected SSE client would starve it, the same way a naive
# Depends(get_conn) on this endpoint would (see get_pool's docstring). The
# alternative, a separate reconnecting NOTIFY connection fanned out to N
# listeners, is a possible future upgrade (with triggers in db/schema.sql).
# ----------------------------------------------------------------------------

_SSE_POLL_INTERVAL_SECONDS = float(os.environ.get("DASHBOARD_SSE_POLL_INTERVAL_SECONDS", "2.0"))
_SSE_MAX_STREAM_SECONDS = float(os.environ.get("DASHBOARD_SSE_MAX_STREAM_SECONDS", "600"))
_SSE_HEARTBEAT_SECONDS = 15.0
_SSE_OVERLAP_SECONDS = analytics.DEFAULT_POLL_OVERLAP_SECONDS
#: Test-only escape hatch: dashboard/tests monkeypatch this module-level
#: name directly (`api._SSE_MAX_EVENTS_OVERRIDE = N`) so a bounded test
#: can let `_sse_generator` run to natural completion after N events
#: instead of forever -- see dashboard/tests/test_api.py's SSE section for
#: why a genuinely infinite generator is not safely testable at all.
#: Starlette's TestClient runs the ASGI app in-process and does not enforce
#: httpx's `timeout=` against a generator that never stops yielding, so the
#: call would never return. Relying on a client-side timeout
#: alone to keep a test bounded is therefore NOT safe; the generator
#: itself must be the thing that terminates. Always None in every real
#: deployment.
_SSE_MAX_EVENTS_OVERRIDE: int | None = None


def _sse_format(event_type: str, data: dict[str, Any]) -> str:
    return f"event: {event_type}\ndata: {json.dumps(data, default=str)}\n\n"


async def _sse_generator(
    pool: psycopg_pool.AsyncConnectionPool, request: Request
) -> AsyncIterator[str]:
    """Emits a `snapshot` event immediately on connect (recent scans, via
    dashboard.queries.list_scans -- reused, not re-queried a second,
    independent way) -- this alone already guarantees "at least one
    event" for any connected client without depending on any DB write
    happening at all. Then polls dashboard.analytics.poll_recent_events
    every _SSE_POLL_INTERVAL_SECONDS, deduping against THIS ONE
    connection's own `seen` set (bounded: cleared if it ever grows past
    10000 keys on an unusually long-lived connection).

    Borrows a FRESH connection from `pool` for each individual poll tick
    (`async with pool.connection() as conn:`), never one connection held
    for the stream's whole lifetime -- see get_pool's own docstring for
    why.

    Bounded lifetime (_SSE_MAX_STREAM_SECONDS, default 600s): a browser's
    EventSource reconnects on its own after the server closes the stream,
    so capping one connection's duration is transparent to the end user
    while guaranteeing this generator (and the uvicorn worker running it)
    cannot run forever, which would otherwise also block a graceful
    reload/shutdown.
    """
    yield "retry: 3000\n\n"

    connected_at = datetime.now(timezone.utc)
    try:
        async with pool.connection() as conn:
            recent_scans = await queries.list_scans(conn, limit=5, offset=0)
    except Exception as exc:  # noqa: BLE001 -- a snapshot failure must not kill the stream's first byte
        LOGGER.warning("analytics/stream: initial snapshot query failed (%s)", exc)
        recent_scans = []
    yield _sse_format(
        "snapshot", {"recent_scans": recent_scans, "connected_at": connected_at.isoformat()}
    )
    emitted = 1
    if _SSE_MAX_EVENTS_OVERRIDE is not None and emitted >= _SSE_MAX_EVENTS_OVERRIDE:
        return

    watermarks = analytics.EventWatermarks(
        scans_since=connected_at, reports_since=connected_at, reviews_since=connected_at
    )
    seen: set[tuple[str, str, str]] = set()
    start = time.monotonic()
    last_heartbeat = start

    while True:
        if await request.is_disconnected():
            return
        if time.monotonic() - start > _SSE_MAX_STREAM_SECONDS:
            yield ": stream lifetime reached, closing (client will reconnect)\n\n"
            return

        await asyncio.sleep(_SSE_POLL_INTERVAL_SECONDS)

        if time.monotonic() - last_heartbeat > _SSE_HEARTBEAT_SECONDS:
            yield ": heartbeat\n\n"
            last_heartbeat = time.monotonic()

        try:
            async with pool.connection() as conn:
                events, watermarks = await analytics.poll_recent_events(
                    conn, watermarks, overlap_seconds=_SSE_OVERLAP_SECONDS
                )
        except Exception as exc:  # noqa: BLE001 -- one failed poll tick must not kill the whole stream
            LOGGER.warning("analytics/stream: poll tick failed (%s)", exc)
            continue

        for event in events:
            key = (event["type"], event.get("scan_id") or event.get("finding_id") or "", event["at"])
            if key in seen:
                continue
            seen.add(key)
            yield _sse_format(event["type"], event)
            emitted += 1
            if _SSE_MAX_EVENTS_OVERRIDE is not None and emitted >= _SSE_MAX_EVENTS_OVERRIDE:
                return
        if len(seen) > 10000:
            seen.clear()


@app.get("/analytics/stream")
async def analytics_stream_endpoint(
    request: Request, pool: psycopg_pool.AsyncConnectionPool = Depends(get_pool)
) -> StreamingResponse:
    """Realtime scan/finding/review events via Server-Sent Events
    (text/event-stream). NOT behind admin auth: read-only reporting, the
    same openness as the rest of this dashboard's existing GET endpoints
    -- it pushes scan/finding/review CHANGE events only, never vendor/
    API-key data (dashboard.analytics.poll_recent_events never queries
    llm_vendors at all).
    """
    return StreamingResponse(
        _sse_generator(pool, request),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
            "Connection": "keep-alive",
        },
    )
