"""api/main.py -- the SentinelGate orchestrator API (FastAPI), implementing api/openapi.yaml for
real: POST /scans, GET /scans/{scan_id}, GET /scans/{scan_id}/evidence.

Ground truth this module implements, read in full before writing any of this, not assumed:
  - api/openapi.yaml                (the three endpoints, ScanCreateRequest/ScanStatus/Error --
                                      this module validates against the REAL file, via the SAME
                                      jsonschema Registry/Resource pattern
                                      tests/unit/test_api_contract.py already uses, never a
                                      generated/Pydantic model -- docs/api-contract.md Sec7's
                                      "don't trust generated models alone" applies to THIS
                                      module by name)
  - api/evidence_report.schema.json (via orchestrator.report_builder, which self-validates
                                      every report before this module ever serves it)
  - api/dashboard_post.schema.json  (the shape this module POSTs to ``dashboard_report_url``)
  - docs/api-contract.md Sec1/Sec4/Sec6/Sec7
  - guardrails/budgets.py           (``resolve_budget_override``/``resolve_confidence_bounds`` --
                                      the per-request override precedence this module enforces
                                      BEFORE a scan is ever created, not inside the scan)
  - guardrails/allowlist.py         (``AllowlistEntry``/``parse_allowlist_entries`` -- this
                                      module resolves ``target.ref`` to a ``target_id`` BEFORE
                                      enqueueing a scan; ``orchestrator.graph``'s own
                                      ``resolve_target`` node re-checks the SAME target_id
                                      against the allowlist again, independently, as defense in
                                      depth once the scan actually runs)

BACKEND SHAPE (docs/api-contract.md Sec6's own note, restated here because it drives real design
decisions in this file): this backend is ephemeral, spun up by the CLI/Docker image for the
lifetime of ONE scan, not a shared multi-tenant service. Scan state is a plain in-process dict,
guarded by one ``asyncio.Lock`` -- no Postgres/Redis dependency here (that would make this an
accidentally-durable service, which it explicitly is not; the durable system of record, when one
is configured at all, is the separate dashboard via ``dashboard_report_url``).

KEY DESIGN DECISIONS MADE IN THIS FILE, STATED EXPLICITLY (flagged in this task's final response
too, not just here):

  1. **Resolving `target.ref`/`target.name` to a `target_id` has no documented contract
     anywhere this module could read.** ``api/openapi.yaml``'s own words: "[ref] may be a
     filesystem path ... or a pre-registered target id. Resolved by the backend" -- but no file
     in this repo specifies HOW. ``guardrails/allowlist.py``'s own module docstring flags the
     adjacent, still-open question of reconciling this plain-JSON allowlist with a future
     DB-backed ``target_allowlist`` table another agent was building. This module's own,
     explicit, documented heuristic (see ``_resolve_target_id``): an exact match against a known
     ``target_id``, else a whole-word, case-insensitive match of a known ``target_id`` inside
     ``ref``/``name`` (covers both this repo's real example configs --
     ``./sandbox/juice-shop/docker-compose.fragment.yml`` and an equivalent dvwa path). Ambiguous
     or no match -> `404 target_not_found`. Flagged as an assumption, not silently decided.
  2. **At least one of `commit_sha`/`image_digest` is required by THIS endpoint, not just by the
     eventual report.** ``api/openapi.yaml``'s own note says supplying neither "on a run where
     the CI environment also can't supply one is an internal_error" -- but
     ``api/evidence_report.schema.json`` requires at least one UNCONDITIONALLY, with no
     internal_error carve-out (a report literally cannot be schema-valid without one). Rather
     than ever attempt to build a doomed, structurally-unvalidatable report, this endpoint
     rejects such a request with `422` before a scan is ever created -- the CLI is expected to
     resolve one from the CI environment (``GITHUB_SHA``) or a local ``git rev-parse`` BEFORE
     calling this endpoint (see ``cli.py``). Flagged as a resolved ambiguity, same as every prior
     agent on this project has done for a genuine contract gap.
  3. **A `RoutingPolicyViolation` from `guardrails.llm_routing.route_content` IS a `422` here --
     checked explicitly, before a scan is ever created.** An earlier draft of this module treated
     this as a graceful "stay local" fallback, reasoning (wrongly) that
     ``agents.base.ExploitAgent.run()`` already falls back to local when this is raised. Verified
     directly against that real function, not assumed: it does NOT fall back to local -- its own
     ``except (RoutingPolicyViolation, ValueError)`` branch ends the run immediately with
     ``stopped_reason="llm_error"``/``inconclusive_reason="internal_error"`` and an EMPTY
     transcript (confirmed live: phase 1's baseline coverage still sends, phase 2 -- the entire
     adaptive LLM investigation -- never runs at all). Accepting such a request with `201` would
     silently run a phase-1-only scan whenever BYOK cloud is requested but not enabled, with no
     signal to the caller that the adaptive phase was skipped entirely. This endpoint now calls
     ``route_content`` itself, with this scan's actual ``llm``/the deployed
     ``llm_routing.cloud_opt_in`` policy, and maps `RoutingPolicyViolation`/`ValueError` to `422`
     -- the same precedence-violation treatment as the budget/confidence checks above.
     ``orchestrator.report_builder.resolve_llm_run_info`` keeps its OWN, separate catch-and-
     report-local fallback (needed for ``orchestrator.graph.build_internal_error_report``'s
     last-resort path, which has no request-validation context to reject anything) -- that
     fallback should now be unreachable via the normal `POST /scans` path, precisely because this
     endpoint rejects the same condition earlier.
  4. **The dashboard POST happens BEFORE this scan's status flips to terminal**, not after --
     so a CLI that shuts its own server down the instant it observes a terminal `GET /scans/{id}`
     can never race ahead of an in-flight dashboard delivery attempt (docs/api-contract.md Sec4's
     delivery-failure rule is unaffected either way: the gate decision was already final the
     moment the scan's own run finished, before this POST is even attempted).
  5. **`route_content`'s `acknowledged_at` argument is read straight off this request's own
     `llm.raw_content_tradeoff_acknowledged_at` -- it is NEVER synthesized by this module any
     more.** An earlier draft of this module (when `api/openapi.yaml`'s `LlmConfig` had no
     companion timestamp field for `raw_content_tradeoff_acknowledged` at all) used this scan's
     own `POST /scans`-received timestamp (`record.created_at`) as a documented, flagged,
     best-effort stand-in -- harmless at the time because `guardrails/default_config.json` had
     `llm_routing.cloud_opt_in.enabled=false`, making the whole raw-content-to-cloud path dead
     code. Now that cloud opt-in for `planning_and_raw_content` is enabled by default (a
     GitHub-hosted validation runner has no local Ollama to fall back to), that stand-in would
     have become live and wrong: it recorded when this backend happened to receive the HTTP
     request, not when the caller actually set the acknowledgment flag. `api/openapi.yaml`'s own
     `allOf` now requires `raw_content_tradeoff_acknowledged_at` whenever
     `raw_content_tradeoff_acknowledged=true` (enforced by `_SCAN_CREATE_VALIDATOR.iter_errors`
     above, before either `route_content` call site below ever runs), so there is a real value to
     read and nothing left for this module to invent. Both call sites below -- the `POST /scans`
     pre-check and `_run_scan_background`'s own `ScanRequestParams.acknowledged_at` -- now read
     the same real field directly.
  6. **`app.state.dom_checker` now defaults to a REAL headless-browser check, not a no-op.**
     `orchestrator.graph.run_scan`'s own `dom_checker` parameter has always existed as an
     injectable seam (`orchestrator/tests/test_graph.py` exercises it), but until now this
     module never passed anything for it at all, so a real `POST /scans` run's own
     `dom_results_by_class` was always `{}` -- meaning `verifier.verify.counts_as_confirmation`
     could never confirm any of `agents/payloads/xss.py`'s six templates (every one of them
     declares `dom_script_executed`), no matter how real the underlying XSS was. This module now
     passes `orchestrator.dom_verification.dom_checker_for_scan` by default (see that module's
     own docstring for the real Playwright wiring and its documented, flagged limitations) --
     safe to leave on unconditionally in every environment, including one with no browser/
     mitmproxy at all: `verifier.playwright_check.check_dom_script_executed`'s own never-raise,
     degrade-to-`"unavailable"` contract means a missing browser/unreachable proxy/target
     degrades this to exactly the same no-real-evidence shape as before, never a crash and never
     a false claim.

Run (standalone): uvicorn api.main:app --host 0.0.0.0 --port 8000
Run tests: python3 -m pytest api/tests/test_main.py -v

PORT CONVENTION (resolved -- an earlier draft of this module collided with mitmproxy on 8080,
flagged in this project's to-do.md pending an owner decision; now fixed at the three
documentation sources, no code changed since none hardcoded a port): this API's own standalone
default is **8000**, matching ``api/openapi.yaml``'s ``servers:`` entry. The mitmproxy egress
bridge keeps **8080** (``agents/base.py``'s ``DEFAULT_PROXY_URL``, ``docker-compose.yml``'s own
published port). The dashboard keeps **8090** (``dashboard/api.py``, and ``sentinelgate.yml``'s
example ``dashboard_report_url``). All three can now run on the same host simultaneously.
``cli.py`` is unaffected either way -- it always picks its own OS-assigned free port for ITS
short-lived server instance, regardless of this module's standalone default.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import httpx
import yaml
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012
from starlette.exceptions import HTTPException as StarletteHTTPException

import agents as agents_pkg
from agents.base import TargetConfig
from guardrails import config_loader
from guardrails.allowlist import AllowlistEntry, parse_allowlist_entries
from guardrails.budgets import PolicyPrecedenceViolation, resolve_budget_override, resolve_confidence_bounds
from guardrails.llm_routing import RoutingPolicyViolation, route_content

from orchestrator import dom_verification, graph

logger = logging.getLogger("sentinelgate.api.main")

REPO_ROOT = Path(__file__).resolve().parent.parent
API_DIR = REPO_ROOT / "api"

# ---------------------------------------------------------------------------
# Schema/spec loading -- same Registry/Resource pattern as tests/unit/test_api_contract.py, not
# a generated model (docs/api-contract.md Sec7).
# ---------------------------------------------------------------------------

_EVIDENCE_SCHEMA: dict[str, Any] = json.loads((API_DIR / "evidence_report.schema.json").read_text())
_OPENAPI_DOC: dict[str, Any] = yaml.safe_load((API_DIR / "openapi.yaml").read_text())

_EVIDENCE_RESOURCE = Resource.from_contents(_EVIDENCE_SCHEMA)
_OPENAPI_RESOURCE = Resource.from_contents(_OPENAPI_DOC, default_specification=DRAFT202012)
_EVIDENCE_FILE_URI = (API_DIR / "evidence_report.schema.json").as_uri()
_OPENAPI_FILE_URI = (API_DIR / "openapi.yaml").as_uri()

_REGISTRY = Registry().with_resources(
    [
        (_EVIDENCE_SCHEMA["$id"], _EVIDENCE_RESOURCE),
        (_EVIDENCE_FILE_URI, _EVIDENCE_RESOURCE),
        (_OPENAPI_FILE_URI, _OPENAPI_RESOURCE),
    ]
)
_FORMAT_CHECKER = Draft202012Validator.FORMAT_CHECKER

_SCAN_CREATE_VALIDATOR = Draft202012Validator(
    {"$ref": f"{_OPENAPI_FILE_URI}#/components/schemas/ScanCreateRequest"},
    registry=_REGISTRY, format_checker=_FORMAT_CHECKER,
)

# ---------------------------------------------------------------------------
# Guardrail policy / allowlist -- loaded once at import time (an invalid/missing config file is
# a startup-time operator error, not a per-request condition).
# ---------------------------------------------------------------------------

GUARDRAIL_CONFIG: dict[str, Any] = config_loader.load_config()
ALLOWLIST_ENTRIES: list[AllowlistEntry] = parse_allowlist_entries(GUARDRAIL_CONFIG["target_allowlist"])
ALLOWLIST_BY_ID: dict[str, AllowlistEntry] = {e.target_id: e for e in ALLOWLIST_ENTRIES}

#: Real image tags this project's own sandbox Compose fragments declare (sandbox/juice-shop/
#: docker-compose.fragment.yml, sandbox/dvwa/docker-compose.fragment.yml) -- read directly from
#: those files, not guessed, for the evidence report's sandbox_isolation.targets field.
TARGET_IMAGE_REFS: dict[str, str] = {
    "juice-shop": "bkimminich/juice-shop:v20.3.0",
    "dvwa": "ghcr.io/digininja/dvwa:latest",
}

DEFAULT_VULN_CLASSES: tuple[str, ...] = ("sqli", "xss", "rce", "upload_traversal")

#: telemetry/mitmproxy's flow-log volume has no documented host bind-mount path, and Docker is
#: not running in this task's environment at all -- configurable so a real deployment that DOES
#: mount it can point here; orchestrator.graph degrades this to a correctly-conservative
#: telemetry_failure (never a silent false PASS) when unset -- see that module's own docstring.
FLOWS_ROOT_ENV = "SENTINELGATE_FLOWS_ROOT"


# ---------------------------------------------------------------------------
# In-memory scan store -- this backend is ephemeral and single-tenant (docs/api-contract.md
# Sec6); no Postgres/Redis dependency here by design.
# ---------------------------------------------------------------------------


@dataclass
class ScanRecord:
    scan_id: str
    status: str  # "queued" | "running" | "completed" | "failed"
    target: dict[str, Any]
    vuln_classes: list[str]
    created_at: datetime
    request_body: dict[str, Any] = field(default_factory=dict)
    target_id: str = ""
    confidence_bounds: dict[str, float] = field(default_factory=dict)
    started_at: Optional[datetime] = None
    finished_at: Optional[datetime] = None
    gate_verdict: Optional[str] = None
    error: Optional[dict[str, Any]] = None
    report: Optional[dict[str, Any]] = None


_SCAN_STORE: dict[str, ScanRecord] = {}
_STORE_LOCK = asyncio.Lock()

#: Standard asyncio guidance: a Task returned by asyncio.create_task() with no other strong
#: reference can be garbage-collected before it completes, silently dropping it. Every
#: background scan task is kept here until its own done-callback discards it.
_BACKGROUND_TASKS: set[asyncio.Task] = set()


def _iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _scan_status_dict(record: ScanRecord) -> dict[str, Any]:
    terminal = record.status in ("completed", "failed")
    return {
        "scan_id": record.scan_id,
        "status": record.status,
        "gate_verdict": record.gate_verdict,
        "target": record.target,
        "vuln_classes": record.vuln_classes,
        "error": record.error,
        "created_at": _iso(record.created_at),
        "started_at": _iso(record.started_at) if record.started_at else None,
        "finished_at": _iso(record.finished_at) if record.finished_at else None,
        "evidence_url": f"/scans/{record.scan_id}/evidence" if terminal else None,
    }


# ---------------------------------------------------------------------------
# target.ref/name -> target_id resolution -- see module docstring's decision (1).
# ---------------------------------------------------------------------------


def _resolve_target_id(ref: str, name: Optional[str]) -> Optional[str]:
    haystacks = [h for h in (ref, name) if h]
    candidates = set(ALLOWLIST_BY_ID)

    for haystack in haystacks:
        if haystack in candidates:
            return haystack

    for haystack in haystacks:
        matches = sorted(
            tid for tid in candidates if re.search(rf"\b{re.escape(tid.lower())}\b", haystack.lower())
        )
        if len(matches) == 1:
            return matches[0]

    return None


# ---------------------------------------------------------------------------
# Error responses -- docs/api-contract.md Sec7: every error body matches this contract's own
# {code, message, details} Error shape, never FastAPI's default {"detail": [...]}.
# ---------------------------------------------------------------------------


def _error_body(code: str, message: str, details: Optional[list[str]] = None) -> dict[str, Any]:
    body: dict[str, Any] = {"code": code, "message": message}
    if details:
        body["details"] = details
    return body


def _error_response(status_code: int, code: str, message: str, details: Optional[list[str]] = None) -> JSONResponse:
    return JSONResponse(status_code=status_code, content=_error_body(code, message, details))


# ---------------------------------------------------------------------------
# App
# ---------------------------------------------------------------------------

app = FastAPI(
    title="SentinelGate API",
    version="0.1.0",
    description="Local, per-scan SentinelGate orchestrator API -- see api/openapi.yaml.",
)

#: Overridable in tests (app.state.agent_builder = lambda vc: fake) so api/tests/test_main.py
#: can exercise the real HTTP surface end to end without a real LLM/HTTP/Ollama dependency.
app.state.agent_builder = None
#: Overridable in tests for the same reason -- a fast fake replacing orchestrator.graph.run_scan.
app.state.run_scan_fn = graph.run_scan
app.state.flows_root = os.environ.get(FLOWS_ROOT_ENV)
#: Overridable in tests for the same reason -- a fast fake replacing a real headless-browser DOM
#: check. Real by default (see this module's own docstring, decision 6): wiring this in for a
#: real scan is this task's whole point, and it is safe to leave on unconditionally -- it
#: degrades to no real evidence, never a crash, whenever Playwright/its browser binaries/the
#: target/mitmproxy are not actually reachable (verifier.playwright_check's own documented
#: contract).
app.state.dom_checker = dom_verification.dom_checker_for_scan


@app.exception_handler(RequestValidationError)
async def _handle_request_validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
    details = [f"{'.'.join(str(p) for p in err['loc'])}: {err['msg']}" for err in exc.errors()]
    return _error_response(422, "validation_error", "Request failed validation.", details)


_STATUS_CODE_NAMES = {404: "scan_not_found", 422: "validation_error", 503: "queue_unavailable"}


@app.exception_handler(StarletteHTTPException)
async def _handle_http_exception(request: Request, exc: StarletteHTTPException) -> JSONResponse:
    code = _STATUS_CODE_NAMES.get(exc.status_code, "error")
    message = exc.detail if isinstance(exc.detail, str) else "Request failed."
    return _error_response(exc.status_code, code, message)


@app.exception_handler(Exception)
async def _handle_unexpected_exception(request: Request, exc: Exception) -> JSONResponse:
    logger.exception("unhandled exception handling %s %s", request.method, request.url.path)
    return _error_response(500, "internal_error", "An unexpected error occurred.")


# ---------------------------------------------------------------------------
# POST /scans
# ---------------------------------------------------------------------------


@app.post("/scans", status_code=201)
async def create_scan(request: Request) -> JSONResponse:
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001 -- malformed JSON is a validation error, not a 500
        return _error_response(422, "validation_error", "Request body is not valid JSON.")
    if not isinstance(body, dict):
        return _error_response(422, "validation_error", "Request body must be a JSON object.")

    problems = [
        f"{err.message} (at {'/'.join(str(p) for p in err.absolute_path) or '<root>'})"
        for err in _SCAN_CREATE_VALIDATOR.iter_errors(body)
    ]
    if problems:
        return _error_response(422, "validation_error", "Request failed validation.", problems)

    target = body["target"]
    target_id = _resolve_target_id(target["ref"], target.get("name"))
    if target_id is None:
        return _error_response(
            404, "target_not_found", f"No target definition found for ref {target['ref']!r}."
        )

    commit_sha = body.get("commit_sha")
    image_digest = body.get("image_digest")
    if not commit_sha and not image_digest:
        return _error_response(
            422, "validation_error", "Request failed validation.",
            [
                "at least one of commit_sha/image_digest is required by this backend -- it has "
                "no CI environment of its own to fall back to (api/openapi.yaml "
                "ScanCreateRequest.commit_sha's own note); the CLI is expected to resolve one "
                "(e.g. from $GITHUB_SHA or `git rev-parse HEAD`) before calling POST /scans."
            ],
        )

    try:
        resolve_budget_override(GUARDRAIL_CONFIG["budgets"], body.get("budget"))
        confidence_bounds = resolve_confidence_bounds(
            GUARDRAIL_CONFIG["hitl"], body.get("confidence_threshold"), body.get("confidence_review_floor")
        )
    except (PolicyPrecedenceViolation, ValueError) as exc:
        return _error_response(422, "validation_error", "Request failed validation.", [str(exc)])

    created_at = datetime.now(timezone.utc)

    # Verified directly against agents.base.ExploitAgent.run() (see this module's own docstring,
    # decision 3): route_content raising here is NOT something every agent gracefully falls back
    # from -- it ends that agent's run with an empty transcript, no adaptive phase at all. Reject
    # such a request now, before any scan exists, rather than silently running a phase-1-only
    # scan with no signal that the requested BYOK routing was never actually honored.
    #
    # acknowledged_at is the REAL per-request timestamp (see this module's own docstring,
    # decision 5) -- api/openapi.yaml's own allOf, just enforced above by
    # _SCAN_CREATE_VALIDATOR.iter_errors(body), already guarantees this is a present, real
    # date-time string whenever llm.raw_content_tradeoff_acknowledged=true, so there is nothing
    # for this module to synthesize; it is None/absent exactly when route_content doesn't need it.
    request_llm_config = body.get("llm") or {}
    try:
        route_content(
            request_llm_config, "raw_hostile_content",
            GUARDRAIL_CONFIG["llm_routing"].get("cloud_opt_in"),
            request_llm_config.get("raw_content_tradeoff_acknowledged_at"),
        )
    except (RoutingPolicyViolation, ValueError) as exc:
        return _error_response(422, "validation_error", "Request failed validation.", [str(exc)])

    scan_id = str(uuid.uuid4())

    vuln_classes = body.get("vuln_classes") or list(DEFAULT_VULN_CLASSES)
    record = ScanRecord(
        scan_id=scan_id,
        status="queued",
        target=dict(target),
        vuln_classes=list(vuln_classes),
        created_at=created_at,
        request_body=body,
        target_id=target_id,
        confidence_bounds=confidence_bounds,
    )

    async with _STORE_LOCK:
        _SCAN_STORE[scan_id] = record

    task = asyncio.create_task(_run_scan_background(scan_id))
    _BACKGROUND_TASKS.add(task)
    task.add_done_callback(_BACKGROUND_TASKS.discard)

    return JSONResponse(
        status_code=201,
        content=_scan_status_dict(record),
        headers={"Location": f"/scans/{scan_id}"},
    )


# ---------------------------------------------------------------------------
# GET /scans/{scan_id}
# ---------------------------------------------------------------------------


@app.get("/scans/{scan_id}")
async def get_scan_status(scan_id: str) -> JSONResponse:
    record = _SCAN_STORE.get(scan_id)
    if record is None:
        return _error_response(404, "scan_not_found", f"No scan found with id '{scan_id}'.")
    return JSONResponse(status_code=200, content=_scan_status_dict(record))


# ---------------------------------------------------------------------------
# GET /scans/{scan_id}/evidence
# ---------------------------------------------------------------------------


@app.get("/scans/{scan_id}/evidence")
async def get_scan_evidence(scan_id: str) -> JSONResponse:
    record = _SCAN_STORE.get(scan_id)
    if record is None:
        return _error_response(404, "scan_not_found", f"No scan found with id '{scan_id}'.")
    if record.status in ("queued", "running"):
        return JSONResponse(
            status_code=202,
            headers={"Retry-After": "5"},
            content={"scan_id": scan_id, "status": record.status, "message": "Scan is not terminal yet."},
        )
    if record.report is None:
        # Terminal but no report at all -- the background task's own top-level handler (see
        # _run_scan_background) is designed to always produce one, even on total failure; this
        # is the defense-in-depth case where even THAT could not run (e.g. it never started at
        # all). Never silently return a 200 with a null body for a documented-as-always-present
        # evidence report.
        return _error_response(
            500, "internal_error", f"Scan '{scan_id}' is terminal but no evidence report is available."
        )
    return JSONResponse(status_code=200, content=record.report)


# ---------------------------------------------------------------------------
# Background scan execution
# ---------------------------------------------------------------------------


def _default_agent_builder(vuln_class: str) -> Any:
    return agents_pkg.get_agent(
        vuln_class,
        max_observation_chars=GUARDRAIL_CONFIG["prompt_injection_defense"]["max_observation_chars"],
    )


async def _post_to_dashboard(url: str, report: dict[str, Any]) -> None:
    """Best-effort delivery -- NEVER raises, NEVER changes gate_verdict/the scan's own outcome
    (docs/api-contract.md Sec4). Retried with backoff specifically when the report contains a
    reviewable finding (docs/api-contract.md Sec3a's "SHOULD retry ... for reports containing a
    review_status=reviewable finding" best-effort strengthening) -- a single attempt otherwise.
    """
    routing: dict[str, Any] = {
        "repository": os.environ.get("GITHUB_REPOSITORY") or report.get("target", {}).get("name") or "unknown",
        "pipeline_run_id": os.environ.get("GITHUB_RUN_ID") or report.get("scan_id") or "unknown",
    }
    if report.get("commit_sha"):
        routing["commit_sha"] = report["commit_sha"]
    payload = {"routing": routing, "report": report}

    has_reviewable = any(f.get("review_status") == "reviewable" for f in report.get("findings", []))
    attempts = 3 if has_reviewable else 1
    delay = 1.0

    for attempt in range(1, attempts + 1):
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                response = await client.post(url, json=payload)
            if response.status_code < 300:
                logger.info("dashboard POST to %s succeeded (attempt %d/%d)", url, attempt, attempts)
                return
            logger.warning(
                "dashboard POST to %s returned status %s (attempt %d/%d)",
                url, response.status_code, attempt, attempts,
            )
        except httpx.HTTPError as exc:
            logger.warning("dashboard POST to %s failed (attempt %d/%d): %s", url, attempt, attempts, exc)

        if attempt < attempts:
            await asyncio.sleep(delay)
            delay *= 2

    logger.error(
        "dashboard POST to %s ultimately failed after %d attempt(s) -- this scan's own "
        "gate_verdict/exit code is unaffected (docs/api-contract.md Sec4)", url, attempts,
    )


async def _run_scan_background(scan_id: str) -> None:
    async with _STORE_LOCK:
        record = _SCAN_STORE.get(scan_id)
        if record is None:  # pragma: no cover -- defensive; scheduled immediately after insertion
            return
        record.status = "running"
        record.started_at = datetime.now(timezone.utc)
        target_id = record.target_id
        target_dict = record.target
        vuln_classes = record.vuln_classes
        request_body = record.request_body
        confidence_bounds = record.confidence_bounds
        started_at = record.started_at

    # Every one of these locals is set up front so the `finally` below can ALWAYS flip this
    # scan to a terminal state, no matter which line below raises -- ScanRequestParams
    # construction, run_scan itself, build_internal_error_report, or even the dashboard POST
    # wrapper. Without this, a scan could get stuck in "running" forever (the CLI would then
    # poll until ITS OWN deadline, not this backend's) -- see this task's final response for the
    # real gap this closes.
    status = "failed"
    error: Optional[dict[str, Any]] = {"code": "internal_error", "message": "scan did not complete"}
    report: Optional[dict[str, Any]] = None

    try:
        allowlist_entry = ALLOWLIST_BY_ID[target_id]
        llm_config = request_body.get("llm")
        # The REAL per-request timestamp (see this module's own docstring, decision 5) -- not
        # synthesized from record.created_at any more. Same schema guarantee as the POST /scans
        # pre-check above: present and a real date-time string whenever
        # raw_content_tradeoff_acknowledged=true, absent otherwise (exactly when route_content/
        # resolve_llm_run_info don't need it).
        acknowledged_at = (llm_config or {}).get("raw_content_tradeoff_acknowledged_at")

        params = graph.ScanRequestParams(
            scan_id=scan_id,
            target=TargetConfig(target_id=target_id, base_url=allowlist_entry.base_url),
            target_name=target_dict.get("name") or target_id,
            target_ref=target_dict["ref"],
            allowlist_entries=ALLOWLIST_ENTRIES,
            isolation_level=allowlist_entry.isolation_claim,
            sandbox_targets=[TARGET_IMAGE_REFS.get(target_id, target_id)],
            commit_sha=request_body.get("commit_sha"),
            image_digest=request_body.get("image_digest"),
            vuln_classes=vuln_classes,
            llm_config=llm_config,
            policy_cloud_opt_in=GUARDRAIL_CONFIG["llm_routing"].get("cloud_opt_in"),
            acknowledged_at=acknowledged_at,
            confidence_threshold=confidence_bounds["confidence_threshold"],
            confidence_review_lower_bound=confidence_bounds["confidence_review_lower_bound"],
            budget_policy=GUARDRAIL_CONFIG["budgets"],
            budget_override=request_body.get("budget"),
            started_at=started_at,
        )

        agent_builder = app.state.agent_builder or _default_agent_builder
        run_scan_fn = app.state.run_scan_fn or graph.run_scan

        try:
            report = await asyncio.to_thread(
                run_scan_fn, params, agent_builder=agent_builder, flows_root=app.state.flows_root,
                dom_checker=app.state.dom_checker,
            )
            status = "completed"
            error = None
        except Exception as exc:  # noqa: BLE001 -- POLICY.md Sec4.2: this background task's own top-level handler
            logger.exception("scan %s: run_scan raised unexpectedly -- failing closed", scan_id)
            report = graph.build_internal_error_report(
                params, reason="internal_error", detail=f"{type(exc).__name__}: {exc}",
            )
            status = "failed"
            error = {"code": "internal_error", "message": f"{type(exc).__name__}: {exc}"}

        dashboard_url = request_body.get("dashboard_report_url")
        if dashboard_url:
            try:
                await _post_to_dashboard(dashboard_url, report)
            except Exception:  # noqa: BLE001 -- a dashboard-delivery bug must never affect this scan's own outcome
                logger.exception(
                    "scan %s: dashboard POST raised unexpectedly (ignored -- never changes this "
                    "scan's own gate_verdict, docs/api-contract.md Sec4)", scan_id,
                )
    except Exception as exc:  # noqa: BLE001 -- the absolute top-level safety net: even ScanRequestParams
        # construction, or build_internal_error_report itself, failing must still terminate this
        # scan rather than leave it "running" forever.
        logger.exception(
            "scan %s: background task raised outside run_scan's own handler -- failing closed "
            "with no report", scan_id,
        )
        status = "failed"
        error = {"code": "internal_error", "message": f"{type(exc).__name__}: {exc}"}
        report = None
    finally:
        async with _STORE_LOCK:
            record = _SCAN_STORE.get(scan_id)
            if record is not None:
                record.status = status
                record.finished_at = datetime.now(timezone.utc)
                record.gate_verdict = report.get("gate_verdict") if report else "inconclusive"
                record.error = error
                record.report = report
