"""Tests for dashboard/api.py (and, incidentally, dashboard/queries.py).

Mirrors db/tests/test_repository.py's own structure and its exact
_FakeConnection/_FakeCursor/_FakeTransaction/_Raise pattern (redefined here,
not imported -- that file is a test module, not a reusable library, and
this repo's modules have no __init__.py, same convention noted there).
Every MOCKED test below drives the REAL db.repository / dashboard.queries
functions through a scripted fake connection, overriding only the one true
I/O boundary -- the `get_conn` FastAPI dependency. No repository function is
itself monkeypatched to fake-raise a domain exception: a test that wants a
404/409 scripts the exact row (or lack of one) that makes the REAL
repository code raise it, so these tests exercise this project's actual
validation/SQL-construction logic end-to-end through the real HTTP layer --
the same guarantee db/tests/test_repository.py already gives one layer down,
extended up through dashboard/api.py's routing, status-code mapping, and
response serialization.

Two groups:
  1. Mocked HTTP tests (always run, no real database). A scripted
     _FakeConnection stands in for Postgres. Deliberately never uses
     `with TestClient(app) as client:` -- that form triggers this app's own
     `lifespan`, which would otherwise attempt (and briefly block on) a
     real Postgres connection. Confirmed empirically before relying on it:
     plain `TestClient(app)` + direct `.get()/.post()` calls, with no
     `with`, never runs `lifespan` at all, so `app.state.pool` is never
     even set -- which doubles as a safety net: a test that forgets to
     override `get_conn` fails loudly (AttributeError) rather than
     silently reaching for a real, absent pool.
  2. A live HTTP test (skips gracefully, with an explicit reason, if
     nothing answers at POSTGRES_HOST:POSTGRES_PORT) -- the one thing a
     mocked test genuinely cannot prove: that GET /reviews/pending's SQL
     filter (review_status='reviewable' AND no live human_reviews row) is
     correct against a real server. Exercises the full
     ingest -> pending -> review -> duplicate-rejected -> pending-empty
     cycle over real HTTP, using this app's real lifespan.

Run: python3 -m pytest dashboard/tests/test_api.py -v
(run from the repo root, so the repo root lands on sys.path -- see the
sys.path.insert below, same reasoning as db/tests/test_repository.py.)
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import copy
import json
import os
import re
import socket
import sys
import uuid
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import psycopg
import pytest
from fastapi.testclient import TestClient
from psycopg.errors import UniqueViolation

REPO_ROOT = Path(__file__).resolve().parents[2]

# dashboard/ (like db/, api/, guardrails/) has no __init__.py -- make the
# repo root importable explicitly, same convention db/tests/test_repository.py
# already established, rather than relying on whatever sys.path a given
# pytest invocation style happens to set up.
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from dashboard import api  # noqa: E402 -- import after sys.path fix-up, by necessity
from db import repository  # noqa: E402


# ============================================================================
# Scripted fake connection (copied, not imported -- see module docstring)
# ============================================================================


class _Raise:
    """Scripted-response sentinel: when popped, raise `exc` instead of returning it."""

    def __init__(self, exc: BaseException) -> None:
        self.exc = exc


class _FakeCursor:
    def __init__(self, conn: "_FakeConnection", row_factory: Any = None) -> None:
        self._conn = conn
        self.row_factory = row_factory
        self._last: Any = None

    async def __aenter__(self) -> "_FakeCursor":
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        return False

    async def execute(self, sql: str, params: Any = None) -> "_FakeCursor":
        self._conn.calls.append((sql, params))
        self._last = self._conn._pop()
        return self

    async def executemany(self, sql: str, params_seq: Any) -> None:
        for params in params_seq:
            self._conn.calls.append((sql, params))
        self._last = self._conn._pop()

    async def fetchone(self) -> Any:
        return self._last

    async def fetchall(self) -> Any:
        return self._last if self._last is not None else []


class _FakeTransaction:
    async def __aenter__(self) -> "_FakeTransaction":
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        return False  # never swallow -- matches psycopg's real transaction() re-raising


class _FakeConnection:
    """Minimal recording/scripted stand-in for psycopg.AsyncConnection.

    Records every executed statement (across every cursor it spawns, and
    its own connection-level `execute`) in `self.calls`, in order, and
    plays back `responses` as each successive `fetchone()`/`fetchall()`
    result -- or raises, if the next scripted response is a `_Raise`.
    """

    def __init__(self, responses: Sequence[Any] = ()) -> None:
        self.calls: list[tuple[str, Any]] = []
        self._responses = list(responses)

    def _pop(self) -> Any:
        if not self._responses:
            return None
        response = self._responses.pop(0)
        if isinstance(response, _Raise):
            raise response.exc
        return response

    def transaction(self) -> _FakeTransaction:
        return _FakeTransaction()

    def cursor(self, row_factory: Any = None) -> _FakeCursor:
        return _FakeCursor(self, row_factory=row_factory)

    async def execute(self, sql: str, params: Any = None) -> Any:
        self.calls.append((sql, params))
        return self._pop()


# ============================================================================
# Fixtures
# ============================================================================


@pytest.fixture
def make_client():
    """Returns a factory: make_client(responses) -> (TestClient, fake_conn).

    Overrides dashboard.api's `get_conn` dependency to yield a fresh
    _FakeConnection scripted with `responses`; always torn down after the
    test so no override leaks into the next one.
    """

    def _make(responses: Sequence[Any] = ()) -> tuple[TestClient, _FakeConnection]:
        fake_conn = _FakeConnection(responses=responses)

        async def _fake_get_conn():
            yield fake_conn

        api.app.dependency_overrides[api.get_conn] = _fake_get_conn
        # Deliberately NOT `with TestClient(...) as client:` -- see module
        # docstring: that form triggers this app's real `lifespan`.
        client = TestClient(api.app)
        return client, fake_conn

    yield _make
    api.app.dependency_overrides.pop(api.get_conn, None)


@pytest.fixture(autouse=True)
def _isolate_ingest_side_effects(tmp_path, monkeypatch):
    """Keep two POST /ingest side effects out of the repo and out of each other's
    way: point the demo-trace backfill (_ensure_agent_trace) at a tmp dir so it
    never writes the repo's real agent_traces/, and clear SENTINELGATE_API_KEY so
    the shared-key gate is off by default (the key tests set it themselves).
    Per-test GET-trace cases re-set SENTINELGATE_TRACE_DIR as they need.
    """
    monkeypatch.setenv("SENTINELGATE_TRACE_DIR", str(tmp_path / "agent_traces"))
    monkeypatch.delenv("SENTINELGATE_API_KEY", raising=False)


def _minimal_report(
    *, scan_id: str, commit_sha: str = "abc1234", findings: list[dict[str, Any]] | None = None
) -> dict[str, Any]:
    """A deliberately minimal report dict for GET-path tests.

    The GET-path functions under test (dashboard.queries.get_scan_detail,
    db.repository.get_report_by_commit_or_digest) only ever read/merge
    `scan_id` and `findings[].id` off a stored report -- they never
    re-validate it against api/evidence_report.schema.json (only
    store_evidence_report does that). Keeping this fixture minimal keeps
    these tests focused on the merge/latest-scan logic under test, not on
    repeating full schema compliance already covered by
    db/tests/test_repository.py and this file's own /ingest tests below.
    """
    return {
        "scan_id": scan_id,
        "commit_sha": commit_sha,
        "gate_verdict": "block",
        "findings": findings
        if findings is not None
        else [{"id": "f-xss-1", "vuln_class": "xss", "verdict": "not_exploitable"}],
    }


def _full_evidence_report(
    *, scan_id: str | None = None, commit_sha: str = "abc1234"
) -> dict[str, Any]:
    """A complete, schema-valid evidence report, for POST /ingest tests."""
    return {
        "schema_version": "1.0.0",
        "scan_id": scan_id or str(uuid.uuid4()),
        "commit_sha": commit_sha,
        "target": {"name": "OWASP Juice Shop", "ref": "./sandbox/juice-shop/docker-compose.fragment.yml"},
        "started_at": "2026-10-31T10:00:00Z",
        "finished_at": "2026-10-31T10:05:00Z",
        "vuln_classes_requested": ["sqli", "xss"],
        "confidence_threshold_applied": 0.7,
        "confidence_review_lower_bound_applied": 0.05,
        "findings": [
            {
                "id": "f-sqli-1",
                "vuln_class": "sqli",
                "verdict": "confirmed_exploitable",
                "confidence": 0.95,
                "summary": "Blind SQLi confirmed via out-of-band callback",
                "telemetry_evidence": [
                    {
                        "type": "out_of_band_callback",
                        "timestamp": "2026-10-31T10:01:00Z",
                        "raw_data_ref": "obj://evidence/sqli-1-callback",
                    }
                ],
                "agent_type": "static",
                "review_status": "not_applicable",
            },
            {
                "id": "f-xss-1",
                "vuln_class": "xss",
                "verdict": "not_exploitable",
                "confidence": 0.5,
                "summary": "Reflected XSS payload set sent, no DOM execution observed",
                "telemetry_evidence": [],
                "agent_type": "static",
                "review_status": "reviewable",
                "coverage_ref": "obj://coverage/xss-baseline",
            },
        ],
        "llm": {"provider": "local", "model": "qwen2.5:7b-instruct"},
        "budget_usage": {
            "steps_used": 12,
            "tokens_used": 4000,
            "wall_clock_seconds_used": 300.0,
            "spend_usd_used": 0,
        },
        "sandbox_isolation": {
            "level": "container",
            "mechanism": "docker (bridge network, default seccomp profile, no gVisor/Firecracker)",
            "targets": ["bkimminich/juice-shop:v20.3.0"],
        },
        "agent_trace_ref": "trace://scans/fixture",
        "gate_verdict": "block",
    }


def _dashboard_post_payload(**report_kwargs: Any) -> dict[str, Any]:
    return {
        "routing": {"repository": "org/repo", "pipeline_run_id": "run-1"},
        "report": _full_evidence_report(**report_kwargs),
    }


# ============================================================================
# Health / CORS
# ============================================================================


def test_healthz_ok(make_client):
    client, _ = make_client()
    r = client.get("/healthz")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


def test_cors_header_present_for_allowed_origin(make_client):
    """Advisor-flagged risk: no pytest test catches a missing CORS header by
    default, so this proves the frontend's dev origin is actually allowed."""
    client, _ = make_client()
    r = client.get("/healthz", headers={"Origin": "http://localhost:3000"})
    assert r.status_code == 200
    assert r.headers.get("access-control-allow-origin") == "http://localhost:3000"


def test_cors_preflight_for_post_reviews(make_client):
    """src/api.js sets Content-Type: application/json on every request, so
    every browser call (GETs included) is preflighted -- a plain simple-
    request CORS check (above) does not prove an OPTIONS preflight for a
    POST with a custom header is actually allowed. Scripts zero DB calls:
    a preflight must never reach the route handler at all."""
    client, fake_conn = make_client(responses=[])
    r = client.options(
        "/reviews",
        headers={
            "Origin": "http://localhost:3000",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        },
    )
    assert r.status_code == 200
    assert r.headers.get("access-control-allow-origin") == "http://localhost:3000"
    assert "POST" in r.headers.get("access-control-allow-methods", "")
    assert fake_conn.calls == []


# ============================================================================
# POST /reviews
# ============================================================================


def test_post_reviews_rejects_missing_reason_for_confirm_not_exploitable(make_client):
    """guardrails/POLICY.md Sec6.2.5. Empty response script: the real
    repository._validate_review_decision must raise ValueError BEFORE any
    database access -- asserting zero calls proves that, not just the
    status code."""
    client, fake_conn = make_client(responses=[])
    r = client.post(
        "/reviews",
        json={
            "commit_sha": "abc1234",
            "finding_id": "f-xss-1",
            "decision": "confirm_not_exploitable",
            "reviewer_identity": "alice",
        },
    )
    assert r.status_code == 422
    body = r.json()
    assert body["code"] == "validation_error"
    assert "reason" in body["message"]
    assert fake_conn.calls == []


def test_post_reviews_rejects_missing_commit_and_digest(make_client):
    client, fake_conn = make_client(responses=[])
    r = client.post(
        "/reviews",
        json={
            "finding_id": "f-xss-1",
            "decision": "confirm_exploitable",
            "reviewer_identity": "alice",
        },
    )
    assert r.status_code == 422
    assert fake_conn.calls == []


def test_post_reviews_rejects_unknown_pair(make_client):
    """guardrails/POLICY.md Sec6.3's 'validates the binding' -- scripted
    [None] reproduces record_human_review's real 'no matching finding'
    branch (its own JOIN returned no row), which raises
    ReviewNotEligibleError -- mapped here to 404."""
    client, fake_conn = make_client(responses=[None])
    r = client.post(
        "/reviews",
        json={
            "commit_sha": "abc1234",
            "finding_id": "no-such-finding",
            "decision": "confirm_exploitable",
            "reviewer_identity": "alice",
        },
    )
    assert r.status_code == 404
    assert r.json()["code"] == "review_not_eligible"
    assert len(fake_conn.calls) == 1  # only the lookup SELECT ran; no INSERT attempted


def test_post_reviews_rejects_when_not_currently_reviewable(make_client):
    """A finding that exists but has review_status != 'reviewable' (R1/R3/
    R4/R7/R8/R9) must also be rejected, not just a wholly-unknown finding_id."""
    match_row = {"review_status": "not_applicable", "commit_sha": "abc1234", "image_digest": None}
    client, fake_conn = make_client(responses=[match_row])
    r = client.post(
        "/reviews",
        json={
            "commit_sha": "abc1234",
            "finding_id": "f-sqli-1",
            "decision": "confirm_exploitable",
            "reviewer_identity": "alice",
        },
    )
    assert r.status_code == 404
    assert r.json()["code"] == "review_not_eligible"
    assert len(fake_conn.calls) == 1


def test_post_reviews_rejects_duplicate_decision(make_client):
    """guardrails/POLICY.md Sec6.2.4 replay protection. Scripted
    [match_row, _Raise(UniqueViolation)] reproduces the real partial-unique-
    index violation record_human_review's INSERT would hit against a real
    server for an already-decided (build, finding_id) -- mapped to 409."""
    match_row = {"review_status": "reviewable", "commit_sha": "abc1234", "image_digest": None}
    client, fake_conn = make_client(responses=[match_row, _Raise(UniqueViolation("duplicate key"))])
    r = client.post(
        "/reviews",
        json={
            "commit_sha": "abc1234",
            "finding_id": "f-xss-1",
            "decision": "confirm_exploitable",
            "reviewer_identity": "bob",
        },
    )
    assert r.status_code == 409
    assert r.json()["code"] == "review_already_recorded"
    assert len(fake_conn.calls) == 2


def test_post_reviews_happy_path_confirm_not_exploitable(make_client):
    match_row = {"review_status": "reviewable", "commit_sha": "abc1234", "image_digest": None}
    recorded_at = datetime(2026, 10, 31, 11, 0, 0, tzinfo=timezone.utc)
    inserted_row = {
        "id": 1,
        "commit_sha": "abc1234",
        "image_digest": None,
        "finding_id": "f-xss-1",
        "decision": "confirm_not_exploitable",
        "reviewer_identity": "alice",
        "reason": "manually verified, coverage proven, no execution",
        "recorded_at": recorded_at,
    }
    client, fake_conn = make_client(responses=[match_row, inserted_row])
    r = client.post(
        "/reviews",
        json={
            "commit_sha": "abc1234",
            "finding_id": "f-xss-1",
            "decision": "confirm_not_exploitable",
            "reviewer_identity": "alice",
            "reason": "manually verified, coverage proven, no execution",
        },
    )
    assert r.status_code == 201
    body = r.json()
    assert body["decision"] == "confirm_not_exploitable"
    assert body["reviewer_identity"] == "alice"
    # datetime -> JSON really is proven here, not assumed: FastAPI/Pydantic
    # serializes a UTC datetime with a trailing 'Z' rather than '+00:00'
    # (both valid RFC3339) -- compare the parsed instant, not the raw string.
    assert datetime.fromisoformat(body["recorded_at"].replace("Z", "+00:00")) == recorded_at


def test_post_reviews_rejects_invalid_decision_enum(make_client):
    client, fake_conn = make_client(responses=[])
    r = client.post(
        "/reviews",
        json={
            "commit_sha": "abc1234",
            "finding_id": "f-xss-1",
            "decision": "ship_it",
            "reviewer_identity": "alice",
        },
    )
    assert r.status_code == 422
    assert fake_conn.calls == []


def test_post_reviews_rejects_unknown_extra_field(make_client):
    """ReviewDecisionRequest uses extra='forbid' -- a typo'd field name must
    fail fast (422) rather than being silently ignored."""
    client, fake_conn = make_client(responses=[])
    r = client.post(
        "/reviews",
        json={
            "commit_sha": "abc1234",
            "finding_id": "f-xss-1",
            "decision": "confirm_exploitable",
            "reviewer_identity": "alice",
            "scan_id": str(uuid.uuid4()),  # not part of the Sec6.3 shape
        },
    )
    assert r.status_code == 422
    assert fake_conn.calls == []


# ============================================================================
# GET /reviews/pending
# ============================================================================


def test_get_pending_reviews_passthrough_and_serializes_uuid_and_datetime(make_client):
    rows = [
        {
            "scan_id": uuid.uuid4(),
            "finding_id": "f-xss-1",
            "vuln_class": "xss",
            "verdict": "not_exploitable",
            "confidence": 0.5,
            "summary": "s",
            "agent_type": "static",
            "coverage_ref": "obj://x",
            "commit_sha": "abc1234",
            "image_digest": None,
            "automatic_outcome": "inconclusive",
        }
    ]
    client, fake_conn = make_client(responses=[rows])
    r = client.get("/reviews/pending")
    assert r.status_code == 200
    body = r.json()
    assert len(body["items"]) == 1
    item = body["items"][0]
    assert item["scan_id"] == str(rows[0]["scan_id"])
    assert item["finding_id"] == "f-xss-1"
    assert item["automatic_outcome"] == "inconclusive"
    assert len(fake_conn.calls) == 1


def test_get_pending_reviews_empty_list(make_client):
    client, fake_conn = make_client(responses=[[]])
    r = client.get("/reviews/pending")
    assert r.status_code == 200
    assert r.json() == {"items": []}


# ============================================================================
# GET /scans
# ============================================================================


def test_list_scans_pagination_shape(make_client):
    scan_rows = [
        {
            "scan_id": uuid.uuid4(),
            "commit_sha": "abc1234",
            "image_digest": None,
            "target_ref": "x",
            "target_name": "Juice Shop",
            "vuln_classes_requested": ["sqli", "xss"],
            "llm_provider": "local",
            "llm_model": "qwen2.5:7b-instruct",
            "status": "completed",
            "gate_verdict": "block",
            "inconclusive_reason": None,
            "started_at": datetime(2026, 10, 31, 10, 0, tzinfo=timezone.utc),
            "finished_at": datetime(2026, 10, 31, 10, 5, tzinfo=timezone.utc),
            "created_at": datetime(2026, 10, 31, 9, 59, tzinfo=timezone.utc),
        }
    ]
    client, fake_conn = make_client(responses=[scan_rows, (1,)])
    r = client.get("/scans?limit=10&offset=0")
    assert r.status_code == 200
    body = r.json()
    assert body["limit"] == 10
    assert body["offset"] == 0
    assert body["total"] == 1
    assert len(body["items"]) == 1
    assert body["items"][0]["commit_sha"] == "abc1234"
    assert body["items"][0]["vuln_classes_requested"] == ["sqli", "xss"]
    assert len(fake_conn.calls) == 2  # list query + count query


def test_list_scans_rejects_limit_over_image_ceiling(make_client):
    client, fake_conn = make_client(responses=[])
    r = client.get("/scans?limit=1000")
    assert r.status_code == 422
    assert fake_conn.calls == []


def test_list_scans_default_pagination(make_client):
    client, fake_conn = make_client(responses=[[], (0,)])
    r = client.get("/scans")
    assert r.status_code == 200
    body = r.json()
    assert body["limit"] == 20
    assert body["offset"] == 0
    assert body["items"] == []


# ============================================================================
# GET /scans/{scan_id}
# ============================================================================


def test_get_scan_404_when_missing(make_client):
    client, fake_conn = make_client(responses=[None])
    r = client.get(f"/scans/{uuid.uuid4()}")
    assert r.status_code == 404
    assert r.json()["code"] == "not_found"


def test_get_scan_invalid_uuid_returns_422_not_500(make_client):
    """Advisor hardening point: scan_id is typed uuid.UUID on the route, so
    FastAPI/Pydantic rejects a malformed id before it ever reaches
    dashboard.queries (which would otherwise raise inside a try-less
    uuid.UUID(str(...)) call)."""
    client, fake_conn = make_client(responses=[])
    r = client.get("/scans/not-a-uuid")
    assert r.status_code == 422
    assert fake_conn.calls == []


# ============================================================================
# GET /scans/{scan_id}/trace -- "model thinking" visibility (APPENDED BY A
# LATER TASK). Entirely independent of Postgres -- every test below asserts
# `fake_conn.calls == []` to prove that directly, not just by inspection of
# the route's own lack of `Depends(get_conn)`.
# ============================================================================


def test_get_scan_trace_200_returns_file_content_verbatim(make_client, tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINELGATE_TRACE_DIR", str(tmp_path))
    scan_id = uuid.uuid4()
    payload = {
        "scan_id": str(scan_id),
        "agent_run_results": [{"vuln_class": "sqli", "transcript": [{"role": "system", "content": "x"}]}],
        "agent_errors": [],
        "finding_outcomes": [],
    }
    (tmp_path / f"{scan_id}.json").write_text(json.dumps(payload))

    client, fake_conn = make_client(responses=[])
    r = client.get(f"/scans/{scan_id}/trace")

    assert r.status_code == 200
    assert r.json() == payload
    assert fake_conn.calls == []


def test_get_scan_trace_passes_through_internal_error_shape_unchanged(make_client, tmp_path, monkeypatch):
    """report_builder.persist_agent_trace has TWO real producers (see
    orchestrator/graph.py): the normal per-agent-results shape (above) and
    build_internal_error_report's simpler {scan_id, error} shape for a scan
    that failed before any agent ever ran. This endpoint must not assume
    either shape -- it passes whatever is on disk through unchanged."""
    monkeypatch.setenv("SENTINELGATE_TRACE_DIR", str(tmp_path))
    scan_id = uuid.uuid4()
    payload = {"scan_id": str(scan_id), "error": "graph construction/invocation raised: RuntimeError: boom"}
    (tmp_path / f"{scan_id}.json").write_text(json.dumps(payload))

    client, fake_conn = make_client(responses=[])
    r = client.get(f"/scans/{scan_id}/trace")

    assert r.status_code == 200
    assert r.json() == payload
    assert fake_conn.calls == []


def test_get_scan_trace_404_when_file_missing_in_existing_directory(make_client, tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINELGATE_TRACE_DIR", str(tmp_path))  # directory exists, is empty
    client, fake_conn = make_client(responses=[])

    r = client.get(f"/scans/{uuid.uuid4()}/trace")

    assert r.status_code == 404
    assert r.json()["code"] == "not_found"
    assert fake_conn.calls == []


def test_get_scan_trace_404_when_trace_directory_itself_does_not_exist(make_client, tmp_path, monkeypatch):
    """No scan has ever finished yet in a brand-new deployment -- agent_traces/ itself may not
    exist at all. Must still 404 cleanly, not 500."""
    monkeypatch.setenv("SENTINELGATE_TRACE_DIR", str(tmp_path / "never-created"))
    client, fake_conn = make_client(responses=[])

    r = client.get(f"/scans/{uuid.uuid4()}/trace")

    assert r.status_code == 404
    assert r.json()["code"] == "not_found"
    assert fake_conn.calls == []


def test_get_scan_trace_invalid_uuid_returns_422_not_500(make_client):
    client, fake_conn = make_client(responses=[])
    r = client.get("/scans/not-a-uuid/trace")
    assert r.status_code == 422
    assert fake_conn.calls == []


def test_get_scan_trace_500_when_file_is_corrupted_json(make_client, tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINELGATE_TRACE_DIR", str(tmp_path))
    scan_id = uuid.uuid4()
    (tmp_path / f"{scan_id}.json").write_text("{not valid json")

    client, fake_conn = make_client(responses=[])
    r = client.get(f"/scans/{scan_id}/trace")

    assert r.status_code == 500
    assert fake_conn.calls == []


def test_get_scan_trace_resolves_relative_trace_dir_against_repo_root_not_cwd(make_client, tmp_path, monkeypatch):
    """_resolve_trace_path's own documented deliberate difference from
    report_builder.persist_agent_trace: a RELATIVE SENTINELGATE_TRACE_DIR
    resolves against this module's REPO_ROOT, never against whatever this
    test process's cwd happens to be. Patches api.REPO_ROOT itself (never
    touches the real repository tree) to prove exactly that resolution,
    not merely that an absolute path works."""
    monkeypatch.setattr(api, "REPO_ROOT", tmp_path)
    monkeypatch.setenv("SENTINELGATE_TRACE_DIR", "relative-traces")
    monkeypatch.chdir(tmp_path.parent)  # prove cwd is NOT what this resolves against

    scan_id = uuid.uuid4()
    real_dir = tmp_path / "relative-traces"
    real_dir.mkdir()
    payload = {"scan_id": str(scan_id), "agent_run_results": [], "agent_errors": [], "finding_outcomes": []}
    (real_dir / f"{scan_id}.json").write_text(json.dumps(payload))

    client, fake_conn = make_client(responses=[])
    r = client.get(f"/scans/{scan_id}/trace")

    assert r.status_code == 200
    assert r.json() == payload
    assert fake_conn.calls == []


def test_get_scan_running_no_report_yet(make_client):
    scan_id = uuid.uuid4()
    scan_row = {
        "scan_id": scan_id,
        "commit_sha": "abc1234",
        "image_digest": None,
        "target_ref": "x",
        "target_name": "Juice Shop",
        "vuln_classes_requested": ["sqli"],
        "llm_provider": "local",
        "llm_model": "qwen2.5:7b-instruct",
        "status": "running",
        "gate_verdict": None,
        "inconclusive_reason": None,
        "started_at": datetime(2026, 10, 31, 10, 0, tzinfo=timezone.utc),
        "finished_at": None,
        "created_at": datetime(2026, 10, 31, 9, 59, tzinfo=timezone.utc),
    }
    client, fake_conn = make_client(responses=[scan_row, None])
    r = client.get(f"/scans/{scan_id}")
    assert r.status_code == 200
    body = r.json()
    assert body["scan"]["status"] == "running"
    assert body["report"] is None
    assert body["is_latest_reported"] is False
    assert len(fake_conn.calls) == 2  # scan lookup + report lookup; no review merge attempted


def test_get_scan_is_latest_reported_merges_human_review(make_client):
    """This is the exact bug-fix scenario the advisor flagged: reviews must
    only be merged onto a report when this scan_id IS the build's own
    latest-reported scan."""
    scan_id = uuid.uuid4()
    scan_row = {
        "scan_id": scan_id,
        "commit_sha": "abc1234",
        "image_digest": None,
        "target_ref": "x",
        "target_name": "Juice Shop",
        "vuln_classes_requested": ["xss"],
        "llm_provider": "local",
        "llm_model": "qwen2.5:7b-instruct",
        "status": "completed",
        "gate_verdict": "block",
        "inconclusive_reason": None,
        "started_at": datetime(2026, 10, 31, 10, 0, tzinfo=timezone.utc),
        "finished_at": datetime(2026, 10, 31, 10, 5, tzinfo=timezone.utc),
        "created_at": datetime(2026, 10, 31, 9, 59, tzinfo=timezone.utc),
    }
    own_report = _minimal_report(scan_id=str(scan_id), commit_sha="abc1234")
    latest_row = {
        "scan_id": scan_id,
        "commit_sha": "abc1234",
        "image_digest": None,
        "report": copy.deepcopy(own_report),
    }
    review_rows = [
        {
            "finding_id": "f-xss-1",
            "decision": "confirm_not_exploitable",
            "reviewer_identity": "alice",
            "reason": "checked manually",
            "recorded_at": datetime(2026, 10, 31, 11, 0, tzinfo=timezone.utc),
        }
    ]
    client, fake_conn = make_client(
        responses=[scan_row, {"report": own_report}, latest_row, review_rows]
    )
    r = client.get(f"/scans/{scan_id}")
    assert r.status_code == 200
    body = r.json()
    assert body["is_latest_reported"] is True
    assert body["latest_scan_id"] is None
    finding = body["report"]["findings"][0]
    assert finding["human_review"]["decision"] == "confirm_not_exploitable"
    assert len(fake_conn.calls) == 4


def test_get_scan_is_latest_reported_handles_uppercase_scan_id_in_stored_report(make_client):
    """Regression test for a real bug an advisor review caught: comparing
    the merged report's embedded scan_id as a raw STRING against
    str(scan_uuid) (always canonical lowercase) wrongly says "not latest"
    for a report whose scan_id happens to be stored uppercase --
    api/evidence_report.schema.json's format:uuid does not constrain case,
    and db/schema.sql's own evidence_reports_scan_id_matches_report CHECK
    was deliberately written to cast to ::uuid (not text) for exactly this
    reason. Fails before the uuid.UUID(...) comparison fix, passes after."""
    scan_id = uuid.uuid4()
    uppercase_scan_id_str = str(scan_id).upper()
    scan_row = {
        "scan_id": scan_id,
        "commit_sha": "abc1234",
        "image_digest": None,
        "target_ref": "x",
        "target_name": "Juice Shop",
        "vuln_classes_requested": ["xss"],
        "llm_provider": "local",
        "llm_model": "qwen2.5:7b-instruct",
        "status": "completed",
        "gate_verdict": "block",
        "inconclusive_reason": None,
        "started_at": datetime(2026, 10, 31, 10, 0, tzinfo=timezone.utc),
        "finished_at": datetime(2026, 10, 31, 10, 5, tzinfo=timezone.utc),
        "created_at": datetime(2026, 10, 31, 9, 59, tzinfo=timezone.utc),
    }
    own_report = _minimal_report(scan_id=uppercase_scan_id_str, commit_sha="abc1234")
    latest_row = {
        "scan_id": scan_id,
        "commit_sha": "abc1234",
        "image_digest": None,
        "report": copy.deepcopy(own_report),
    }
    client, fake_conn = make_client(responses=[scan_row, {"report": own_report}, latest_row, []])
    r = client.get(f"/scans/{scan_id}")
    assert r.status_code == 200
    body = r.json()
    assert body["is_latest_reported"] is True
    assert body["latest_scan_id"] is None


def test_get_scan_not_latest_returns_raw_report_with_pointer(make_client):
    """An OLDER rescan of the same build: must return its OWN raw report
    (never a review merged in from a different scan's finding_id-space),
    plus `latest_scan_id` pointing at the build's actual latest-reported
    scan."""
    old_scan_id = uuid.uuid4()
    new_scan_id = uuid.uuid4()
    scan_row = {
        "scan_id": old_scan_id,
        "commit_sha": "abc1234",
        "image_digest": None,
        "target_ref": "x",
        "target_name": "Juice Shop",
        "vuln_classes_requested": ["xss"],
        "llm_provider": "local",
        "llm_model": "qwen2.5:7b-instruct",
        "status": "completed",
        "gate_verdict": "block",
        "inconclusive_reason": None,
        "started_at": datetime(2026, 10, 31, 8, 0, tzinfo=timezone.utc),
        "finished_at": datetime(2026, 10, 31, 8, 5, tzinfo=timezone.utc),
        "created_at": datetime(2026, 10, 31, 7, 59, tzinfo=timezone.utc),
    }
    own_report = _minimal_report(scan_id=str(old_scan_id), commit_sha="abc1234")
    newer_report = _minimal_report(scan_id=str(new_scan_id), commit_sha="abc1234")
    latest_row = {
        "scan_id": new_scan_id,
        "commit_sha": "abc1234",
        "image_digest": None,
        "report": newer_report,
    }
    client, fake_conn = make_client(
        responses=[scan_row, {"report": own_report}, latest_row, []]
    )
    r = client.get(f"/scans/{old_scan_id}")
    assert r.status_code == 200
    body = r.json()
    assert body["is_latest_reported"] is False
    assert body["latest_scan_id"] == str(new_scan_id)
    # own (old, unmerged) report returned -- NOT the newer scan's report,
    # and no human_review key fabricated onto its findings.
    assert body["report"]["scan_id"] == str(old_scan_id)
    assert "human_review" not in body["report"]["findings"][0]


# ============================================================================
# GET /reports/by-build
# ============================================================================


def test_get_report_by_build_requires_at_least_one_identifier(make_client):
    client, fake_conn = make_client(responses=[])
    r = client.get("/reports/by-build")
    assert r.status_code == 422
    assert fake_conn.calls == []


def test_get_report_by_build_404_when_not_found(make_client):
    client, fake_conn = make_client(responses=[None])
    r = client.get("/reports/by-build?commit_sha=abc1234")
    assert r.status_code == 404
    assert r.json()["code"] == "not_found"


def test_get_report_by_build_happy_path(make_client):
    report = _minimal_report(scan_id=str(uuid.uuid4()), commit_sha="abc1234")
    latest_row = {
        "scan_id": uuid.UUID(report["scan_id"]),
        "commit_sha": "abc1234",
        "image_digest": None,
        "report": report,
    }
    client, fake_conn = make_client(responses=[latest_row, []])
    r = client.get("/reports/by-build?commit_sha=abc1234")
    assert r.status_code == 200
    assert r.json()["scan_id"] == report["scan_id"]


def test_get_report_by_build_rejects_malformed_commit_sha(make_client):
    client, fake_conn = make_client(responses=[])
    r = client.get("/reports/by-build?commit_sha=NOT-HEX!!")
    assert r.status_code == 422
    assert fake_conn.calls == []


# ============================================================================
# POST /ingest
# ============================================================================


def test_ingest_happy_path_stores_report(make_client):
    payload = _dashboard_post_payload()
    client, fake_conn = make_client(responses=[])
    r = client.post("/ingest", json=payload)
    assert r.status_code == 202
    body = r.json()
    assert body["scan_id"] == payload["report"]["scan_id"]
    assert body["stored"] is True
    sqls = [sql for sql, _ in fake_conn.calls]
    assert any("INSERT INTO scans" in s and "ON CONFLICT" in s for s in sqls)
    assert any("INSERT INTO evidence_reports" in s for s in sqls)
    assert any("DELETE FROM findings" in s for s in sqls)
    assert any("INSERT INTO findings" in s for s in sqls)


def test_ingest_start_registers_running_scan(make_client):
    client, fake_conn = make_client(responses=[])
    scan_id = str(uuid.uuid4())
    r = client.post(
        "/ingest/start",
        json={"scan_id": scan_id, "target_name": "OWASP Juice Shop", "commit_sha": "a" * 40, "vuln_classes": ["sqli", "xss"]},
    )
    assert r.status_code == 202
    body = r.json()
    assert body["scan_id"] == scan_id
    assert body["status"] == "running"
    assert any("INSERT INTO scans" in sql for sql, _ in fake_conn.calls)


def test_ingest_start_requires_scan_id(make_client):
    client, _ = make_client(responses=[])
    assert client.post("/ingest/start", json={"target_name": "x"}).status_code == 422


def test_ingest_start_synthesises_commit_when_neither_commit_nor_digest_given(make_client):
    # create_scan requires a commit_sha or image_digest; the endpoint derives a
    # deterministic one from scan_id so a bare {scan_id} still registers.
    client, _ = make_client(responses=[])
    r = client.post("/ingest/start", json={"scan_id": str(uuid.uuid4()), "target_name": "x"})
    assert r.status_code == 202


def test_ingest_requires_key_when_env_set(make_client, monkeypatch):
    monkeypatch.setenv("SENTINELGATE_API_KEY", "s3cret")
    payload = _dashboard_post_payload()
    client, _ = make_client(responses=[])
    assert client.post("/ingest", json=payload).status_code == 401
    assert client.post("/ingest", json=payload, headers={"X-SentinelGate-Key": "wrong"}).status_code == 401
    assert client.post("/ingest", json=payload, headers={"X-SentinelGate-Key": "s3cret"}).status_code == 202


def test_ingest_start_requires_key_when_env_set(make_client, monkeypatch):
    monkeypatch.setenv("SENTINELGATE_API_KEY", "s3cret")
    client, _ = make_client(responses=[])
    body = {"scan_id": str(uuid.uuid4()), "target_name": "x", "commit_sha": "a" * 40}
    assert client.post("/ingest/start", json=body).status_code == 401
    assert client.post("/ingest/start", json=body, headers={"X-SentinelGate-Key": "s3cret"}).status_code == 202


def test_ingest_rejects_payload_missing_report(make_client):
    client, fake_conn = make_client(responses=[])
    r = client.post(
        "/ingest", json={"routing": {"repository": "org/repo", "pipeline_run_id": "run-1"}}
    )
    assert r.status_code == 422
    assert r.json()["code"] == "validation_error"
    assert fake_conn.calls == []


def test_ingest_rejects_nested_report_missing_required_field(make_client):
    """Proves the cross-file $ref (dashboard_post.schema.json -> evidence_
    report.schema.json) actually resolved -- a report missing 'llm' must
    fail, not just a malformed top-level wrapper."""
    payload = _dashboard_post_payload()
    del payload["report"]["llm"]
    client, fake_conn = make_client(responses=[])
    r = client.post("/ingest", json=payload)
    assert r.status_code == 422
    details = " ".join(r.json().get("details", []))
    assert "llm" in details
    assert fake_conn.calls == []


def test_ingest_rejects_bad_date_time_format(make_client):
    """Proves format_checker is actually wired at the app level (not just
    in a standalone experiment) -- docs/api-contract.md Sec7."""
    payload = _dashboard_post_payload()
    payload["report"]["started_at"] = "yesterday"
    client, fake_conn = make_client(responses=[])
    r = client.post("/ingest", json=payload)
    assert r.status_code == 422
    assert fake_conn.calls == []


def test_ingest_rejects_unknown_field_in_routing(make_client):
    """dashboard_post.schema.json's routing object has additionalProperties:
    false -- a typo'd/unexpected field must be rejected, not silently
    ignored."""
    payload = _dashboard_post_payload()
    payload["routing"]["unexpected_field"] = "oops"
    client, fake_conn = make_client(responses=[])
    r = client.post("/ingest", json=payload)
    assert r.status_code == 422
    assert fake_conn.calls == []


def test_ingest_rejects_missing_commit_and_digest_in_report(make_client):
    """api/evidence_report.schema.json's top-level anyOf(commit_sha,
    image_digest) -- this is the one invariant Sec7 warns a generated
    Pydantic model would silently drop; proves the real jsonschema
    validator (not a model) is what is actually enforcing it here."""
    payload = _dashboard_post_payload()
    del payload["report"]["commit_sha"]
    client, fake_conn = make_client(responses=[])
    r = client.post("/ingest", json=payload)
    assert r.status_code == 422
    assert fake_conn.calls == []


# ============================================================================
# /config/* and /analytics/* -- appended by a later task.
#
# Everything under /config/* additionally needs dashboard.auth.require_admin
# to pass, which reads DASHBOARD_ADMIN_TOKEN fresh via os.environ (not an
# injectable `env` mapping, unlike dashboard.crypto/dashboard.auth's own
# lower-level resolve_* functions) -- this fixture sets it via monkeypatch
# and resets auth's generate-once cache so no token generated by an
# earlier test (or test file, in the same pytest process) leaks in.
# ============================================================================


@pytest.fixture(autouse=True)
def _admin_token_env(monkeypatch):
    monkeypatch.setenv(api.auth.ADMIN_TOKEN_ENV_VAR, "test-suite-admin-token")
    api.auth._reset_cache_for_tests()
    yield
    api.auth._reset_cache_for_tests()


_AUTH_HEADERS = {"Authorization": "Bearer test-suite-admin-token"}


class _FakePoolCM:
    """Async-context-manager stand-in for `pool.connection()` -- always
    hands back the SAME scripted `_FakeConnection`, which is all these
    tests need: `_FakeConnection` doesn't care how many times
    `pool.connection()` is "borrowed", only the overall ORDER of every
    `execute()` call across all of them, which is exactly what
    dashboard/api.py's own get_pool-based endpoints (the /test endpoint,
    the SSE generator) issue sequentially, never concurrently, anyway.
    """

    def __init__(self, conn: "_FakeConnection", pool: "_FakePool") -> None:
        self._conn = conn
        self._pool = pool

    async def __aenter__(self) -> "_FakeConnection":
        self._pool.borrowed += 1
        return self._conn

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        self._pool.borrowed -= 1
        self._pool.released += 1
        return False


class _FakePool:
    """Tracks `released` (how many `pool.connection()` borrows have
    already exited) and `borrowed` (currently outstanding) -- used by
    test_test_vendor_connection_endpoint_wiring to PROVE the connection
    was actually released before the stubbed outbound call ran, not just
    assert a plausible-looking call count.
    """

    def __init__(self, conn: "_FakeConnection") -> None:
        self._conn = conn
        self.borrowed = 0
        self.released = 0

    def connection(self) -> _FakePoolCM:
        return _FakePoolCM(self._conn, self)


def _override_pool(fake_pool: _FakePool):
    api.app.dependency_overrides[api.get_pool] = lambda: fake_pool


def _clear_pool_override() -> None:
    api.app.dependency_overrides.pop(api.get_pool, None)


def _config_routes() -> list[tuple[str, str]]:
    """Every (method, concrete_path) this app actually registers under
    /config/*, discovered by walking api.app.routes rather than a
    hand-maintained list -- a future /config/* route added without this
    test file being touched still gets covered automatically.
    """
    pairs: list[tuple[str, str]] = []
    for route in api.app.routes:
        path = getattr(route, "path", "")
        if not path.startswith("/config"):
            continue
        methods = getattr(route, "methods", None) or set()
        concrete_path = re.sub(r"\{[^/}]+\}", str(uuid.uuid4()), path)
        for method in sorted(methods):
            if method in ("HEAD", "OPTIONS"):
                continue
            pairs.append((method, concrete_path))
    return pairs


def test_every_config_route_401s_without_a_token(make_client):
    """Iterates every registered /config/* route (not a hand-picked
    subset) -- a missing/wrong token must 401 before ANY dependency
    (get_conn or get_pool) is ever even reached, let alone a query run,
    because dashboard.auth.require_admin is a ROUTER-level dependency.
    This is asserted structurally here: this test does not override
    get_pool at all, so a route that skipped the auth gate and reached
    that dependency for real would error loudly (no app.state.pool exists
    under this plain, non-lifespan TestClient), not silently 401 anyway.
    """
    client, fake_conn = make_client(responses=[])
    routes = _config_routes()
    assert len(routes) >= 6, "expected at least the 6 /config/* routes this task added"
    for method, path in routes:
        r = client.request(method, path)
        assert r.status_code == 401, f"{method} {path} did not 401 without a token (got {r.status_code})"
        assert r.headers.get("www-authenticate") == "Bearer"
    assert fake_conn.calls == []


def test_every_config_route_401s_with_a_wrong_token(make_client):
    client, fake_conn = make_client(responses=[])
    for method, path in _config_routes():
        r = client.request(method, path, headers={"Authorization": "Bearer totally-wrong"})
        assert r.status_code == 401, f"{method} {path} did not 401 with a wrong token"
    assert fake_conn.calls == []


def test_cors_preflight_for_put_config_vendor(make_client):
    """PUT/DELETE were added to CORSMiddleware's allow_methods specifically
    for this route -- without that, this preflight would be refused (not
    a 2xx) and a browser would never send the real PUT request at all."""
    client, fake_conn = make_client(responses=[])
    r = client.options(
        f"/config/vendors/{uuid.uuid4()}",
        headers={
            "Origin": "http://localhost:3000",
            "Access-Control-Request-Method": "PUT",
            "Access-Control-Request-Headers": "authorization,content-type",
        },
    )
    assert r.status_code == 200
    assert r.headers.get("access-control-allow-origin") == "http://localhost:3000"
    assert "PUT" in r.headers.get("access-control-allow-methods", "")
    assert fake_conn.calls == []


# ----------------------------------------------------------------------------
# GET /config
# ----------------------------------------------------------------------------


def test_get_config_returns_the_resolved_guardrail_config(make_client):
    client, fake_conn = make_client(responses=[])
    r = client.get("/config", headers=_AUTH_HEADERS)
    assert r.status_code == 200
    body = r.json()
    assert body["mode"] == "gate"
    assert "budgets" in body and "target_allowlist" in body and "llm_routing" in body
    assert fake_conn.calls == []  # this endpoint touches no database at all


# ----------------------------------------------------------------------------
# /config/vendors CRUD
# ----------------------------------------------------------------------------


def _vendor_row(**overrides: Any) -> dict[str, Any]:
    row = {
        "id": uuid.uuid4(),
        "vendor_label": "groq",
        "provider_type": "openai",
        "base_url": "https://api.groq.com/openai/v1",
        "model_default": None,
        "api_key_source": "encrypted",
        "api_key_env_var": None,
        "encrypted_api_key": api.crypto.encrypt_secret("sk-FAKE-http-level-not-real"),
        "masked_api_key": api.crypto.mask_secret("sk-FAKE-http-level-not-real"),
        "pool_group": None,
        "enabled": True,
        "created_at": datetime(2026, 10, 31, tzinfo=timezone.utc),
        "updated_at": datetime(2026, 10, 31, tzinfo=timezone.utc),
    }
    row.update(overrides)
    return row


def test_list_vendors_endpoint_requires_admin_and_never_exposes_the_key(make_client):
    rows = [dict(_vendor_row(), configured=True)]
    del rows[0]["encrypted_api_key"]
    client, fake_conn = make_client(responses=[rows])
    r = client.get("/config/vendors", headers=_AUTH_HEADERS)
    assert r.status_code == 200
    items = r.json()["items"]
    assert len(items) == 1
    assert "encrypted_api_key" not in items[0]
    assert items[0]["masked_api_key"] == api.crypto.mask_secret("sk-FAKE-http-level-not-real")


def test_create_vendor_endpoint_happy_path_never_echoes_the_raw_key(make_client):
    inserted = _vendor_row()
    client, fake_conn = make_client(responses=[inserted])
    r = client.post(
        "/config/vendors",
        headers=_AUTH_HEADERS,
        json={
            "vendor_label": "groq",
            "provider_type": "openai",
            "api_key_source": "encrypted",
            "base_url": "https://api.groq.com/openai/v1",
            "api_key": "sk-FAKE-raw-key-for-this-http-test-only",
        },
    )
    assert r.status_code == 201
    body = r.json()
    assert "encrypted_api_key" not in body
    assert body["configured"] is True
    assert "sk-FAKE-raw-key-for-this-http-test-only" not in r.text


def test_create_vendor_endpoint_bad_combination_is_422_before_any_sql(make_client):
    client, fake_conn = make_client(responses=[])
    r = client.post(
        "/config/vendors",
        headers=_AUTH_HEADERS,
        json={
            "vendor_label": "bad",
            "provider_type": "local",
            "api_key_source": "encrypted",
            "api_key": "x",
        },
    )
    assert r.status_code == 422
    assert fake_conn.calls == []


def test_create_vendor_endpoint_blank_vendor_label_is_422_not_500(make_client):
    """Regression test: Pydantic's min_length=1 on VendorCreateRequest
    accepts a whitespace-only string -- without dashboard.vendors'
    own blank check, this would reach db/schema.sql's
    llm_vendors_vendor_label_not_blank CHECK as an unhandled
    psycopg.errors.CheckViolation (a raw 500), since dashboard/api.py
    registers no exception handler for CheckViolation at all."""
    client, fake_conn = make_client(responses=[])
    r = client.post(
        "/config/vendors",
        headers=_AUTH_HEADERS,
        json={"vendor_label": "   ", "provider_type": "local", "api_key_source": "none"},
    )
    assert r.status_code == 422
    assert fake_conn.calls == []


def test_create_vendor_endpoint_label_conflict_is_409(make_client):
    client, fake_conn = make_client(responses=[_Raise(UniqueViolation("duplicate key value"))])
    r = client.post(
        "/config/vendors",
        headers=_AUTH_HEADERS,
        json={"vendor_label": "dup", "provider_type": "local", "api_key_source": "none"},
    )
    assert r.status_code == 409


def test_create_vendor_endpoint_unauthenticated_request_never_reaches_the_database(make_client):
    client, fake_conn = make_client(responses=[])
    r = client.post(
        "/config/vendors",
        json={"vendor_label": "x", "provider_type": "local", "api_key_source": "none"},
    )
    assert r.status_code == 401
    assert fake_conn.calls == []


def test_update_vendor_endpoint_not_found_404(make_client):
    client, fake_conn = make_client(responses=[None])
    r = client.put(
        f"/config/vendors/{uuid.uuid4()}", headers=_AUTH_HEADERS, json={"pool_group": "rotation-a"}
    )
    assert r.status_code == 404


def test_update_vendor_endpoint_partial_update_round_trip(make_client):
    current = _vendor_row()
    updated = dict(current, pool_group="rotation-a")
    client, fake_conn = make_client(responses=[current, updated])
    r = client.put(
        f"/config/vendors/{current['id']}", headers=_AUTH_HEADERS, json={"pool_group": "rotation-a"}
    )
    assert r.status_code == 200
    assert r.json()["pool_group"] == "rotation-a"
    assert "encrypted_api_key" not in r.json()


def test_update_vendor_endpoint_rejects_explicit_null_for_vendor_label(make_client):
    """Regression test: exclude_unset=True keeps an EXPLICIT null the
    caller sent (as opposed to a field never sent at all) -- a bare
    {"vendor_label": null} would otherwise reach a
    psycopg.errors.NotNullViolation as an unhandled 500."""
    current = _vendor_row()
    client, fake_conn = make_client(responses=[current])
    r = client.put(f"/config/vendors/{current['id']}", headers=_AUTH_HEADERS, json={"vendor_label": None})
    assert r.status_code == 422
    assert len(fake_conn.calls) == 1  # the lookup ran; no UPDATE was ever attempted


def test_update_vendor_endpoint_rotating_from_env_var_to_a_pasted_key(make_client):
    """Regression test: supplying a fresh api_key while the vendor's
    CURRENT api_key_source is 'env_var' must succeed (switching it to
    'encrypted' and clearing the stale api_key_env_var), not 422 with
    "encrypted must not set api_key_env_var"."""
    current = _vendor_row(api_key_source="env_var", api_key_env_var="GROQ_API_1", encrypted_api_key=None, masked_api_key=None)
    rotated = dict(
        current,
        api_key_source="encrypted",
        api_key_env_var=None,
        encrypted_api_key=api.crypto.encrypt_secret("sk-FAKE-rotated-via-http"),
        masked_api_key=api.crypto.mask_secret("sk-FAKE-rotated-via-http"),
    )
    client, fake_conn = make_client(responses=[current, rotated])
    r = client.put(
        f"/config/vendors/{current['id']}",
        headers=_AUTH_HEADERS,
        json={"api_key": "sk-FAKE-rotated-via-http"},
    )
    assert r.status_code == 200
    body = r.json()
    assert body["api_key_source"] == "encrypted"
    assert body["api_key_env_var"] is None
    assert "sk-FAKE-rotated-via-http" not in r.text


def test_delete_vendor_endpoint_204_then_404(make_client):
    client, fake_conn = make_client(responses=[{"id": uuid.uuid4()}])
    r = client.delete(f"/config/vendors/{uuid.uuid4()}", headers=_AUTH_HEADERS)
    assert r.status_code == 204
    assert r.content == b""

    client2, fake_conn2 = make_client(responses=[None])
    r2 = client2.delete(f"/config/vendors/{uuid.uuid4()}", headers=_AUTH_HEADERS)
    assert r2.status_code == 404


# ----------------------------------------------------------------------------
# POST /config/vendors/{id}/test -- uses get_pool, not get_conn (see
# dashboard/api.py's own test_vendor_connection_endpoint docstring).
# dashboard.vendor_test.test_vendor_connection's OWN correctness (mocked
# HTTP success/failure paths) is covered in full by
# dashboard/tests/test_vendor_test.py -- this is wiring-only: fetch via
# the pool, release it, call the (stubbed, here) connection test, shape
# the response.
# ----------------------------------------------------------------------------


def test_test_vendor_connection_endpoint_wiring(monkeypatch):
    """Proves the pooled connection is released BEFORE the outbound
    vendor-connectivity call runs, not merely that the right JSON comes
    back -- an earlier draft of this test asserted only the latter, which
    an advisor review correctly pointed out proves nothing about ordering
    at all. The stub below asserts `fake_pool.borrowed == 0` (and
    `released == 1`) INSIDE itself, i.e. at the exact moment
    dashboard/api.py's test_vendor_connection_endpoint calls it -- this
    fails loudly if that endpoint is ever changed to hold the connection
    open across the outbound call."""
    vendor_id = uuid.uuid4()
    internal_row = _vendor_row(id=vendor_id, provider_type="local", api_key_source="none", api_key_env_var=None)
    fake_conn = _FakeConnection(responses=[internal_row])
    fake_pool = _FakePool(fake_conn)

    stub_result = api.vendor_test.ConnectionTestResult(True, "stub: reached Ollama, 3 model(s) available")

    def _stub_test_vendor_connection(vendor, **kw):
        assert fake_pool.borrowed == 0, "connection must already be released before this call"
        assert fake_pool.released == 1
        return stub_result

    monkeypatch.setattr(api.vendor_test, "test_vendor_connection", _stub_test_vendor_connection)

    _override_pool(fake_pool)
    try:
        client = TestClient(api.app)
        r = client.post(f"/config/vendors/{vendor_id}/test", headers=_AUTH_HEADERS)
    finally:
        _clear_pool_override()

    assert r.status_code == 200
    assert r.json() == {"ok": True, "message": "stub: reached Ollama, 3 model(s) available"}
    assert len(fake_conn.calls) == 1
    assert fake_pool.released == 1
    assert fake_pool.borrowed == 0


def test_test_vendor_connection_endpoint_404_when_vendor_missing():
    fake_conn = _FakeConnection(responses=[None])
    fake_pool = _FakePool(fake_conn)
    _override_pool(fake_pool)
    try:
        client = TestClient(api.app)
        r = client.post(f"/config/vendors/{uuid.uuid4()}/test", headers=_AUTH_HEADERS)
    finally:
        _clear_pool_override()
    assert r.status_code == 404


def test_test_vendor_connection_endpoint_requires_admin():
    fake_conn = _FakeConnection(responses=[])
    fake_pool = _FakePool(fake_conn)
    _override_pool(fake_pool)
    try:
        client = TestClient(api.app)
        r = client.post(f"/config/vendors/{uuid.uuid4()}/test")
    finally:
        _clear_pool_override()
    assert r.status_code == 401
    assert fake_conn.calls == []


# ============================================================================
# /analytics/* -- NOT behind admin auth, same openness as /scans*/reviews*.
# ============================================================================


def _summary_responses() -> list[Any]:
    return [
        {"n": 3},
        [{"gate_verdict": "pass", "n": 2}, {"gate_verdict": "block", "n": 1}],
        [{"vuln_class": "xss", "verdict": "not_exploitable", "n": 1}],
        [{"vuln_class": "xss", "avg_confidence": 0.5}],
        {
            "avg_steps_used": 10.0, "avg_tokens_used": 1000.0,
            "avg_wall_clock_seconds_used": 60.0, "avg_spend_usd_used": 0.0,
        },
        {
            "n": 3, "avg_seconds": 90.0, "min_seconds": 30.0, "max_seconds": 150.0,
            "p50_seconds": 90.0, "p95_seconds": 150.0,
        },
        [],  # recent_scans
    ]


def test_analytics_summary_endpoint_requires_no_auth(make_client):
    client, fake_conn = make_client(responses=_summary_responses())
    r = client.get("/analytics/summary")  # deliberately no Authorization header
    assert r.status_code == 200
    body = r.json()
    assert body["total_scans"] == 3
    assert body["gate_verdict_distribution"]["pass"]["count"] == 2


def test_analytics_timeseries_endpoint_requires_no_auth(make_client):
    client, fake_conn = make_client(responses=[[]])
    r = client.get("/analytics/timeseries?bucket=day&days=7")
    assert r.status_code == 200
    assert r.json() == {"bucket": "day", "since": r.json()["since"], "points": []}


def test_analytics_timeseries_endpoint_rejects_bad_bucket(make_client):
    client, fake_conn = make_client(responses=[])
    r = client.get("/analytics/timeseries?bucket=month")
    assert r.status_code == 422
    assert fake_conn.calls == []


# ----------------------------------------------------------------------------
# GET /analytics/stream -- Server-Sent Events.
#
# PRIMARY protection: every test below bounds api._SSE_MAX_EVENTS_OVERRIDE
# (and/or api._SSE_MAX_STREAM_SECONDS) so `_sse_generator` genuinely,
# structurally terminates on its own -- these tests never rely on an
# infinite generator by construction, rather than fighting that at the
# HTTP-client layer.
#
# `_get_with_hard_timeout` below is a VISIBILITY aid, not a second
# guarantee against the suite hanging -- read this before trusting it for
# more than that. Confirmed by a direct experiment in this task's own
# session (a throwaway infinite-generator StreamingResponse):
# `TestClient(app).get(url, timeout=2)` never returned and had to be
# killed after 15+ real seconds -- httpx's own `timeout=` kwarg does NOT
# bound a TestClient call against a generator that never stops yielding
# (TestClient's in-process ASGI transport doesn't enforce it against that
# failure mode). A `concurrent.futures` thread + `Future.result(timeout=
# ...)` DOES raise promptly even then (confirmed by a second experiment)
# -- but CPython's `concurrent.futures` module registers an atexit hook
# that joins every outstanding worker thread with NO timeout at
# interpreter shutdown. So if the PRIMARY bound above ever has a real
# bug: this helper's `future.result(...)` still raises `TimeoutError`
# promptly, making the failure visible in this one test's own result --
# but the pytest PROCESS would then hang later anyway, at shutdown,
# joining that same still-stuck worker thread (this is exactly what one
# of this session's own throwaway experiments hit, and it only avoided
# hanging because that experiment called `os._exit(0)`, skipping cleanup
# entirely -- not something a real test suite should do). The generator's
# own structural bound (api._SSE_MAX_EVENTS_OVERRIDE /
# _SSE_MAX_STREAM_SECONDS) is therefore the ACTUAL guarantee against a
# hang; this helper only makes a regression easy to diagnose rather than
# a silent wall of green-then-nothing.
# ----------------------------------------------------------------------------


def _get_with_hard_timeout(client: TestClient, url: str, *, hard_timeout_seconds: float = 20.0, **kwargs: Any):
    executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    future = executor.submit(client.get, url, **kwargs)
    try:
        return future.result(timeout=hard_timeout_seconds)
    finally:
        executor.shutdown(wait=False)  # never block on a thread that may still be stuck


def test_analytics_stream_is_sse_and_emits_a_snapshot_event_with_no_auth(monkeypatch):
    monkeypatch.setattr(api, "_SSE_MAX_EVENTS_OVERRIDE", 1)
    fake_conn = _FakeConnection(responses=[[]])  # queries.list_scans -> no recent scans
    fake_pool = _FakePool(fake_conn)
    _override_pool(fake_pool)
    try:
        client = TestClient(api.app)
        r = _get_with_hard_timeout(client, "/analytics/stream")  # deliberately no Authorization header
    finally:
        _clear_pool_override()

    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/event-stream")
    assert "retry: 3000" in r.text
    assert "event: snapshot" in r.text
    assert "recent_scans" in r.text


def test_analytics_stream_poll_tick_emits_a_second_event(monkeypatch):
    monkeypatch.setattr(api, "_SSE_MAX_EVENTS_OVERRIDE", 2)
    monkeypatch.setattr(api, "_SSE_POLL_INTERVAL_SECONDS", 0.01)
    new_scan_id = uuid.uuid4()
    scan_row = {
        "scan_id": new_scan_id,
        "commit_sha": "abc1234",
        "image_digest": None,
        "status": "running",
        "gate_verdict": None,
        "created_at": datetime.now(timezone.utc),
    }
    # [snapshot's list_scans, poll's scans query, poll's reports query, poll's reviews query]
    fake_conn = _FakeConnection(responses=[[], [scan_row], [], []])
    fake_pool = _FakePool(fake_conn)
    _override_pool(fake_pool)
    try:
        client = TestClient(api.app)
        r = _get_with_hard_timeout(client, "/analytics/stream")
    finally:
        _clear_pool_override()

    assert r.status_code == 200
    assert "event: snapshot" in r.text
    assert "event: scan_queued" in r.text
    assert str(new_scan_id) in r.text


def test_analytics_stream_survives_a_failed_poll_tick_and_respects_the_lifetime_cap(monkeypatch):
    """A REAL exercise of the poll-tick-error path (an earlier draft of
    this test scripted a failure the generator could never actually reach
    before its own bound fired first -- its own docstring admitted as
    much; this version actually reaches it). The first poll tick's own
    FIRST query (poll_recent_events' scans query) raises; the generator's
    `except Exception: ... continue` must swallow it and keep polling
    rather than letting the whole stream die, until the lifetime cap
    (monkeypatched tiny here) ends it on its own terms."""
    monkeypatch.setattr(api, "_SSE_MAX_EVENTS_OVERRIDE", None)  # must NOT be event-count-bounded here
    monkeypatch.setattr(api, "_SSE_POLL_INTERVAL_SECONDS", 0.01)
    monkeypatch.setattr(api, "_SSE_MAX_STREAM_SECONDS", 0.1)
    fake_conn = _FakeConnection(
        responses=[[], _Raise(RuntimeError("simulated poll failure -- must not kill the stream"))]
    )
    fake_pool = _FakePool(fake_conn)
    _override_pool(fake_pool)
    try:
        client = TestClient(api.app)
        r = _get_with_hard_timeout(client, "/analytics/stream")
    finally:
        _clear_pool_override()

    assert r.status_code == 200
    assert "event: snapshot" in r.text  # stream started fine
    assert "stream lifetime reached" in r.text  # survived the error, then the lifetime cap ended it


# ============================================================================
# Live HTTP test -- skips gracefully if nothing is listening at
# POSTGRES_HOST:POSTGRES_PORT (same probe pattern as
# db/tests/test_repository.py).
# ============================================================================


def _probe_postgres(timeout: float = 2.0) -> tuple[bool, str]:
    host = os.environ.get("POSTGRES_HOST", repository.DEFAULT_POSTGRES_HOST)
    port = int(os.environ.get("POSTGRES_PORT", repository.DEFAULT_POSTGRES_PORT))
    try:
        with socket.create_connection((host, port), timeout=timeout):
            pass
    except OSError as exc:
        return False, f"no TCP listener at {host}:{port} ({exc})"

    async def _try_connect() -> None:
        conn = await psycopg.AsyncConnection.connect(repository.conninfo_from_env(), connect_timeout=timeout)
        await conn.close()

    try:
        asyncio.run(_try_connect())
    except Exception as exc:  # noqa: BLE001 -- any failure here just means "skip"
        return False, f"TCP port open but Postgres handshake failed at {host}:{port} ({exc})"
    return True, ""


_PG_REACHABLE, _PG_SKIP_REASON = _probe_postgres()
_SKIP_MSG = (
    f"Postgres not reachable -- {_PG_SKIP_REASON} -- skipping live dashboard-API test "
    "(expected when the docker-compose stack isn't up; see this task's final write-up)."
)


def test_live_ingest_pending_review_cycle_over_real_http():
    if not _PG_REACHABLE:
        pytest.skip(_SKIP_MSG)

    commit_sha = uuid.uuid4().hex[:12]
    payload = _dashboard_post_payload(commit_sha=commit_sha)
    scan_id = payload["report"]["scan_id"]

    with TestClient(api.app) as client:  # real lifespan: real pool + apply_schema
        try:
            r = client.post("/ingest", json=payload)
            assert r.status_code == 202, r.text

            pending = client.get("/reviews/pending").json()["items"]
            pending_here = [row for row in pending if row["commit_sha"] == commit_sha]
            assert {row["finding_id"] for row in pending_here} == {"f-xss-1"}
            assert pending_here[0]["automatic_outcome"] == "inconclusive"

            r = client.post(
                "/reviews",
                json={
                    "commit_sha": commit_sha,
                    "finding_id": "f-xss-1",
                    "decision": "confirm_not_exploitable",
                    "reviewer_identity": "alice",
                    "reason": "manually verified end-to-end over real HTTP",
                },
            )
            assert r.status_code == 201, r.text

            pending_after = client.get("/reviews/pending").json()["items"]
            assert not [row for row in pending_after if row["commit_sha"] == commit_sha]

            r = client.post(
                "/reviews",
                json={
                    "commit_sha": commit_sha,
                    "finding_id": "f-xss-1",
                    "decision": "confirm_exploitable",
                    "reviewer_identity": "bob",
                },
            )
            assert r.status_code == 409, r.text

            detail = client.get(f"/scans/{scan_id}").json()
            assert detail["is_latest_reported"] is True
            xss = next(f for f in detail["report"]["findings"] if f["id"] == "f-xss-1")
            assert xss["human_review"]["decision"] == "confirm_not_exploitable"
        finally:
            asyncio.run(_cleanup_live(scan_id=scan_id, commit_sha=commit_sha))


async def _cleanup_live(*, scan_id: str, commit_sha: str) -> None:
    conn = await repository.connect()
    try:
        async with conn.transaction():
            await conn.execute("DELETE FROM human_reviews WHERE commit_sha = %s", (commit_sha,))
            await conn.execute("DELETE FROM scans WHERE scan_id = %s", (uuid.UUID(scan_id),))
    finally:
        await conn.close()
