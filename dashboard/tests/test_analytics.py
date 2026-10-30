"""Tests for dashboard/analytics.py, against a scripted fake connection --
same pattern as db/tests/test_repository.py (including that file's own
pglast-based "every captured (sql, params) pair is well-formed and params
actually match its placeholders" check, copied here for the same reason
every other test file in this repo copies it rather than importing it:
these modules have no __init__.py, and this is a test-only helper).

Run: python3 -m pytest dashboard/tests/test_analytics.py -v
"""

from __future__ import annotations

import asyncio
import re
import sys
import uuid
from collections.abc import Sequence
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from pglast import parse_sql

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from dashboard import analytics  # noqa: E402


# ============================================================================
# Scripted fake connection (copied, not imported -- see module docstring)
# ============================================================================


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

    async def fetchone(self) -> Any:
        return self._last

    async def fetchall(self) -> Any:
        return self._last if self._last is not None else []


class _FakeTransaction:
    async def __aenter__(self) -> "_FakeTransaction":
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        return False


class _FakeConnection:
    def __init__(self, responses: Sequence[Any] = ()) -> None:
        self.calls: list[tuple[str, Any]] = []
        self._responses = list(responses)

    def _pop(self) -> Any:
        if not self._responses:
            return None
        return self._responses.pop(0)

    def transaction(self) -> _FakeTransaction:
        return _FakeTransaction()

    def cursor(self, row_factory: Any = None) -> _FakeCursor:
        return _FakeCursor(self, row_factory=row_factory)


_NAMED_PLACEHOLDER_RE = re.compile(r"%\((\w+)\)s")


def _assert_sql_well_formed(sql: str, params: Any) -> None:
    named = set(_NAMED_PLACEHOLDER_RE.findall(sql))
    positional_count = sql.count("%s")
    cleaned = _NAMED_PLACEHOLDER_RE.sub("NULL", sql).replace("%s", "NULL")
    parse_sql(cleaned if cleaned.rstrip().endswith(";") else cleaned + ";")
    if named:
        assert isinstance(params, dict), f"named placeholders {named} but params={params!r}: {sql}"
        missing = named - set(params)
        assert not missing, f"params missing keys {missing}: {sql}"
    elif positional_count:
        assert isinstance(params, (tuple, list)), f"positional placeholders but params={params!r}: {sql}"
        assert len(params) == positional_count
    else:
        assert params is None, f"no placeholders but params={params!r}: {sql}"


def _assert_all_calls_well_formed(conn: _FakeConnection) -> None:
    assert conn.calls, "no SQL was executed at all"
    for sql, params in conn.calls:
        _assert_sql_well_formed(sql, params)


# ============================================================================
# summary()
# ============================================================================


def test_summary_executes_well_formed_queries_and_shapes_response():
    responses = [
        {"n": 42},  # total_scans
        [{"gate_verdict": "pass", "n": 10}, {"gate_verdict": "block", "n": 5}],  # verdict distribution
        [{"vuln_class": "sqli", "verdict": "confirmed_exploitable", "n": 3}],  # vuln/verdict
        [{"vuln_class": "sqli", "avg_confidence": 0.9}],  # avg confidence
        {  # avg budget usage
            "avg_steps_used": 12.5,
            "avg_tokens_used": 4000.0,
            "avg_wall_clock_seconds_used": 300.0,
            "avg_spend_usd_used": 0.0,
        },
        {  # time-to-verdict
            "n": 15, "avg_seconds": 120.0, "min_seconds": 10.0, "max_seconds": 500.0,
            "p50_seconds": 100.0, "p95_seconds": 400.0,
        },
        [  # recent_scans -- queries.list_scans' own query
            {
                "scan_id": uuid.uuid4(), "commit_sha": "abc1234", "image_digest": None,
                "target_ref": "x", "target_name": "Juice Shop", "vuln_classes_requested": ["sqli"],
                "llm_provider": "local", "llm_model": "m", "status": "completed",
                "gate_verdict": "pass", "inconclusive_reason": None,
                "started_at": datetime(2026, 10, 31, tzinfo=timezone.utc),
                "finished_at": datetime(2026, 10, 31, tzinfo=timezone.utc),
                "created_at": datetime(2026, 10, 31, tzinfo=timezone.utc),
            }
        ],
    ]
    conn = _FakeConnection(responses=responses)
    result = asyncio.run(analytics.summary(conn))
    _assert_all_calls_well_formed(conn)

    assert result["total_scans"] == 42
    assert result["gate_verdict_distribution"]["pass"]["count"] == 10
    assert result["gate_verdict_distribution"]["pass"]["rate"] == pytest.approx(10 / 15)
    assert result["gate_verdict_distribution"]["inconclusive"] == {"count": 0, "rate": 0.0}
    assert result["vuln_class_verdict_distribution"] == {"sqli": {"confirmed_exploitable": 3}}
    assert result["avg_confidence_by_vuln_class"] == {"sqli": 0.9}
    assert result["avg_budget_usage"]["steps_used"] == 12.5
    assert result["time_to_verdict_seconds"]["p95"] == 400.0
    assert len(result["recent_scans"]) == 1


def test_summary_coerces_decimal_aggregates_to_plain_float():
    """Regression test: psycopg3 maps Postgres `numeric` (what avg()/
    percentile_cont() return over a ::numeric or extract(epoch ...)
    expression) to decimal.Decimal, not float -- a bare `dict[str, Any]`
    FastAPI response has no Pydantic field type to coerce that, so a
    Decimal reaching the response risks serializing as a JSON STRING
    instead of a number. This scripts REAL Decimal values (what a live
    query would actually hand back) through the fake connection and
    asserts analytics.summary's own ::float8-cast-equivalent Python
    coercion (_to_float) turns every one of them into a plain float."""
    responses = [
        {"n": 1},
        [{"gate_verdict": "pass", "n": 1}],
        [{"vuln_class": "sqli", "verdict": "confirmed_exploitable", "n": 1}],
        [{"vuln_class": "sqli", "avg_confidence": Decimal("0.9")}],
        {
            "avg_steps_used": Decimal("12.5"), "avg_tokens_used": Decimal("4000"),
            "avg_wall_clock_seconds_used": Decimal("300.0"), "avg_spend_usd_used": Decimal("0"),
        },
        {
            "n": 1, "avg_seconds": Decimal("120.0"), "min_seconds": Decimal("120.0"),
            "max_seconds": Decimal("120.0"), "p50_seconds": Decimal("120.0"), "p95_seconds": Decimal("120.0"),
        },
        [],
    ]
    conn = _FakeConnection(responses=responses)
    result = asyncio.run(analytics.summary(conn))

    assert isinstance(result["avg_confidence_by_vuln_class"]["sqli"], float)
    for value in result["avg_budget_usage"].values():
        assert isinstance(value, float)
    for key, value in result["time_to_verdict_seconds"].items():
        if key != "count":
            assert isinstance(value, float), f"{key} is {type(value)}, not float"


def test_summary_handles_empty_database_without_division_by_zero():
    responses = [
        {"n": 0},
        [],
        [],
        [],
        {"avg_steps_used": None, "avg_tokens_used": None, "avg_wall_clock_seconds_used": None, "avg_spend_usd_used": None},
        {"n": 0, "avg_seconds": None, "min_seconds": None, "max_seconds": None, "p50_seconds": None, "p95_seconds": None},
        [],
    ]
    conn = _FakeConnection(responses=responses)
    result = asyncio.run(analytics.summary(conn))
    assert result["total_scans"] == 0
    for verdict in ("pass", "block", "inconclusive"):
        assert result["gate_verdict_distribution"][verdict] == {"count": 0, "rate": 0.0}
    assert result["recent_scans"] == []


# ============================================================================
# timeseries()
# ============================================================================


def test_timeseries_day_bucket_well_formed_and_shapes_points():
    period = datetime(2026, 10, 30, 0, 0, 0)  # naive, as psycopg would return for a `timestamp` column
    responses = [
        [
            {"period": period, "gate_verdict": "pass", "n": 3},
            {"period": period, "gate_verdict": "block", "n": 1},
        ]
    ]
    conn = _FakeConnection(responses=responses)
    result = asyncio.run(analytics.timeseries(conn, bucket="day", days=14))
    _assert_all_calls_well_formed(conn)

    assert result["bucket"] == "day"
    assert len(result["points"]) == 1
    point = result["points"][0]
    assert point["pass"] == 3
    assert point["block"] == 1
    assert point["total"] == 4
    assert point["period"].startswith("2026-10-30")

    sql, params = conn.calls[0]
    assert params["bucket"] == "day"
    assert "date_trunc" in sql
    assert "AT TIME ZONE 'UTC'" in sql


def test_timeseries_week_bucket_passed_through_as_bound_parameter_not_interpolated():
    conn = _FakeConnection(responses=[[]])
    asyncio.run(analytics.timeseries(conn, bucket="week", days=90))
    sql, params = conn.calls[0]
    assert params["bucket"] == "week"
    assert "week" not in sql  # never interpolated into the SQL text itself
    _assert_all_calls_well_formed(conn)


def test_timeseries_rejects_bad_bucket_value_before_any_query():
    conn = _FakeConnection(responses=[])
    with pytest.raises(ValueError):
        asyncio.run(analytics.timeseries(conn, bucket="month", days=30))  # type: ignore[arg-type]
    assert conn.calls == []


# ============================================================================
# poll_recent_events()
# ============================================================================


def test_poll_recent_events_returns_new_rows_and_advances_watermarks():
    base = datetime(2026, 10, 31, 12, 0, 0, tzinfo=timezone.utc)
    watermarks = analytics.EventWatermarks(scans_since=base, reports_since=base, reviews_since=base)
    new_scan_id = uuid.uuid4()

    responses = [
        [  # scans
            {
                "scan_id": new_scan_id, "commit_sha": "abc1234", "image_digest": None,
                "status": "running", "gate_verdict": None, "created_at": base + timedelta(seconds=5),
            }
        ],
        [],  # evidence_reports/scans join -- nothing new
        [  # human_reviews
            {
                "finding_id": "f-xss-1", "commit_sha": "abc1234", "image_digest": None,
                "decision": "confirm_not_exploitable", "recorded_at": base + timedelta(seconds=8),
            }
        ],
    ]
    conn = _FakeConnection(responses=responses)
    events, new_watermarks = asyncio.run(analytics.poll_recent_events(conn, watermarks, overlap_seconds=10.0))
    _assert_all_calls_well_formed(conn)

    assert len(events) == 2
    types = {e["type"] for e in events}
    assert types == {"scan_queued", "review_recorded"}
    # events are returned in chronological order
    assert events[0]["at"] <= events[1]["at"]
    assert new_watermarks.scans_since == base + timedelta(seconds=5)
    assert new_watermarks.reviews_since == base + timedelta(seconds=8)
    assert new_watermarks.reports_since == base  # nothing new -- watermark unchanged


def test_poll_recent_events_query_floor_is_below_watermark_by_the_overlap():
    base = datetime(2026, 10, 31, 12, 0, 0, tzinfo=timezone.utc)
    watermarks = analytics.EventWatermarks(scans_since=base, reports_since=base, reviews_since=base)
    conn = _FakeConnection(responses=[[], [], []])
    asyncio.run(analytics.poll_recent_events(conn, watermarks, overlap_seconds=10.0))
    _, scans_params = conn.calls[0]
    assert scans_params["floor"] == base - timedelta(seconds=10.0)


def test_poll_recent_events_never_advances_watermark_backwards_when_nothing_new():
    base = datetime(2026, 10, 31, 12, 0, 0, tzinfo=timezone.utc)
    watermarks = analytics.EventWatermarks(scans_since=base, reports_since=base, reviews_since=base)
    conn = _FakeConnection(responses=[[], [], []])
    _, new_watermarks = asyncio.run(analytics.poll_recent_events(conn, watermarks))
    assert new_watermarks == watermarks
