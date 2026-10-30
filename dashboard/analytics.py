"""dashboard/analytics.py -- read-only aggregate queries for the dashboard's
realtime analytics page (GET /analytics/summary, GET /analytics/timeseries),
plus the change-detection poll this task's GET /analytics/stream SSE
endpoint uses.

Deliberately NOT added to db/repository.py -- same reasoning
dashboard/queries.py's own module docstring already gives for itself: this
task owns dashboard/ and db/schema.sql (additively), not db/repository.py's
own code, and every lookup in that file is keyed by (commit_sha|
image_digest) or scan_id already; nothing here needed editing it.

Ground truth this file was written against: db/schema.sql's real
scans/findings/evidence_reports/human_reviews column names (read in full
before writing a single query below, not inferred from a test fixture),
and api/evidence_report.schema.json's `$defs/BudgetUsage` for the exact
`budget_usage` property names stored inside evidence_reports.report's
jsonb (steps_used, tokens_used, wall_clock_seconds_used, spend_usd_used).

Run: python3 -m pytest dashboard/tests/test_analytics.py -v
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

import psycopg
from psycopg.rows import dict_row

from . import queries

BucketUnit = Literal["day", "week"]
_BUCKET_UNITS: tuple[str, ...] = ("day", "week")

_GATE_VERDICTS: tuple[str, ...] = ("pass", "block", "inconclusive")

#: How wide a trailing re-scan window poll_recent_events uses below each
#: watermark -- see that function's own docstring for exactly why a plain
#: `> watermark` (no overlap) can silently and permanently skip a row.
DEFAULT_POLL_OVERLAP_SECONDS = 10.0


def _to_float(value: Any) -> Any:
    """Coerce a numeric aggregate (incl. decimal.Decimal, should a ::float8
    SQL cast ever be dropped by a future edit) to a plain float; passes
    None through unchanged (an aggregate over zero rows). Defensive
    belt-and-suspenders alongside this module's own SQL-level ::float8
    casts -- see summary()'s own comment for why a bare numeric value
    reaching FastAPI's response serialization at all is the thing being
    guarded against here.
    """
    return None if value is None else float(value)


def _isoformat_utc(value: datetime) -> str:
    """Render a (possibly naive, assumed-UTC) datetime as an RFC3339 UTC string."""
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


# ============================================================================
# GET /analytics/summary
# ============================================================================


async def summary(conn: psycopg.AsyncConnection) -> dict[str, Any]:
    """One snapshot covering every aggregate this task's brief asked for:
    total scan count; gate_verdict distribution (counts + rates); verdict
    distribution per vuln_class; average confidence per vuln_class;
    average budget_usage fields per scan; time-to-verdict distribution;
    and a recent-scans feed (reusing dashboard.queries.list_scans rather
    than re-querying scans a second, independent way).

    Rates are computed over TERMINAL scans only (gate_verdict IS NOT
    NULL) -- a queued/running scan has no verdict yet and would otherwise
    silently dilute every rate towards zero. Division-by-zero is guarded
    in Python (an empty table returns 0.0 rates / null averages, never a
    crash) rather than relying on SQL NULLIF tricks, for the same
    "straightforward over clever" reasons this project's other read-query
    modules already favor.
    """
    async with conn.transaction():
        async with conn.cursor(row_factory=dict_row) as cur:
            await cur.execute("SELECT count(*) AS n FROM scans")
            total_scans = (await cur.fetchone())["n"]

            await cur.execute(
                "SELECT gate_verdict, count(*) AS n FROM scans "
                "WHERE gate_verdict IS NOT NULL GROUP BY gate_verdict"
            )
            verdict_rows = await cur.fetchall()

            await cur.execute(
                "SELECT vuln_class, verdict, count(*) AS n FROM findings "
                "GROUP BY vuln_class, verdict"
            )
            vuln_verdict_rows = await cur.fetchall()

            await cur.execute(
                "SELECT vuln_class, avg(confidence) AS avg_confidence "
                "FROM findings GROUP BY vuln_class"
            )
            confidence_rows = await cur.fetchall()

            # Every aggregate below is cast to ::float8 (double precision)
            # at the OUTERMOST level -- avg()/min()/max()/percentile_cont()
            # over a ::numeric expression (the budget_usage casts) or over
            # extract(epoch from ...) (whose own return type is `numeric`,
            # per Postgres's documented EXTRACT return type, not `double
            # precision`) otherwise comes back as a python decimal.Decimal,
            # which this dict[str, Any] response (no explicit Pydantic
            # field type to coerce it) would risk serializing as a JSON
            # STRING rather than a number. _to_float below is a second,
            # defensive line of the same guarantee, in case a future edit
            # here ever drops one of these casts.
            await cur.execute(
                "SELECT "
                "avg((report->'budget_usage'->>'steps_used')::numeric)::float8 AS avg_steps_used, "
                "avg((report->'budget_usage'->>'tokens_used')::numeric)::float8 AS avg_tokens_used, "
                "avg((report->'budget_usage'->>'wall_clock_seconds_used')::numeric)::float8 AS avg_wall_clock_seconds_used, "
                "avg((report->'budget_usage'->>'spend_usd_used')::numeric)::float8 AS avg_spend_usd_used "
                "FROM evidence_reports"
            )
            budget_row = await cur.fetchone()

            await cur.execute(
                "SELECT count(*) AS n, "
                "avg(extract(epoch from finished_at - started_at))::float8 AS avg_seconds, "
                "min(extract(epoch from finished_at - started_at))::float8 AS min_seconds, "
                "max(extract(epoch from finished_at - started_at))::float8 AS max_seconds, "
                "(percentile_cont(0.5) WITHIN GROUP (ORDER BY extract(epoch from finished_at - started_at)))::float8 AS p50_seconds, "
                "(percentile_cont(0.95) WITHIN GROUP (ORDER BY extract(epoch from finished_at - started_at)))::float8 AS p95_seconds "
                "FROM scans WHERE started_at IS NOT NULL AND finished_at IS NOT NULL"
            )
            ttv_row = await cur.fetchone()

        recent_scans = await queries.list_scans(conn, limit=10, offset=0)

    total_terminal = sum(row["n"] for row in verdict_rows)
    gate_verdict_distribution: dict[str, dict[str, Any]] = {
        row["gate_verdict"]: {
            "count": row["n"],
            "rate": (row["n"] / total_terminal) if total_terminal else 0.0,
        }
        for row in verdict_rows
    }
    for verdict in _GATE_VERDICTS:
        gate_verdict_distribution.setdefault(verdict, {"count": 0, "rate": 0.0})

    vuln_class_verdict_distribution: dict[str, dict[str, int]] = {}
    for row in vuln_verdict_rows:
        vuln_class_verdict_distribution.setdefault(row["vuln_class"], {})[row["verdict"]] = row["n"]

    avg_confidence_by_vuln_class = {
        row["vuln_class"]: _to_float(row["avg_confidence"]) for row in confidence_rows
    }

    return {
        "total_scans": total_scans,
        "gate_verdict_distribution": gate_verdict_distribution,
        "vuln_class_verdict_distribution": vuln_class_verdict_distribution,
        "avg_confidence_by_vuln_class": avg_confidence_by_vuln_class,
        "avg_budget_usage": {
            "steps_used": _to_float(budget_row["avg_steps_used"]),
            "tokens_used": _to_float(budget_row["avg_tokens_used"]),
            "wall_clock_seconds_used": _to_float(budget_row["avg_wall_clock_seconds_used"]),
            "spend_usd_used": _to_float(budget_row["avg_spend_usd_used"]),
        },
        "time_to_verdict_seconds": {
            "count": ttv_row["n"],
            "avg": _to_float(ttv_row["avg_seconds"]),
            "min": _to_float(ttv_row["min_seconds"]),
            "max": _to_float(ttv_row["max_seconds"]),
            "p50": _to_float(ttv_row["p50_seconds"]),
            "p95": _to_float(ttv_row["p95_seconds"]),
        },
        "recent_scans": recent_scans,
    }


# ============================================================================
# GET /analytics/timeseries
# ============================================================================


async def timeseries(
    conn: psycopg.AsyncConnection, *, bucket: BucketUnit = "day", days: int = 30
) -> dict[str, Any]:
    """Verdict-count trend, bucketed by calendar day or week (UTC).

    BUCKET SIZE IS THIS TASK'S OWN CALL, STATED PLAINLY PER ITS OWN BRIEF:
    "day" is the default (and the only one dashboard/api.py's endpoint
    defaults to) -- a CI-gating tool's natural cadence is "per day of
    commits", not per-hour/per-minute. "week" is offered as the one
    coarser alternative for a longer `days` window, not month/quarter, to
    keep this function's surface small; `bucket` is restricted to exactly
    these two (a plain ValueError -- caught by dashboard/api.py's
    existing blanket ValueError -> 422 handler -- for anything else), and
    is always passed as a bound parameter to `date_trunc`, never
    interpolated into the SQL text.

    Buckets on `finished_at AT TIME ZONE 'UTC'` -- a `timestamptz` column
    truncated with a bare `date_trunc('day', finished_at)` would use
    whatever timezone the CONNECTING SESSION happens to be in, not
    necessarily UTC, making day-boundaries depend on server/session
    config rather than being deterministic; `AT TIME ZONE 'UTC'`
    explicitly converts to UTC wall-clock time first.

    Only terminal scans (`gate_verdict IS NOT NULL`) are counted -- a
    queued/running scan has no verdict yet to bucket.
    """
    if bucket not in _BUCKET_UNITS:
        raise ValueError(f"bucket must be one of {_BUCKET_UNITS!r}, got {bucket!r}")
    since = datetime.now(timezone.utc) - timedelta(days=days)

    async with conn.transaction():
        async with conn.cursor(row_factory=dict_row) as cur:
            await cur.execute(
                "SELECT date_trunc(%(bucket)s, finished_at AT TIME ZONE 'UTC') AS period, "
                "gate_verdict, count(*) AS n "
                "FROM scans "
                "WHERE finished_at IS NOT NULL AND gate_verdict IS NOT NULL "
                "AND finished_at >= %(since)s "
                "GROUP BY period, gate_verdict ORDER BY period",
                {"bucket": bucket, "since": since},
            )
            rows = await cur.fetchall()

    points: dict[str, dict[str, Any]] = {}
    for row in rows:
        period_naive_utc = row["period"]
        period_key = period_naive_utc.replace(tzinfo=timezone.utc).isoformat()
        point = points.setdefault(
            period_key,
            {"period": period_key, "pass": 0, "block": 0, "inconclusive": 0, "total": 0},
        )
        point[row["gate_verdict"]] = row["n"]
        point["total"] += row["n"]

    return {
        "bucket": bucket,
        "since": since.isoformat(),
        "points": [points[key] for key in sorted(points)],
    }


# ============================================================================
# GET /analytics/stream's polling-and-diff pump
# ============================================================================


@dataclass(frozen=True)
class EventWatermarks:
    """How far GET /analytics/stream's SSE generator has already looked,
    per event source. Held in that generator's own closure, one instance
    per connected client -- never shared/global state.
    """

    scans_since: datetime
    reports_since: datetime
    reviews_since: datetime


async def poll_recent_events(
    conn: psycopg.AsyncConnection,
    watermarks: EventWatermarks,
    *,
    overlap_seconds: float = DEFAULT_POLL_OVERLAP_SECONDS,
) -> tuple[list[dict[str, Any]], EventWatermarks]:
    """One polling tick for GET /analytics/stream's documented
    polling-and-diff SSE pump. See dashboard/api.py's own module docstring
    for why this project built polling rather than Postgres LISTEN/NOTIFY.

    Re-queries a trailing OVERLAP window below each watermark, not a bare
    `> watermark`: Postgres's `now()` is a transaction's own START time,
    not its commit time, so a slower transaction can COMMIT its row AFTER
    a faster, later-started transaction's row is already visible, with an
    EARLIER now()-derived timestamp than a watermark that faster row has
    already advanced past. A strict `> watermark` with no overlap would
    then skip the slower transaction's row forever, the instant the
    watermark moves beyond it -- not just "see it next tick instead",
    permanently. The caller (dashboard/api.py's SSE generator) is
    responsible for deduping rows this re-scan necessarily returns more
    than once; this function always returns every row inside the window,
    every tick, by design -- it is not itself the dedup boundary.

    Watermarks only ever move FORWARD (max of their previous value and
    every timestamp actually observed this tick) -- only the query FLOOR
    subtracts the overlap, never the stored watermark itself, so the
    re-scanned window stays bounded to `overlap_seconds` rather than
    silently widening every tick.

    Event sources (db/schema.sql's own real mutation points, not
    invented ones):
      * `scans.created_at` -- set once, at create_scan time -> "a new
        scan was registered" (queued/running, before any report exists).
      * `evidence_reports.received_at` -- bumped by store_evidence_report
        on BOTH the first insert and every re-POST upsert -> "a report
        arrived or was updated for this scan" (joined to `scans` for
        display fields).
      * `human_reviews.recorded_at` -- set once, at INSERT (there is no
        UPDATE path for human_reviews at all -- re-review is
        unsupported, db/schema.sql's own comment) -> "a review decision
        was recorded".
    `findings` is deliberately not polled separately: store_evidence_report
    always DELETEs and re-INSERTs a scan's findings in the same
    transaction that bumps evidence_reports.received_at, so that
    watermark already covers "findings changed" too.
    """
    overlap = timedelta(seconds=overlap_seconds)
    events: list[dict[str, Any]] = []

    async with conn.cursor(row_factory=dict_row) as cur:
        await cur.execute(
            "SELECT scan_id, commit_sha, image_digest, status, gate_verdict, created_at "
            "FROM scans WHERE created_at > %(floor)s ORDER BY created_at",
            {"floor": watermarks.scans_since - overlap},
        )
        scan_rows = await cur.fetchall()
        for row in scan_rows:
            events.append(
                {
                    "type": "scan_queued",
                    "scan_id": str(row["scan_id"]),
                    "commit_sha": row["commit_sha"],
                    "image_digest": row["image_digest"],
                    "status": row["status"],
                    "gate_verdict": row["gate_verdict"],
                    "finding_id": None,
                    "decision": None,
                    "at": _isoformat_utc(row["created_at"]),
                }
            )

        await cur.execute(
            "SELECT s.scan_id, s.commit_sha, s.image_digest, s.status, s.gate_verdict, "
            "er.received_at "
            "FROM evidence_reports er JOIN scans s ON s.scan_id = er.scan_id "
            "WHERE er.received_at > %(floor)s ORDER BY er.received_at",
            {"floor": watermarks.reports_since - overlap},
        )
        report_rows = await cur.fetchall()
        for row in report_rows:
            events.append(
                {
                    "type": "report_updated",
                    "scan_id": str(row["scan_id"]),
                    "commit_sha": row["commit_sha"],
                    "image_digest": row["image_digest"],
                    "status": row["status"],
                    "gate_verdict": row["gate_verdict"],
                    "finding_id": None,
                    "decision": None,
                    "at": _isoformat_utc(row["received_at"]),
                }
            )

        await cur.execute(
            "SELECT finding_id, commit_sha, image_digest, decision, recorded_at "
            "FROM human_reviews WHERE recorded_at > %(floor)s ORDER BY recorded_at",
            {"floor": watermarks.reviews_since - overlap},
        )
        review_rows = await cur.fetchall()
        for row in review_rows:
            events.append(
                {
                    "type": "review_recorded",
                    "scan_id": None,
                    "commit_sha": row["commit_sha"],
                    "image_digest": row["image_digest"],
                    "status": None,
                    "gate_verdict": None,
                    "finding_id": row["finding_id"],
                    "decision": row["decision"],
                    "at": _isoformat_utc(row["recorded_at"]),
                }
            )

    new_watermarks = EventWatermarks(
        scans_since=max([watermarks.scans_since] + [r["created_at"] for r in scan_rows]),
        reports_since=max([watermarks.reports_since] + [r["received_at"] for r in report_rows]),
        reviews_since=max([watermarks.reviews_since] + [r["recorded_at"] for r in review_rows]),
    )
    events.sort(key=lambda event: event["at"])
    return events, new_watermarks
