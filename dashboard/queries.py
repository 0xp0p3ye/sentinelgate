"""dashboard/queries.py -- dashboard-only read queries over the shared db/ schema.

Deliberately NOT added to db/repository.py: that module is a separate,
already-complete deliverable (built and tested by another agent earlier in
this same workflow -- see db/schema.sql's own header and
db/tests/test_repository.py). Its own brief only asked for
create_scan/store_evidence_report/get_report_by_commit_or_digest/
record_human_review/get_pending_reviews; it has no "list every scan" or
"fetch exactly this scan_id" function at all, because the dashboard (this
module) is the first and only consumer that ever needs either -- every other
lookup in that file is intentionally keyed by (commit_sha|image_digest), the
stable *build* identifier, never by the scan-minted-fresh-every-call
scan_id (guardrails/POLICY.md Sec6.2.3-4).

Rather than edit someone else's finished, tested file, this module adds the
two read paths the dashboard actually needs, following the exact same
conventions db/repository.py itself documents and uses: plain async
functions over an already-open psycopg.AsyncConnection, dict_row cursors,
explicit parameterized SQL, no ORM, no separate connection-lifecycle
handling (that is dashboard/api.py's job, same split as repository.py's own
docstring describes).

Ground truth this file was written against:
  db/schema.sql                   -- scans/evidence_reports table shapes
  db/repository.py                -- get_report_by_commit_or_digest, whose
                                      "latest reported scan for a build"
                                      definition get_scan_detail below
                                      REUSES by calling it directly, rather
                                      than re-deriving the same ORDER BY
                                      finished_at DESC, created_at DESC
                                      logic a third time and risking it
                                      drifting out of sync -- see that
                                      function's own docstring for why
                                      multiple independent definitions of
                                      "latest" is exactly the bug class its
                                      own author already found and fixed
                                      once across repository.py's three
                                      functions.
  docs/api-contract.md Sec1/Sec3a -- GET /scans (history list) and a single
                                      scan's own detail view semantics.
"""

from __future__ import annotations

import uuid
from typing import Any

import psycopg
from psycopg.rows import dict_row

from db import repository

_SCAN_COLUMNS = (
    "scan_id, commit_sha, image_digest, target_ref, target_name, "
    "vuln_classes_requested, llm_provider, llm_model, status, "
    "gate_verdict, inconclusive_reason, started_at, finished_at, created_at"
)


async def list_scans(
    conn: psycopg.AsyncConnection, *, limit: int = 20, offset: int = 0
) -> list[dict[str, Any]]:
    """Paginated scan history, newest first -- GET /scans.

    Returns scans-table rows only (no findings/report body) -- cheap for a
    list view; GET /scans/{scan_id} is the drill-down for the rest. `limit`/
    `offset` are validated/clamped by the API layer before this is called;
    this function trusts its caller, same as every other function in this
    module and in db/repository.py.
    """
    async with conn.cursor(row_factory=dict_row) as cur:
        await cur.execute(
            f"SELECT {_SCAN_COLUMNS} FROM scans ORDER BY created_at DESC LIMIT %s OFFSET %s",
            (limit, offset),
        )
        return await cur.fetchall()


async def count_scans(conn: psycopg.AsyncConnection) -> int:
    """Total scan count, for GET /scans' pagination metadata."""
    async with conn.cursor() as cur:
        await cur.execute("SELECT count(*) FROM scans")
        (total,) = await cur.fetchone()
    return int(total)


async def get_scan_detail(
    conn: psycopg.AsyncConnection, *, scan_id: uuid.UUID | str
) -> dict[str, Any] | None:
    """One scan's own status row, plus its stored report if any -- GET /scans/{scan_id}.

    Returns None if no scan exists with this scan_id at all (the API layer
    maps that to 404). If the scan exists but has no stored evidence report
    yet (still queued/running, or a lost dashboard POST -- the documented
    gap in docs/api-contract.md Sec4), `report` is None and `scan` carries
    whatever the scans row itself currently has.

    THE ONE SUBTLETY THIS FUNCTION EXISTS TO GET RIGHT (not just a join):
    Finding.id is only unique WITHIN one scan's own report
    (api/evidence_report.schema.json) -- it is never globally unique. A
    human_review decision is bound to (commit_sha|image_digest, finding_id),
    the *build*, never scan_id (guardrails/POLICY.md Sec6.2.4).
    repository.record_human_review only ever validates and binds a decision
    against the build's CURRENT report, defined as its latest-FINISHED scan
    that actually has a stored report (repository.get_report_by_commit_or_
    digest's own docstring -- "latest" by finished_at, then created_at).

    If this function merged recorded human_review decisions onto *every*
    scan's report just by matching commit_sha/image_digest, an *older*
    rescan of the same build whose report happens to reuse the same
    finding_id string for a genuinely different finding could show
    somebody else's decision attached to the wrong finding. That is a real
    bug, not a hypothetical one -- it is the exact bug class
    db/repository.py's own author already found and fixed once across that
    module's three build-keyed lookups (see that module's docstring/to-do.md
    entry). So: only when this scan_id IS that build's latest-reported scan
    does this function return the review-merged report; otherwise it
    returns the raw, un-merged, stored report (still correct and complete
    on its own -- verdict/confidence/telemetry/coverage/summary are all
    scan-local facts the merge never touches anyway) plus `latest_scan_id`,
    so a caller/UI can point a human at the build's current report instead
    of silently mis-attributing a review.
    """
    scan_uuid = uuid.UUID(str(scan_id))
    async with conn.transaction():
        async with conn.cursor(row_factory=dict_row) as cur:
            await cur.execute(
                f"SELECT {_SCAN_COLUMNS} FROM scans WHERE scan_id = %s", (scan_uuid,)
            )
            scan_row = await cur.fetchone()
            if scan_row is None:
                return None

            await cur.execute(
                "SELECT report FROM evidence_reports WHERE scan_id = %s", (scan_uuid,)
            )
            report_row = await cur.fetchone()

    result: dict[str, Any] = {
        "scan": scan_row,
        "report": report_row["report"] if report_row is not None else None,
        "is_latest_reported": False,
        "latest_scan_id": None,
    }
    if report_row is None:
        return result  # still queued/running, or a lost dashboard POST -- nothing to merge yet

    # Transaction above is already closed -- this is a fresh call, not a
    # nested transaction (psycopg supports nesting via savepoints, but there
    # is no need to rely on that here at all).
    latest_merged = await repository.get_report_by_commit_or_digest(
        conn, commit_sha=scan_row["commit_sha"], image_digest=scan_row["image_digest"]
    )
    if latest_merged is not None:
        # Compare as uuid.UUID objects, NOT raw strings: the merged report's
        # "scan_id" field is whatever string the orchestrator originally
        # embedded in the stored jsonb (api/evidence_report.schema.json's
        # format:uuid does not constrain case), while `scan_uuid` here is
        # always canonical lowercase (uuid.UUID.__str__'s own rendering). A
        # bare string `==` would wrongly declare an uppercase-UUID report
        # "not the latest" even when it is -- the exact case-sensitivity
        # pitfall db/repository.py's own author already found and fixed
        # once, at the SQL layer, for this same field (schema.sql's
        # evidence_reports_scan_id_matches_report CHECK casts to ::uuid
        # rather than comparing text, for identically this reason).
        latest_report_scan_id = uuid.UUID(str(latest_merged["scan_id"]))
        if latest_report_scan_id == scan_uuid:
            result["report"] = latest_merged
            result["is_latest_reported"] = True
        else:
            result["latest_scan_id"] = str(latest_report_scan_id)
    return result
