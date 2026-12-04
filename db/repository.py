"""db/repository.py -- thin async data-access layer over db/schema.sql.

SentinelGate's durable store for scan state, evidence reports, and
human_review decisions (docs/api-contract.md Sec3a/Sec5: the dashboard is
the system of record, backed by this schema, with one narrow write surface
-- POST /reviews -- which calls `record_human_review` below). The dashboard
imports these functions directly.

Deliberately NOT an ORM: every function here is a plain async function
taking an already-open `psycopg.AsyncConnection` as its first argument and
running a small number of explicit, readable SQL statements. Connection/pool
lifecycle is the caller's job -- use `open_pool()`/`conninfo_from_env()`
below to build one, or construct your own `psycopg.AsyncConnection` however
your application already manages connections.

Usage sketch (the caller's responsibility, not this module's):

    import psycopg
    from db import repository

    async def main() -> None:
        async with await psycopg.AsyncConnection.connect(
            repository.conninfo_from_env()
        ) as conn:
            await repository.apply_schema(conn)
            await repository.create_scan(
                conn,
                scan_id=scan_id,
                commit_sha=commit_sha,
                target_ref="./sandbox/juice-shop/docker-compose.fragment.yml",
                vuln_classes_requested=["sqli", "xss"],
            )

Or, for a pooled FastAPI-style app:

    pool = repository.open_pool()
    await pool.open()
    ...
    async with pool.connection() as conn:
        report = await repository.get_report_by_commit_or_digest(
            conn, commit_sha=commit_sha
        )

Every function that writes wraps its own work in `async with
conn.transaction():`, so each call is atomic and self-contained regardless
of how the caller otherwise manages the connection's transaction state --
callers never need to remember to commit.
"""

from __future__ import annotations

import copy
import functools
import json
import os
import uuid
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import jsonschema
import psycopg
from psycopg.errors import UniqueViolation
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from psycopg_pool import AsyncConnectionPool

# ============================================================================
# Constants
# ============================================================================

# Matches api/evidence_report.schema.json's VulnClass enum and
# ScanCreateRequest.vuln_classes' documented default
# (api/openapi.yaml), and schema.sql's scans_vuln_classes_valid CHECK.
ALL_VULN_CLASSES: tuple[str, ...] = ("sqli", "xss", "rce", "upload_traversal")
# Additional OWASP classes that appear only in seeded/demo reports (orchestrator/demo_report.py),
# never from the real verifier pipeline; listed so analytics/queries don't treat them as unknown.
DEMO_EXTRA_VULN_CLASSES: tuple[str, ...] = ("broken_auth", "access_control", "ssrf", "sensitive_data", "security_misconfig", "xxe", "vulnerable_component")

_VALID_DECISIONS: tuple[str, ...] = ("confirm_exploitable", "confirm_not_exploitable")

# docker-compose.yml's postgres service: POSTGRES_DB/POSTGRES_USER/
# POSTGRES_PASSWORD env vars and their defaults, mirrored exactly. HOST/
# PORT are this module's own addition (compose doesn't need them -- the
# orchestrator runs host-native per docker-compose.yml's own header
# comment, and connects to the published 127.0.0.1:5434 port), so they get
# sensible host-native defaults instead.
DEFAULT_POSTGRES_HOST = "localhost"
DEFAULT_POSTGRES_PORT = "5434"
DEFAULT_POSTGRES_DB = "sentinelgate"
DEFAULT_POSTGRES_USER = "sentinelgate"
DEFAULT_POSTGRES_PASSWORD = "sentinelgate-dev-only"  # noqa: S105 -- documented dev-only default, matches docker-compose.yml

SCHEMA_SQL_PATH = Path(__file__).resolve().parent / "schema.sql"
_EVIDENCE_SCHEMA_PATH = Path(__file__).resolve().parent.parent / "api" / "evidence_report.schema.json"


# ============================================================================
# Domain errors
# ============================================================================


class RepositoryError(Exception):
    """Base class for this module's own domain errors (not psycopg's)."""


class ReportValidationError(RepositoryError):
    """Raised by store_evidence_report when the report fails schema validation.

    Postgres is meant to be the durable source of truth a later recheck
    re-derives gate_verdict from (guardrails/POLICY.md Sec6.2.3) -- storing
    a structurally invalid report would quietly defeat that. Format
    assertions (date-time/uuid/uri-reference) are deliberately NOT checked
    here, consistent with jsonschema's own default of skipping format
    checks unless an explicit FormatChecker is supplied: full format-level
    validation is the API/Verifier layer's job, upstream of this store.
    """


class ReviewNotEligibleError(RepositoryError):
    """Raised by record_human_review for a finding that is not reviewable.

    Only R2, R5, R6 of guardrails/POLICY.md Sec6.1's outcome table are ever
    reviewable; this guards that invariant at the one write surface that
    can create a human_review row at all (Sec6.3's "validates the binding").
    """


class ReviewAlreadyRecordedError(RepositoryError):
    """Raised when a live decision already exists for this (build, finding_id).

    Re-review is a deliberately unsupported, separate future feature -- see
    schema.sql's human_reviews table comment for the full reasoning.
    """


# ============================================================================
# Connection / pool helpers
# ============================================================================


def conninfo_from_env(env: Mapping[str, str] | None = None) -> str:
    """Build a libpq conninfo string from POSTGRES_* env vars.

    Mirrors docker-compose.yml's postgres service env vars and defaults
    exactly (POSTGRES_DB/POSTGRES_USER/POSTGRES_PASSWORD); POSTGRES_HOST/
    POSTGRES_PORT are this module's own extension for a host-native caller
    (see DEFAULT_POSTGRES_HOST/PORT above).
    """
    source = os.environ if env is None else env
    return psycopg.conninfo.make_conninfo(
        host=source.get("POSTGRES_HOST", DEFAULT_POSTGRES_HOST),
        port=source.get("POSTGRES_PORT", DEFAULT_POSTGRES_PORT),
        dbname=source.get("POSTGRES_DB", DEFAULT_POSTGRES_DB),
        user=source.get("POSTGRES_USER", DEFAULT_POSTGRES_USER),
        password=source.get("POSTGRES_PASSWORD", DEFAULT_POSTGRES_PASSWORD),
    )


def open_pool(conninfo: str | None = None, **kwargs: Any) -> AsyncConnectionPool:
    """Construct (but do not open) a connection pool.

    Returns with `open=False` so construction never blocks/warns -- the
    caller must `await pool.open()` before use (and `await pool.close()`
    on shutdown). Kept as a plain constructor call, not a context manager,
    since pool lifetime is normally tied to an application's startup/
    shutdown hooks (e.g. FastAPI lifespan), not to one function call.
    """
    kwargs.setdefault("open", False)
    kwargs.setdefault("min_size", 1)
    return AsyncConnectionPool(conninfo or conninfo_from_env(), **kwargs)


async def connect(conninfo: str | None = None, **kwargs: Any) -> psycopg.AsyncConnection:
    """Convenience single-connection opener, for scripts/tests/one-off calls."""
    return await psycopg.AsyncConnection.connect(conninfo or conninfo_from_env(), **kwargs)


async def apply_schema(conn: psycopg.AsyncConnection, schema_path: Path | str | None = None) -> None:
    """Apply db/schema.sql (or an explicit path) in one transaction.

    Idempotent, same as the file itself (CREATE TABLE/INDEX ... IF NOT
    EXISTS, INSERT ... ON CONFLICT DO NOTHING) -- safe to call every time
    an application starts up. NOT invoked automatically anywhere: compose
    does not mount this file into postgres's /docker-entrypoint-initdb.d,
    so a caller (dashboard/orchestrator startup, or a CLI `db init`
    command) must call this explicitly, or run `psql ... -f db/schema.sql`
    by hand.

    Executed as a single multi-statement string with no bound parameters
    deliberately -- psycopg sends an unparameterized query through
    Postgres's simple query protocol, which (unlike the extended/
    parameterized protocol used whenever parameters ARE passed) allows
    multiple ';'-separated statements in one message.
    """
    path = Path(schema_path) if schema_path is not None else SCHEMA_SQL_PATH
    sql_text = path.read_text()
    async with conn.transaction():
        await conn.execute(sql_text)


# ============================================================================
# Pure helpers (no I/O -- fully unit-testable without a database)
# ============================================================================


def _require_commit_or_digest(commit_sha: str | None, image_digest: str | None) -> None:
    """Mirror the anyOf(commit_sha, image_digest) rule at the Python layer.

    The DB layer already enforces this (schema.sql's
    scans_commit_or_digest_required / human_reviews_commit_or_digest_required
    CHECK constraints) -- this is purely a friendlier error message before
    paying for a round trip, not the authoritative enforcement point.
    """
    if commit_sha is None and image_digest is None:
        raise ValueError(
            "at least one of commit_sha/image_digest is required "
            "(api/evidence_report.schema.json's top-level anyOf; mirrored "
            "as a CHECK constraint in schema.sql)"
        )


def _validate_review_decision(decision: str, reason: str | None) -> None:
    """guardrails/POLICY.md Sec6.2.5: reason required (non-empty) iff confirm_not_exploitable."""
    if decision not in _VALID_DECISIONS:
        raise ValueError(f"decision must be one of {_VALID_DECISIONS!r}, got {decision!r}")
    if decision == "confirm_not_exploitable" and not (reason and reason.strip()):
        raise ValueError(
            "reason is required and must be non-empty when "
            "decision='confirm_not_exploitable' (guardrails/POLICY.md "
            "Sec6.2.5) -- this is the only decision that can turn a "
            "BLOCK/INCONCLUSIVE outcome into PASS, so it is the only one "
            "that needs justification"
        )


def _scan_row_from_report(report: Mapping[str, Any], *, status: str) -> dict[str, Any]:
    """Extract the scans-row fields an evidence report implies.

    Pure projection, no DB access -- used by store_evidence_report, and
    directly unit-testable with a plain fixture dict.
    """
    target = report["target"]
    llm = report["llm"]
    return {
        "scan_id": uuid.UUID(report["scan_id"]),
        "commit_sha": report.get("commit_sha"),
        "image_digest": report.get("image_digest"),
        "target_ref": target["ref"],
        "target_name": target["name"],
        "vuln_classes_requested": list(report["vuln_classes_requested"]),
        "llm_provider": llm["provider"],
        "llm_model": llm["model"],
        "status": status,
        "gate_verdict": report["gate_verdict"],
        "inconclusive_reason": report.get("inconclusive_reason"),
        "started_at": datetime.fromisoformat(report["started_at"]),
        "finished_at": datetime.fromisoformat(report["finished_at"]),
    }


def _findings_rows_from_report(report: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Extract the findings-table rows an evidence report implies.

    Pure projection, no DB access -- see _scan_row_from_report.
    """
    return [
        {
            "finding_id": finding["id"],
            "vuln_class": finding["vuln_class"],
            "verdict": finding["verdict"],
            "confidence": finding["confidence"],
            "summary": finding["summary"],
            "agent_type": finding["agent_type"],
            "review_status": finding["review_status"],
            "coverage_ref": finding.get("coverage_ref"),
        }
        for finding in report["findings"]
    ]


def _isoformat_utc(value: datetime) -> str:
    """Render a (possibly naive) datetime as an RFC3339/ISO-8601 UTC string."""
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


def _merge_human_reviews_into_report(
    report: Mapping[str, Any], reviews: Sequence[Mapping[str, Any]]
) -> dict[str, Any]:
    """Overlay recorded human_review decisions onto a report's findings.

    Pure, no DB access -- `reviews` is any sequence of mappings with
    `finding_id`/`reviewer_identity`/`decision`/`reason`/`recorded_at` keys
    (e.g. rows fetched with psycopg's dict_row factory, or plain test
    fixtures). This is what a recheck re-derives gate_verdict from
    (guardrails/POLICY.md Sec6.2.3) -- the result is deep-copied so the
    caller's original `report` object is never mutated.

    The merged `human_review` object is built to match
    api/evidence_report.schema.json's Finding.human_review shape exactly:
    additionalProperties is false there, so only the four allowed keys are
    ever set, and `reason` (minLength 1) is omitted entirely rather than
    set to null when the recorded decision has no reason (always true for
    confirm_exploitable, per Sec6.2.5).
    """
    merged = copy.deepcopy(dict(report))
    reviews_by_finding = {review["finding_id"]: review for review in reviews}
    for finding in merged.get("findings", []):
        row = reviews_by_finding.get(finding.get("id"))
        if row is None:
            continue
        human_review: dict[str, Any] = {
            "reviewer_identity": row["reviewer_identity"],
            "decision": row["decision"],
            "recorded_at": _isoformat_utc(row["recorded_at"]),
        }
        if row.get("reason") is not None:
            human_review["reason"] = row["reason"]
        finding["human_review"] = human_review
    return merged


@functools.lru_cache(maxsize=1)
def _load_evidence_schema() -> dict[str, Any]:
    return json.loads(_EVIDENCE_SCHEMA_PATH.read_text())


def validate_evidence_report(report: Mapping[str, Any]) -> None:
    """Validate a report against api/evidence_report.schema.json.

    Structural validation only (required fields, enums, if/then/allOf
    invariants) -- no format-assertion checking, see ReportValidationError's
    docstring. Raises ReportValidationError (not jsonschema's own exception
    type) so callers of this module don't need to import jsonschema
    themselves to catch it.
    """
    validator = jsonschema.Draft202012Validator(_load_evidence_schema())
    errors = sorted(validator.iter_errors(dict(report)), key=lambda e: list(e.path))
    if errors:
        preview = "; ".join(f"{list(e.path)}: {e.message}" for e in errors[:5])
        raise ReportValidationError(
            f"evidence report failed schema validation "
            f"({len(errors)} error(s), first {min(5, len(errors))} shown): {preview}"
        )


# ============================================================================
# Repository functions
# ============================================================================


async def create_scan(
    conn: psycopg.AsyncConnection,
    *,
    scan_id: uuid.UUID | str,
    target_ref: str,
    commit_sha: str | None = None,
    image_digest: str | None = None,
    target_name: str | None = None,
    vuln_classes_requested: Sequence[str] = ALL_VULN_CLASSES,
    llm_provider: str = "local",
    llm_model: str | None = None,
    status: str = "queued",
) -> None:
    """Register a freshly-minted scan (POST /scans time), before any findings exist.

    This is the row GET /scans/{scan_id} and a dashboard scan-history list
    read while the scan is still queued/running. The terminal transition
    (status -> completed/failed, gate_verdict, findings) happens later via
    store_evidence_report; there is no separate update_scan_status function.
    """
    _require_commit_or_digest(commit_sha, image_digest)
    async with conn.transaction():
        await conn.execute(
            """
            INSERT INTO scans (
                scan_id, commit_sha, image_digest, target_ref, target_name,
                vuln_classes_requested, llm_provider, llm_model, status
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                uuid.UUID(str(scan_id)),
                commit_sha,
                image_digest,
                target_ref,
                target_name,
                list(vuln_classes_requested),
                llm_provider,
                llm_model,
                status,
            ),
        )


async def store_evidence_report(
    conn: psycopg.AsyncConnection,
    report: Mapping[str, Any],
    *,
    status: str = "completed",
) -> None:
    """Persist a complete evidence report (api/evidence_report.schema.json).

    Idempotent: re-POSTing the same report -- the orchestrator's documented
    retry-with-backoff behavior for reports containing a reviewable finding
    (docs/api-contract.md Sec3a) -- upserts the scans row, overwrites the
    stored jsonb, and replaces the findings projection; it never duplicates
    rows or errors on a duplicate delivery.

    `status` defaults to "completed" because the evidence report itself
    carries no ScanState value (that is a ScanStatus-only field,
    api/openapi.yaml) -- pass status="failed" explicitly when storing a
    report for a run that ended abnormally (the report's own
    gate_verdict=inconclusive, required by docs/api-contract.md Sec1's
    invariant for a failed run, is also enforced by schema.sql's
    scans_failed_is_inconclusive constraint, so an inconsistent combination
    is rejected by the database regardless).

    Raises ReportValidationError before writing anything if `report` does
    not match api/evidence_report.schema.json.
    """
    validate_evidence_report(report)
    scan_row = _scan_row_from_report(report, status=status)
    finding_rows = _findings_rows_from_report(report)

    async with conn.transaction():
        await conn.execute(
            """
            INSERT INTO scans (
                scan_id, commit_sha, image_digest, target_ref, target_name,
                vuln_classes_requested, llm_provider, llm_model, status,
                gate_verdict, inconclusive_reason, started_at, finished_at
            ) VALUES (
                %(scan_id)s, %(commit_sha)s, %(image_digest)s, %(target_ref)s,
                %(target_name)s, %(vuln_classes_requested)s, %(llm_provider)s,
                %(llm_model)s, %(status)s, %(gate_verdict)s,
                %(inconclusive_reason)s, %(started_at)s, %(finished_at)s
            )
            ON CONFLICT (scan_id) DO UPDATE SET
                commit_sha = EXCLUDED.commit_sha,
                image_digest = EXCLUDED.image_digest,
                target_ref = EXCLUDED.target_ref,
                target_name = EXCLUDED.target_name,
                vuln_classes_requested = EXCLUDED.vuln_classes_requested,
                llm_provider = EXCLUDED.llm_provider,
                llm_model = EXCLUDED.llm_model,
                status = EXCLUDED.status,
                gate_verdict = EXCLUDED.gate_verdict,
                inconclusive_reason = EXCLUDED.inconclusive_reason,
                started_at = EXCLUDED.started_at,
                finished_at = EXCLUDED.finished_at
            """,
            scan_row,
        )
        await conn.execute(
            """
            INSERT INTO evidence_reports (scan_id, report)
            VALUES (%s, %s)
            ON CONFLICT (scan_id) DO UPDATE SET
                report = EXCLUDED.report,
                received_at = now()
            """,
            (scan_row["scan_id"], Jsonb(dict(report))),
        )
        await conn.execute("DELETE FROM findings WHERE scan_id = %s", (scan_row["scan_id"],))
        if finding_rows:
            async with conn.cursor() as cur:
                await cur.executemany(
                    """
                    INSERT INTO findings (
                        scan_id, finding_id, vuln_class, verdict, confidence,
                        summary, agent_type, review_status, coverage_ref
                    ) VALUES (
                        %(scan_id)s, %(finding_id)s, %(vuln_class)s, %(verdict)s,
                        %(confidence)s, %(summary)s, %(agent_type)s,
                        %(review_status)s, %(coverage_ref)s
                    )
                    """,
                    [{"scan_id": scan_row["scan_id"], **row} for row in finding_rows],
                )


async def get_report_by_commit_or_digest(
    conn: psycopg.AsyncConnection,
    *,
    commit_sha: str | None = None,
    image_digest: str | None = None,
) -> dict[str, Any] | None:
    """Fetch the latest stored evidence report for a build, with reviews merged in.

    This is what a "recheck" (guardrails/POLICY.md Sec6.2.3) re-derives
    gate_verdict from: a GET against stored state, never a new scan.

    "Latest" means the most recently FINISHED scan of this build that
    actually has a stored report -- ordered by the report's own
    `finished_at`, falling back to `created_at` as a tiebreaker -- not the
    most recently created scan row. Those differ whenever a rescan is
    queued (a fresh scans row with a later created_at) before an earlier
    rescan's report has actually landed, or a delayed dashboard-POST retry
    (docs/api-contract.md Sec3a) makes reports arrive out of creation
    order: `finished_at` comes from the report itself, so it cannot be
    reordered by either race. record_human_review and get_pending_reviews
    use this exact same definition (duplicated as identical SQL, not a
    shared view, to keep this module thin and explicit) --
    `Finding.id` is only unique within one scan
    (api/evidence_report.schema.json), so picking a DIFFERENT "latest scan"
    in different functions could let a review bind to a finding_id that
    isn't in the report this function would return, silently orphaning it.

    Joins human_reviews on the matched scan row's own commit_sha/
    image_digest -- not just the caller's lookup argument -- so a review
    recorded under whichever identifier wasn't used for this particular
    lookup is still found and merged in.

    Returns None if no scan for this build has a stored report yet
    (queued/running, or a lost dashboard POST -- docs/api-contract.md
    Sec4's documented gap for reviewable findings specifically).
    """
    _require_commit_or_digest(commit_sha, image_digest)

    async with conn.transaction():
        async with conn.cursor(row_factory=dict_row) as cur:
            await cur.execute(
                """
                SELECT s.scan_id, s.commit_sha, s.image_digest, er.report
                FROM scans s
                JOIN evidence_reports er ON er.scan_id = s.scan_id
                WHERE (%(commit_sha)s::text IS NOT NULL AND s.commit_sha = %(commit_sha)s)
                   OR (%(image_digest)s::text IS NOT NULL AND s.image_digest = %(image_digest)s)
                ORDER BY s.finished_at DESC, s.created_at DESC
                LIMIT 1
                """,
                {"commit_sha": commit_sha, "image_digest": image_digest},
            )
            latest = await cur.fetchone()
            if latest is None:
                return None

            await cur.execute(
                """
                SELECT finding_id, decision, reviewer_identity, reason, recorded_at
                FROM human_reviews
                WHERE (%(commit_sha)s::text IS NOT NULL AND commit_sha = %(commit_sha)s)
                   OR (%(image_digest)s::text IS NOT NULL AND image_digest = %(image_digest)s)
                """,
                {
                    "commit_sha": latest["commit_sha"],
                    "image_digest": latest["image_digest"],
                },
            )
            review_rows = await cur.fetchall()

    return _merge_human_reviews_into_report(latest["report"], review_rows)


async def record_human_review(
    conn: psycopg.AsyncConnection,
    *,
    finding_id: str,
    decision: str,
    reviewer_identity: str,
    commit_sha: str | None = None,
    image_digest: str | None = None,
    reason: str | None = None,
) -> dict[str, Any]:
    """Record a human_review decision for one finding (the dashboard's POST /reviews).

    Only legal for a finding currently flagged review_status=reviewable
    (guardrails/POLICY.md Sec6.1: exactly R2, R5, R6) in the build's
    CURRENT report -- "current" meaning the exact same latest-finished,
    actually-reported scan get_report_by_commit_or_digest would return for
    this build (see that function's docstring for why this has to be the
    same definition everywhere, not independently "any scan of this build
    that happens to have this finding_id"). Raises ReviewNotEligibleError
    if no such finding exists in that scan's report or it isn't reviewable
    there, which is this function's share of Sec6.3's "validates the
    binding" requirement.

    The decision is stored keyed by BOTH commit_sha and image_digest taken
    from the MATCHED scan row, never just whichever single identifier the
    caller looked it up by -- otherwise a commit-keyed and a digest-keyed
    decision for the very same build could both be inserted, defeating the
    uniqueness rule in schema.sql.

    Raises ReviewAlreadyRecordedError if a live decision already exists for
    this (build, finding_id) -- re-review is deliberately unsupported (see
    schema.sql's human_reviews comment).
    """
    _require_commit_or_digest(commit_sha, image_digest)
    _validate_review_decision(decision, reason)

    async with conn.transaction():
        async with conn.cursor(row_factory=dict_row) as cur:
            await cur.execute(
                """
                WITH latest AS (
                    SELECT s.scan_id, s.commit_sha, s.image_digest
                    FROM scans s
                    JOIN evidence_reports er ON er.scan_id = s.scan_id
                    WHERE (%(commit_sha)s::text IS NOT NULL AND s.commit_sha = %(commit_sha)s)
                       OR (%(image_digest)s::text IS NOT NULL AND s.image_digest = %(image_digest)s)
                    ORDER BY s.finished_at DESC, s.created_at DESC
                    LIMIT 1
                )
                SELECT f.review_status, latest.commit_sha, latest.image_digest
                FROM latest
                JOIN findings f ON f.scan_id = latest.scan_id AND f.finding_id = %(finding_id)s
                """,
                {
                    "finding_id": finding_id,
                    "commit_sha": commit_sha,
                    "image_digest": image_digest,
                },
            )
            match = await cur.fetchone()

        if match is None:
            raise ReviewNotEligibleError(
                f"no finding {finding_id!r} in this build's current (latest-reported) "
                "scan -- check it was spelled correctly and belongs to the most recent "
                "report for this commit_sha/image_digest, not an older rescan"
            )
        if match["review_status"] != "reviewable":
            raise ReviewNotEligibleError(
                f"finding {finding_id!r} has review_status={match['review_status']!r}, "
                "not reviewable (guardrails/POLICY.md Sec6.1: only R2/R5/R6 are ever reviewable)"
            )

        try:
            async with conn.cursor(row_factory=dict_row) as cur:
                await cur.execute(
                    """
                    INSERT INTO human_reviews (
                        commit_sha, image_digest, finding_id, decision,
                        reviewer_identity, reason
                    ) VALUES (%s, %s, %s, %s, %s, %s)
                    RETURNING id, commit_sha, image_digest, finding_id, decision,
                              reviewer_identity, reason, recorded_at
                    """,
                    (
                        match["commit_sha"],
                        match["image_digest"],
                        finding_id,
                        decision,
                        reviewer_identity,
                        reason,
                    ),
                )
                inserted = await cur.fetchone()
        except UniqueViolation as exc:
            raise ReviewAlreadyRecordedError(
                f"finding {finding_id!r} for this build already has a recorded "
                "decision -- re-review is not supported by this schema (see "
                "schema.sql's human_reviews comment)"
            ) from exc

    return inserted


async def get_pending_reviews(conn: psycopg.AsyncConnection) -> list[dict[str, Any]]:
    """List reviewable findings with no recorded decision yet.

    guardrails/POLICY.md Sec6.3's "list pending reviews" contract: each row
    includes `automatic_outcome` (the BLOCK/INCONCLUSIVE outcome that
    already applies, per Sec6.1's table) so a reviewer isn't guessing what
    they're changing.

    Uses the exact same "latest reported scan per build" definition as
    get_report_by_commit_or_digest/record_human_review (see the former's
    docstring): first collapse to one scan per (commit_sha, image_digest)
    via `DISTINCT ON`, ordered by `finished_at`/`created_at` -- picking the
    scan BEFORE looking at any finding's review_status -- then join that
    scan's findings and filter on reviewable-and-undecided. Filtering
    review_status before picking the latest scan would let a finding a
    later rescan already resolved automatically keep showing up as pending
    forever, just because an earlier scan of the same build once flagged
    it reviewable.
    """
    async with conn.transaction():
        async with conn.cursor(row_factory=dict_row) as cur:
            await cur.execute(
                """
                WITH latest_scans AS (
                    SELECT DISTINCT ON (s.commit_sha, s.image_digest)
                        s.scan_id, s.commit_sha, s.image_digest
                    FROM scans s
                    JOIN evidence_reports er ON er.scan_id = s.scan_id
                    ORDER BY s.commit_sha, s.image_digest, s.finished_at DESC, s.created_at DESC
                )
                SELECT
                    f.scan_id, f.finding_id, f.vuln_class, f.verdict, f.confidence,
                    f.summary, f.agent_type, f.coverage_ref, ls.commit_sha, ls.image_digest,
                    CASE WHEN f.verdict = 'confirmed_exploitable' THEN 'block'
                         ELSE 'inconclusive' END AS automatic_outcome
                FROM latest_scans ls
                JOIN findings f ON f.scan_id = ls.scan_id
                LEFT JOIN human_reviews hr
                    ON hr.finding_id = f.finding_id
                   AND (
                        (ls.commit_sha IS NOT NULL AND hr.commit_sha = ls.commit_sha)
                        OR (ls.image_digest IS NOT NULL AND hr.image_digest = ls.image_digest)
                   )
                WHERE f.review_status = 'reviewable' AND hr.id IS NULL
                ORDER BY ls.commit_sha, ls.image_digest, f.finding_id
                """
            )
            return await cur.fetchall()
