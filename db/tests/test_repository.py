"""Tests for db/schema.sql and db/repository.py.

Three independent layers of coverage, deliberately kept separate:

1. No-database tests (always run): schema.sql's syntax, parsed against the
   real Postgres grammar (pglast, not a lenient approximation), plus every
   pure/non-I/O helper in db/repository.py -- the report-to-rows
   projections, the review-decision validation, and the human_review merge
   logic -- exercised directly against fixture data and, where relevant,
   re-validated against api/evidence_report.schema.json with jsonschema.

2. Fake-connection tests (always run, still no real database): a minimal
   recording/scripted stand-in for psycopg.AsyncConnection actually runs
   each of the five async repository functions end to end, so a NameError,
   a mismatched placeholder/param count, or a wrong SQL keyword inside any
   of them would fail a test today, not just "parse" -- every (sql,
   params) pair any of these functions ever sends is captured and both (a)
   parsed under the real Postgres grammar and (b) checked for a
   params/placeholder mismatch, generically, with no separately
   maintained, driftable copy of the SQL text anywhere in this file.

3. Live-database tests (skip gracefully, with an explicit reason, if
   nothing answers at POSTGRES_HOST:POSTGRES_PORT): round-trip
   create_scan/store_evidence_report/get_report_by_commit_or_digest/
   record_human_review/get_pending_reviews against a real server, plus
   things the two layers above structurally cannot see at all -- a CHECK
   constraint actually firing, Postgres's real ON CONFLICT upsert
   behavior, and the partial-unique-index design for human_reviews
   actually distinguishing "same build" from "different build, same
   finding_id" the way schema.sql's own comment claims it does.

Run: python3 -m pytest db/tests/test_repository.py -v
(run as a module, `-m pytest`, from the repo root, so the repo root lands
on sys.path the same way it would for any other process started from
there -- see the sys.path.insert below for why this file doesn't strictly
depend on that, though.)
"""

from __future__ import annotations

import asyncio
import json
import copy
import os
import re
import socket
import sys
import uuid
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import jsonschema
import psycopg
from psycopg.errors import UniqueViolation
import pytest
from pglast import parse_sql

REPO_ROOT = Path(__file__).resolve().parents[2]
DB_DIR = REPO_ROOT / "db"
API_DIR = REPO_ROOT / "api"

# db/ has no __init__.py (matching this repo's existing convention -- see
# api/, guardrails/, which are plain directories too, not Python packages)
# so make the repo root importable explicitly rather than relying on
# whichever sys.path pytest happens to set up for a given invocation style.
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from db import repository  # noqa: E402 -- import after sys.path fix-up, by necessity


# ============================================================================
# Fixture data
# ============================================================================


def _make_fixture_report(
    *,
    scan_id: str | None = None,
    commit_sha: str | None = None,
) -> dict[str, Any]:
    """A complete, schema-valid evidence report for use across tests.

    One confirmed_exploitable (sqli, not reviewable -- R1) and one
    not_exploitable-but-reviewable (xss -- R6) finding, so a single fixture
    exercises both the "always block" path and the HITL merge path.
    """
    return {
        "schema_version": "1.0.0",
        "scan_id": scan_id or str(uuid.uuid4()),
        "commit_sha": commit_sha or "abc1234",
        "target": {
            "name": "OWASP Juice Shop",
            "ref": "./sandbox/juice-shop/docker-compose.fragment.yml",
        },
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
                "summary": "Blind SQLi confirmed via out-of-band callback on /rest/products/search",
                "affected_endpoint": "GET /rest/products/search",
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
                "coverage_ref": "obj://coverage/xss-baseline-scan-1",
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


EVIDENCE_SCHEMA = __import__("json").loads((API_DIR / "evidence_report.schema.json").read_text())


def _assert_matches_evidence_schema(instance: dict[str, Any]) -> None:
    jsonschema.Draft202012Validator(EVIDENCE_SCHEMA).validate(instance)


# ============================================================================
# 1a. schema.sql syntax/structure (no database needed)
# ============================================================================


def _parsed_schema_statements():
    sql_text = (DB_DIR / "schema.sql").read_text()
    return parse_sql(sql_text)


def test_schema_sql_parses_against_real_postgres_grammar():
    """schema.sql must parse cleanly under pglast's real Postgres grammar.

    This is the "syntax-level check" the brief allows in place of a live
    database -- deliberately a real-grammar parser (pglast, libpg_query
    bindings), not a lenient/approximate SQL tokenizer, so it actually
    catches a typo'd keyword or malformed constraint the way a real server
    would reject it.
    """
    stmts = _parsed_schema_statements()
    assert len(stmts) > 0


def test_schema_sql_defines_exactly_the_expected_tables():
    stmts = _parsed_schema_statements()
    created_tables = {
        raw.stmt.relation.relname
        for raw in stmts
        if type(raw.stmt).__name__ == "CreateStmt"
    }
    # llm_vendors added by a later task (dashboard/vendors.py's vendor/
    # API-key registry) -- appended, not a rewrite of this file's own
    # original five tables above it; see db/schema.sql's own llm_vendors
    # comment for the full design reasoning.
    assert created_tables == {
        "scans",
        "evidence_reports",
        "findings",
        "human_reviews",
        "target_allowlist",
        "llm_vendors",
    }


def test_schema_sql_every_create_table_is_if_not_exists():
    stmts = _parsed_schema_statements()
    for raw in stmts:
        node = raw.stmt
        if type(node).__name__ == "CreateStmt":
            assert node.if_not_exists, f"{node.relation.relname} is missing IF NOT EXISTS"


def test_schema_sql_every_index_is_if_not_exists():
    stmts = _parsed_schema_statements()
    for raw in stmts:
        node = raw.stmt
        if type(node).__name__ == "IndexStmt":
            assert node.if_not_exists, f"{node.idxname} is missing IF NOT EXISTS"


def test_schema_sql_seed_insert_is_on_conflict_do_nothing():
    stmts = _parsed_schema_statements()
    insert_stmts = [raw.stmt for raw in stmts if type(raw.stmt).__name__ == "InsertStmt"]
    assert len(insert_stmts) == 1
    insert = insert_stmts[0]
    assert insert.relation.relname == "target_allowlist"
    assert insert.onConflictClause is not None


def test_schema_sql_human_reviews_uniqueness_is_partial_not_plain():
    """The two uniqueness indexes must carry a WHERE predicate (partial), per
    schema.sql's own documented reasoning for why a plain UNIQUE constraint
    was deliberately not used."""
    stmts = _parsed_schema_statements()
    uidx_by_name = {
        raw.stmt.idxname: raw.stmt
        for raw in stmts
        if type(raw.stmt).__name__ == "IndexStmt" and raw.stmt.unique
    }
    assert set(uidx_by_name) == {
        "human_reviews_commit_finding_uidx",
        "human_reviews_digest_finding_uidx",
    }
    for idx in uidx_by_name.values():
        assert idx.whereClause is not None


def test_schema_sql_scans_has_expected_check_constraints():
    stmts = _parsed_schema_statements()
    for raw in stmts:
        node = raw.stmt
        if type(node).__name__ == "CreateStmt" and node.relation.relname == "scans":
            conames = {
                elt.conname
                for elt in node.tableElts
                if type(elt).__name__ == "Constraint" and elt.conname
            }
            assert conames == {
                "scans_commit_or_digest_required",
                "scans_commit_sha_format",
                "scans_image_digest_format",
                "scans_vuln_classes_valid",
                "scans_llm_provider_valid",
                "scans_status_valid",
                "scans_gate_verdict_valid",
                "scans_inconclusive_reason_valid",
                "scans_inconclusive_reason_biconditional",
                "scans_terminal_has_verdict",
                "scans_failed_is_inconclusive",
            }
            return
    pytest.fail("scans CreateStmt not found")


def test_schema_sql_llm_vendors_has_expected_named_constraints():
    """Mirrors test_schema_sql_scans_has_expected_check_constraints above,
    for the llm_vendors table a later task appended -- every CHECK/UNIQUE
    constraint that table's own schema.sql comment documents must actually
    be present under its documented name, with none missing or typo'd.
    vendor_label's uniqueness is deliberately a table CONSTRAINT here
    (CONSTR_UNIQUE), not a separate CREATE UNIQUE INDEX statement -- see
    test_schema_sql_human_reviews_uniqueness_is_partial_not_plain above,
    which already proves the only UNIQUE IndexStmts in this whole file are
    human_reviews' own two; this test is what proves vendor_label's
    uniqueness exists at all, just not as that kind of node.
    """
    stmts = _parsed_schema_statements()
    for raw in stmts:
        node = raw.stmt
        if type(node).__name__ == "CreateStmt" and node.relation.relname == "llm_vendors":
            conames = {
                elt.conname
                for elt in node.tableElts
                if type(elt).__name__ == "Constraint" and elt.conname
            }
            assert conames == {
                "llm_vendors_vendor_label_unique",
                "llm_vendors_vendor_label_not_blank",
                "llm_vendors_provider_type_valid",
                "llm_vendors_api_key_source_valid",
                "llm_vendors_api_key_env_var_format",
                "llm_vendors_local_has_no_key_source",
                "llm_vendors_none_has_no_key_material",
                "llm_vendors_env_var_source_shape",
                "llm_vendors_encrypted_source_shape",
                "llm_vendors_masked_key_biconditional",
            }
            return
    pytest.fail("llm_vendors CreateStmt not found")


# ============================================================================
# 1b. Pure helpers in db/repository.py (no database needed)
# ============================================================================


def test_require_commit_or_digest_rejects_neither():
    with pytest.raises(ValueError):
        repository._require_commit_or_digest(None, None)
    repository._require_commit_or_digest("abc1234", None)
    repository._require_commit_or_digest(None, "sha256:" + "0" * 64)


@pytest.mark.parametrize(
    "decision,reason,should_raise",
    [
        ("confirm_exploitable", None, False),
        ("confirm_exploitable", "", False),
        ("confirm_not_exploitable", "verified manually", False),
        ("confirm_not_exploitable", None, True),
        ("confirm_not_exploitable", "   ", True),
        ("confirm_not_exploitable", "", True),
        ("not_a_real_decision", "whatever", True),
    ],
)
def test_validate_review_decision(decision, reason, should_raise):
    if should_raise:
        with pytest.raises(ValueError):
            repository._validate_review_decision(decision, reason)
    else:
        repository._validate_review_decision(decision, reason)


def test_scan_row_from_report_extracts_expected_fields():
    report = _make_fixture_report(commit_sha="deadbee")
    row = repository._scan_row_from_report(report, status="completed")
    assert row["scan_id"] == uuid.UUID(report["scan_id"])
    assert row["commit_sha"] == "deadbee"
    assert row["image_digest"] is None
    assert row["target_ref"] == "./sandbox/juice-shop/docker-compose.fragment.yml"
    assert row["target_name"] == "OWASP Juice Shop"
    assert row["vuln_classes_requested"] == ["sqli", "xss"]
    assert row["llm_provider"] == "local"
    assert row["llm_model"] == "qwen2.5:7b-instruct"
    assert row["status"] == "completed"
    assert row["gate_verdict"] == "block"
    assert row["inconclusive_reason"] is None
    assert row["started_at"] == datetime(2026, 10, 31, 10, 0, 0, tzinfo=timezone.utc)
    assert row["finished_at"] == datetime(2026, 10, 31, 10, 5, 0, tzinfo=timezone.utc)


def test_findings_rows_from_report_extracts_each_finding():
    report = _make_fixture_report()
    rows = repository._findings_rows_from_report(report)
    assert len(rows) == 2
    by_id = {row["finding_id"]: row for row in rows}
    assert by_id["f-sqli-1"]["verdict"] == "confirmed_exploitable"
    assert by_id["f-sqli-1"]["coverage_ref"] is None
    assert by_id["f-xss-1"]["verdict"] == "not_exploitable"
    assert by_id["f-xss-1"]["review_status"] == "reviewable"
    assert by_id["f-xss-1"]["coverage_ref"] == "obj://coverage/xss-baseline-scan-1"


def test_validate_evidence_report_accepts_valid_fixture():
    repository.validate_evidence_report(_make_fixture_report())


def test_validate_evidence_report_rejects_missing_required_field():
    report = _make_fixture_report()
    del report["llm"]
    with pytest.raises(repository.ReportValidationError):
        repository.validate_evidence_report(report)


def test_validate_evidence_report_rejects_bad_enum_value():
    report = _make_fixture_report()
    report["findings"][0]["verdict"] = "definitely_exploitable"
    with pytest.raises(repository.ReportValidationError):
        repository.validate_evidence_report(report)


def test_merge_human_reviews_sets_expected_shape_and_validates():
    report = _make_fixture_report()
    original = copy.deepcopy(report)
    reviews = [
        {
            "finding_id": "f-xss-1",
            "reviewer_identity": "alice",
            "decision": "confirm_not_exploitable",
            "reason": "manually verified, payload set covered, no execution",
            "recorded_at": datetime(2026, 10, 31, 11, 0, 0, tzinfo=timezone.utc),
        }
    ]
    merged = repository._merge_human_reviews_into_report(report, reviews)

    # the input report must not have been mutated
    assert report == original

    xss_finding = next(f for f in merged["findings"] if f["id"] == "f-xss-1")
    assert xss_finding["human_review"] == {
        "reviewer_identity": "alice",
        "decision": "confirm_not_exploitable",
        "reason": "manually verified, payload set covered, no execution",
        "recorded_at": "2026-10-31T11:00:00+00:00",
    }
    sqli_finding = next(f for f in merged["findings"] if f["id"] == "f-sqli-1")
    assert "human_review" not in sqli_finding

    _assert_matches_evidence_schema(merged)


def test_merge_human_reviews_omits_reason_key_entirely_when_none():
    """Finding.human_review.reason has minLength 1 -- if present at all, it
    must be a non-empty string. A naive merge that sets reason=None would
    produce a schema-invalid report; this is exactly the bug this test
    exists to catch."""
    report = _make_fixture_report()
    reviews = [
        {
            "finding_id": "f-xss-1",
            "reviewer_identity": "bob",
            "decision": "confirm_exploitable",
            "reason": None,
            "recorded_at": datetime(2026, 10, 31, 11, 0, 0, tzinfo=timezone.utc),
        }
    ]
    merged = repository._merge_human_reviews_into_report(report, reviews)
    xss_finding = next(f for f in merged["findings"] if f["id"] == "f-xss-1")
    assert "reason" not in xss_finding["human_review"]
    _assert_matches_evidence_schema(merged)


def test_merge_human_reviews_naive_null_reason_would_have_failed_schema():
    """Negative control for the test above: prove the schema really does
    reject a null reason key, so "it validated" above is meaningful and not
    just a validator that accepts anything."""
    report = _make_fixture_report()
    bad = copy.deepcopy(report)
    bad["findings"][1]["human_review"] = {
        "reviewer_identity": "bob",
        "decision": "confirm_exploitable",
        "reason": None,
        "recorded_at": "2026-10-31T11:00:00+00:00",
    }
    with pytest.raises(jsonschema.exceptions.ValidationError):
        _assert_matches_evidence_schema(bad)


def test_merge_human_reviews_no_matching_review_leaves_findings_unchanged():
    report = _make_fixture_report()
    merged = repository._merge_human_reviews_into_report(report, reviews=[])
    assert merged == report
    for finding in merged["findings"]:
        assert "human_review" not in finding


def test_conninfo_from_env_uses_compose_defaults_when_unset():
    conninfo = repository.conninfo_from_env(env={})
    assert f"host={repository.DEFAULT_POSTGRES_HOST}" in conninfo
    assert f"dbname={repository.DEFAULT_POSTGRES_DB}" in conninfo
    assert f"user={repository.DEFAULT_POSTGRES_USER}" in conninfo


def test_conninfo_from_env_honors_overrides():
    conninfo = repository.conninfo_from_env(
        env={"POSTGRES_HOST": "pg.example", "POSTGRES_DB": "other"}
    )
    assert "host=pg.example" in conninfo
    assert "dbname=other" in conninfo


# ============================================================================
# 1c. Fake-connection tests -- exercise all five async functions' actual
#     SQL-building/parameter-binding logic, with no real database.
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


_NAMED_PLACEHOLDER_RE = re.compile(r"%\((\w+)\)s")


def _assert_sql_well_formed(sql: str, params: Any) -> None:
    """A captured (sql, params) pair must parse under the real Postgres
    grammar once placeholders are replaced with NULL, and `params` must
    actually match what the SQL text asks for -- a missing dict key, or a
    positional-count mismatch, would be a silent bug against a real server
    that this catches instead."""
    named = set(_NAMED_PLACEHOLDER_RE.findall(sql))
    positional_count = sql.count("%s")

    cleaned = _NAMED_PLACEHOLDER_RE.sub("NULL", sql).replace("%s", "NULL")
    parse_sql(cleaned if cleaned.rstrip().endswith(";") else cleaned + ";")

    if named:
        assert isinstance(params, dict), f"named placeholders {named} but params={params!r}: {sql}"
        missing = named - set(params)
        assert not missing, f"params missing keys {missing}: {sql}"
    elif positional_count:
        assert isinstance(params, (tuple, list)), (
            f"{positional_count} positional placeholders but params={params!r}: {sql}"
        )
        assert len(params) == positional_count, (
            f"{positional_count} positional placeholders but got {len(params)} params: {sql}"
        )
    else:
        assert params is None, f"no placeholders but params={params!r} was passed: {sql}"


def _assert_all_calls_well_formed(fake_conn: _FakeConnection) -> None:
    assert fake_conn.calls, "no SQL was executed at all"
    for sql, params in fake_conn.calls:
        _assert_sql_well_formed(sql, params)


def test_fake_create_scan_executes_one_well_formed_insert():
    conn = _FakeConnection()
    scan_id = uuid.uuid4()
    asyncio.run(
        repository.create_scan(
            conn,
            scan_id=scan_id,
            commit_sha="abc1234",
            target_ref="./sandbox/juice-shop/docker-compose.fragment.yml",
            vuln_classes_requested=["sqli"],
        )
    )
    _assert_all_calls_well_formed(conn)
    assert len(conn.calls) == 1
    sql, params = conn.calls[0]
    assert "INSERT INTO scans" in sql
    assert params[0] == scan_id


def test_fake_store_evidence_report_executes_well_formed_statements():
    conn = _FakeConnection()
    report = _make_fixture_report()
    asyncio.run(repository.store_evidence_report(conn, report))
    _assert_all_calls_well_formed(conn)
    sqls = [sql for sql, _ in conn.calls]
    assert any("INSERT INTO scans" in s and "ON CONFLICT" in s for s in sqls)
    assert any("INSERT INTO evidence_reports" in s for s in sqls)
    assert any("DELETE FROM findings" in s for s in sqls)
    finding_inserts = [c for c in conn.calls if "INSERT INTO findings" in c[0]]
    assert len(finding_inserts) == len(report["findings"])  # one executemany call per row


def test_fake_get_report_by_commit_or_digest_happy_path_merges_reviews():
    report = _make_fixture_report(commit_sha="abc1234")
    scan_report_row = {
        "scan_id": report["scan_id"],
        "commit_sha": "abc1234",
        "image_digest": None,
        "report": report,
    }
    review_rows = [
        {
            "finding_id": "f-xss-1",
            "decision": "confirm_not_exploitable",
            "reviewer_identity": "alice",
            "reason": "checked manually",
            "recorded_at": datetime(2026, 10, 31, 11, 0, 0, tzinfo=timezone.utc),
        }
    ]
    conn = _FakeConnection(responses=[scan_report_row, review_rows])
    result = asyncio.run(repository.get_report_by_commit_or_digest(conn, commit_sha="abc1234"))
    _assert_all_calls_well_formed(conn)
    assert len(conn.calls) == 2
    xss = next(f for f in result["findings"] if f["id"] == "f-xss-1")
    assert xss["human_review"]["decision"] == "confirm_not_exploitable"
    _assert_matches_evidence_schema(result)


def test_fake_get_report_by_commit_or_digest_not_found_short_circuits():
    conn = _FakeConnection(responses=[None])
    result = asyncio.run(repository.get_report_by_commit_or_digest(conn, commit_sha="abc1234"))
    assert result is None
    assert len(conn.calls) == 1  # the human_reviews query never ran
    _assert_all_calls_well_formed(conn)


def test_fake_record_human_review_binds_both_identifiers_from_matched_scan():
    """The caller passes ONLY commit_sha; the scripted match row (standing
    in for the matched scan) has BOTH identifiers set -- the INSERT must
    carry both, per record_human_review's own documented reasoning."""
    digest = "sha256:" + "0" * 64
    match_row = {"review_status": "reviewable", "commit_sha": "abc1234", "image_digest": digest}
    inserted_row = {
        "id": 1,
        "commit_sha": "abc1234",
        "image_digest": digest,
        "finding_id": "f-xss-1",
        "decision": "confirm_not_exploitable",
        "reviewer_identity": "alice",
        "reason": "checked manually",
        "recorded_at": datetime(2026, 10, 31, 11, 0, 0, tzinfo=timezone.utc),
    }
    conn = _FakeConnection(responses=[match_row, inserted_row])
    result = asyncio.run(
        repository.record_human_review(
            conn,
            commit_sha="abc1234",
            finding_id="f-xss-1",
            decision="confirm_not_exploitable",
            reviewer_identity="alice",
            reason="checked manually",
        )
    )
    _assert_all_calls_well_formed(conn)
    insert_sql, insert_params = next(c for c in conn.calls if "INSERT INTO human_reviews" in c[0])
    assert insert_params[0] == "abc1234"
    assert insert_params[1] == digest  # bound even though the caller only passed commit_sha
    assert result == inserted_row


def test_fake_record_human_review_rejects_when_not_reviewable_without_inserting():
    match_row = {"review_status": "not_applicable", "commit_sha": "abc1234", "image_digest": None}
    conn = _FakeConnection(responses=[match_row])
    with pytest.raises(repository.ReviewNotEligibleError):
        asyncio.run(
            repository.record_human_review(
                conn,
                commit_sha="abc1234",
                finding_id="f-sqli-1",
                decision="confirm_exploitable",
                reviewer_identity="alice",
            )
        )
    assert len(conn.calls) == 1  # no INSERT was ever attempted
    _assert_all_calls_well_formed(conn)


def test_fake_record_human_review_rejects_when_no_matching_finding():
    conn = _FakeConnection(responses=[None])
    with pytest.raises(repository.ReviewNotEligibleError):
        asyncio.run(
            repository.record_human_review(
                conn,
                commit_sha="abc1234",
                finding_id="no-such-finding",
                decision="confirm_exploitable",
                reviewer_identity="alice",
            )
        )
    assert len(conn.calls) == 1
    _assert_all_calls_well_formed(conn)


def test_fake_record_human_review_translates_unique_violation():
    match_row = {"review_status": "reviewable", "commit_sha": "abc1234", "image_digest": None}
    conn = _FakeConnection(responses=[match_row, _Raise(UniqueViolation("duplicate key"))])
    with pytest.raises(repository.ReviewAlreadyRecordedError):
        asyncio.run(
            repository.record_human_review(
                conn,
                commit_sha="abc1234",
                finding_id="f-xss-1",
                decision="confirm_exploitable",
                reviewer_identity="alice",
            )
        )
    _assert_all_calls_well_formed(conn)


def test_fake_get_pending_reviews_executes_well_formed_query_and_returns_rows():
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
    conn = _FakeConnection(responses=[rows])
    result = asyncio.run(repository.get_pending_reviews(conn))
    _assert_all_calls_well_formed(conn)
    assert result == rows
    assert len(conn.calls) == 1


def test_fake_apply_schema_passes_whole_file_through_with_no_params():
    conn = _FakeConnection()
    asyncio.run(repository.apply_schema(conn))
    assert len(conn.calls) == 1
    sql, params = conn.calls[0]
    assert params is None
    assert "CREATE TABLE IF NOT EXISTS scans" in sql
    assert "INSERT INTO target_allowlist" in sql
    _assert_all_calls_well_formed(conn)  # re-parses the whole file via the real code path too


# ============================================================================
# 3. Live-database tests -- skipped with an explicit reason if nothing is
#    listening at POSTGRES_HOST:POSTGRES_PORT (the docker-compose stack is
#    deliberately not brought up for this task; see this task's final
#    write-up).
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
        conn = await psycopg.AsyncConnection.connect(
            repository.conninfo_from_env(), connect_timeout=timeout
        )
        await conn.close()

    try:
        asyncio.run(_try_connect())
    except Exception as exc:  # noqa: BLE001 -- any failure here just means "skip"
        return False, f"TCP port open but Postgres handshake failed at {host}:{port} ({exc})"
    return True, ""


_PG_REACHABLE, _PG_SKIP_REASON = _probe_postgres()
_SKIP_MSG = (
    f"Postgres not reachable -- {_PG_SKIP_REASON} -- skipping live-database "
    "tests (expected when the docker-compose stack isn't up; see this "
    "task's final write-up)."
)


def _skip_unless_live_pg() -> None:
    if not _PG_REACHABLE:
        pytest.skip(_SKIP_MSG)


async def _cleanup(conn: psycopg.AsyncConnection, *, scan_id: uuid.UUID, commit_sha: str) -> None:
    async with conn.transaction():
        await conn.execute("DELETE FROM human_reviews WHERE commit_sha = %s", (commit_sha,))
        await conn.execute("DELETE FROM scans WHERE scan_id = %s", (scan_id,))


async def _schema_apply_and_allowlist_seed_body() -> None:
    conn = await repository.connect()
    try:
        await repository.apply_schema(conn)
        await repository.apply_schema(conn)  # idempotency, against a real server

        async with conn.cursor() as cur:
            await cur.execute(
                "SELECT target_id FROM target_allowlist WHERE target_id IN ('juice-shop', 'dvwa')"
            )
            rows = {row[0] for row in await cur.fetchall()}
        assert rows == {"juice-shop", "dvwa"}
    finally:
        await conn.close()


def test_live_apply_schema_is_idempotent_and_seeds_allowlist():
    _skip_unless_live_pg()
    asyncio.run(_schema_apply_and_allowlist_seed_body())


async def _scan_report_review_lifecycle_body() -> None:
    conn = await repository.connect()
    commit_sha = uuid.uuid4().hex[:12]
    scan_id = uuid.uuid4()
    report = _make_fixture_report(scan_id=str(scan_id), commit_sha=commit_sha)
    try:
        await repository.apply_schema(conn)

        await repository.create_scan(
            conn,
            scan_id=scan_id,
            commit_sha=commit_sha,
            target_ref=report["target"]["ref"],
            target_name=report["target"]["name"],
            vuln_classes_requested=report["vuln_classes_requested"],
            status="running",
        )

        # No report yet -> None, not an error.
        assert await repository.get_report_by_commit_or_digest(conn, commit_sha=commit_sha) is None

        await repository.store_evidence_report(conn, report)
        # Re-POST the identical report: must not duplicate findings.
        await repository.store_evidence_report(conn, report)

        fetched = await repository.get_report_by_commit_or_digest(conn, commit_sha=commit_sha)
        assert fetched is not None
        assert fetched["scan_id"] == str(scan_id)
        assert len(fetched["findings"]) == 2
        assert all("human_review" not in f for f in fetched["findings"])
        _assert_matches_evidence_schema(fetched)

        async with conn.cursor() as cur:
            await cur.execute("SELECT count(*) FROM findings WHERE scan_id = %s", (scan_id,))
            (count,) = await cur.fetchone()
        assert count == 2  # not 4 -- the re-POST replaced, not accumulated

        pending = await repository.get_pending_reviews(conn)
        pending_ids = {row["finding_id"] for row in pending if row["commit_sha"] == commit_sha}
        assert pending_ids == {"f-xss-1"}
        xss_pending = next(row for row in pending if row["finding_id"] == "f-xss-1" and row["commit_sha"] == commit_sha)
        assert xss_pending["automatic_outcome"] == "inconclusive"

        # Not reviewable (R1, agent already fully trusted) -> rejected.
        with pytest.raises(repository.ReviewNotEligibleError):
            await repository.record_human_review(
                conn,
                commit_sha=commit_sha,
                finding_id="f-sqli-1",
                decision="confirm_exploitable",
                reviewer_identity="alice",
            )

        # confirm_not_exploitable with no reason -> rejected before any write.
        with pytest.raises(ValueError):
            await repository.record_human_review(
                conn,
                commit_sha=commit_sha,
                finding_id="f-xss-1",
                decision="confirm_not_exploitable",
                reviewer_identity="alice",
            )

        recorded = await repository.record_human_review(
            conn,
            commit_sha=commit_sha,
            finding_id="f-xss-1",
            decision="confirm_not_exploitable",
            reviewer_identity="alice",
            reason="manually verified, payload set covered, no execution observed",
        )
        assert recorded["commit_sha"] == commit_sha
        assert recorded["decision"] == "confirm_not_exploitable"

        # A second decision on the same (build, finding) is rejected.
        with pytest.raises(repository.ReviewAlreadyRecordedError):
            await repository.record_human_review(
                conn,
                commit_sha=commit_sha,
                finding_id="f-xss-1",
                decision="confirm_exploitable",
                reviewer_identity="carol",
            )

        after_review = await repository.get_report_by_commit_or_digest(conn, commit_sha=commit_sha)
        xss_finding = next(f for f in after_review["findings"] if f["id"] == "f-xss-1")
        assert xss_finding["human_review"]["decision"] == "confirm_not_exploitable"
        assert xss_finding["human_review"]["reviewer_identity"] == "alice"
        _assert_matches_evidence_schema(after_review)

        pending_after = await repository.get_pending_reviews(conn)
        pending_ids_after = {row["finding_id"] for row in pending_after if row["commit_sha"] == commit_sha}
        assert pending_ids_after == set()
    finally:
        await _cleanup(conn, scan_id=scan_id, commit_sha=commit_sha)
        await conn.close()


def test_live_scan_report_review_lifecycle():
    _skip_unless_live_pg()
    asyncio.run(_scan_report_review_lifecycle_body())


async def _check_constraint_and_uniqueness_body() -> None:
    conn = await repository.connect()
    commit_a = uuid.uuid4().hex[:12]
    commit_b = uuid.uuid4().hex[:12]
    scan_a = uuid.uuid4()
    scan_b = uuid.uuid4()
    try:
        await repository.apply_schema(conn)

        # scans_commit_or_digest_required must actually fire on a real server.
        with pytest.raises(psycopg.errors.CheckViolation):
            async with conn.transaction():
                await conn.execute(
                    """
                    INSERT INTO scans (scan_id, target_ref, vuln_classes_requested)
                    VALUES (%s, 'x', ARRAY['sqli'])
                    """,
                    (uuid.uuid4(),),
                )

        # Two DIFFERENT builds, same finding_id -- both must be allowed (this
        # is the exact case schema.sql's human_reviews comment claims a
        # plain UNIQUE constraint with NULLS NOT DISTINCT would break).
        await repository.create_scan(
            conn, scan_id=scan_a, commit_sha=commit_a, target_ref="x", vuln_classes_requested=["sqli"]
        )
        await repository.create_scan(
            conn, scan_id=scan_b, commit_sha=commit_b, target_ref="x", vuln_classes_requested=["sqli"]
        )
        # Only a scan with a stored report can be reviewed.
        for scan_id in (scan_a, scan_b):
            await conn.execute(
                "INSERT INTO evidence_reports (scan_id, report) VALUES (%s, %s)",
                (scan_id, json.dumps({"scan_id": str(scan_id)})),
            )
        async with conn.transaction():
            await conn.execute(
                """
                INSERT INTO findings (scan_id, finding_id, vuln_class, verdict, confidence, summary, agent_type, review_status)
                VALUES (%s, 'shared-finding', 'sqli', 'confirmed_exploitable', 0.9, 's', 'static', 'reviewable')
                """,
                (scan_a,),
            )
            await conn.execute(
                """
                INSERT INTO findings (scan_id, finding_id, vuln_class, verdict, confidence, summary, agent_type, review_status)
                VALUES (%s, 'shared-finding', 'sqli', 'confirmed_exploitable', 0.9, 's', 'static', 'reviewable')
                """,
                (scan_b,),
            )

        await repository.record_human_review(
            conn, commit_sha=commit_a, finding_id="shared-finding",
            decision="confirm_exploitable", reviewer_identity="alice",
        )
        # Different build, same finding_id -- must succeed, not collide.
        await repository.record_human_review(
            conn, commit_sha=commit_b, finding_id="shared-finding",
            decision="confirm_exploitable", reviewer_identity="alice",
        )
        # Same build again -- must be rejected.
        with pytest.raises(repository.ReviewAlreadyRecordedError):
            await repository.record_human_review(
                conn, commit_sha=commit_a, finding_id="shared-finding",
                decision="confirm_exploitable", reviewer_identity="bob",
            )
    finally:
        await _cleanup(conn, scan_id=scan_a, commit_sha=commit_a)
        await _cleanup(conn, scan_id=scan_b, commit_sha=commit_b)
        await conn.close()


def test_live_check_constraint_and_cross_build_uniqueness():
    _skip_unless_live_pg()
    asyncio.run(_check_constraint_and_uniqueness_body())
