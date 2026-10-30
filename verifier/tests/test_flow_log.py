"""Tests for verifier/flow_log.py.

All fixtures are hand-constructed JSONL matching telemetry/mitmproxy/FLOW_LOG_FORMAT.md's
documented flow-record shape field-for-field -- no real mitmproxy container was available in
this environment (Docker stack not running for this task), so these are synthetic, not
captured live. See that doc's own "Flow record shape" section for the exact fields used here.

Run: python3 -m pytest verifier/tests/test_flow_log.py -v
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from verifier import flow_log as fl

SCAN_ID = "11111111-1111-1111-1111-111111111111"


def make_record(**overrides: Any) -> dict[str, Any]:
    """One well-formed flow record matching FLOW_LOG_FORMAT.md exactly, with sane defaults
    for every field, overridable per test.
    """
    record = {
        "schema_version": "1.0.0",
        "record_type": "http_flow",
        "flow_id": "3f9c2e2a-0000-0000-0000-000000000001",
        "scan_id": SCAN_ID,
        "scan_id_raw": SCAN_ID,
        "vuln_class": "sqli",
        "payload_id": "dvwa_union_canary_reflection",
        "agent_id": "sqli-static-agent",
        "method": "GET",
        "url": "http://dvwa:80/vulnerabilities/sqli/?id=1&Submit=Submit",
        "target_id": "dvwa",
        "timestamp_start": 1769900000.0,
        "timestamp_end": 1769900000.2,
        "status_code": 200,
        "request_headers": {"X-SentinelGate-Payload-Id": "dvwa_union_canary_reflection"},
        "response_headers": {"Content-Type": "text/html"},
        "request_body_ref": None,
        "response_body_ref": None,
        "request_body_truncated": False,
        "response_body_truncated": False,
        "policy_decision": {"allowed": True, "reason": "ok"},
        "dvwa_cookie_pinned": False,
        "dvwa_original_security_cookie": None,
        "blocked_dvwa_state_change": False,
        "error": None,
    }
    record.update(overrides)
    return record


# ---------------------------------------------------------------------------
# load_flow_log
# ---------------------------------------------------------------------------


def test_load_flow_log_parses_jsonl_in_order_and_skips_malformed_lines(tmp_path: Path):
    r1 = make_record(flow_id="flow-1", payload_id="p1")
    r2 = make_record(flow_id="flow-2", payload_id="p2")
    path = tmp_path / f"{SCAN_ID}.jsonl"
    path.write_text(
        json.dumps(r1) + "\n"
        + "{not valid json\n"
        + "\n"  # blank line, must be skipped silently
        + json.dumps(r2) + "\n"
    )

    records = fl.load_flow_log(path)

    assert [r["flow_id"] for r in records] == ["flow-1", "flow-2"]


def test_load_flow_log_missing_file_raises(tmp_path: Path):
    with pytest.raises(FileNotFoundError):
        fl.load_flow_log(tmp_path / "does-not-exist.jsonl")


# ---------------------------------------------------------------------------
# filter_records
# ---------------------------------------------------------------------------


def test_filter_records_by_each_control_header_field():
    records = [
        make_record(flow_id="a", scan_id="scan-1", vuln_class="sqli", payload_id="p1", agent_id="agent-1"),
        make_record(flow_id="b", scan_id="scan-1", vuln_class="xss", payload_id="p2", agent_id="agent-1"),
        make_record(flow_id="c", scan_id="scan-2", vuln_class="sqli", payload_id="p1", agent_id="agent-2"),
    ]

    assert [r["flow_id"] for r in fl.filter_records(records, scan_id="scan-1")] == ["a", "b"]
    assert [r["flow_id"] for r in fl.filter_records(records, vuln_class="sqli")] == ["a", "c"]
    assert [r["flow_id"] for r in fl.filter_records(records, payload_id="p1")] == ["a", "c"]
    assert [r["flow_id"] for r in fl.filter_records(records, agent_id="agent-2")] == ["c"]
    assert [r["flow_id"] for r in fl.filter_records(records, scan_id="scan-1", vuln_class="sqli")] == ["a"]
    assert len(fl.filter_records(records)) == 3


# ---------------------------------------------------------------------------
# is_delivered
# ---------------------------------------------------------------------------


def test_is_delivered_true_for_a_normal_allowed_response():
    record = make_record(status_code=200, error=None, policy_decision={"allowed": True, "reason": "ok"})
    assert fl.is_delivered(record) is True


def test_is_delivered_false_for_a_policy_blocked_request_even_with_a_synthesized_status():
    """FLOW_LOG_FORMAT.md: a normal request()-stage deny still gets a synthesized status_code
    (the "clean 403 body") but policy_decision.allowed=False -- never actually delivered."""
    record = make_record(status_code=403, error=None, policy_decision={"allowed": False, "reason": "denied"})
    assert fl.is_delivered(record) is False


def test_is_delivered_false_when_error_and_null_status_override_allowed_true():
    """FLOW_LOG_FORMAT.md's documented backstop-kill edge case: a non-null error together with
    a null status_code means "never delivered", OVERRIDING a stale policy_decision.allowed=True
    left over from request()'s now-superseded check."""
    record = make_record(
        status_code=None, error="connection killed by server_connect backstop",
        policy_decision={"allowed": True, "reason": "request()-stage check (now superseded)"},
    )
    assert fl.is_delivered(record) is False


def test_is_delivered_false_when_policy_decision_missing_entirely():
    record = make_record(status_code=200, error=None)
    del record["policy_decision"]
    assert fl.is_delivered(record) is False


# ---------------------------------------------------------------------------
# check_coverage
# ---------------------------------------------------------------------------

DVWA_SQLI_PAYLOAD_IDS = (
    "dvwa_blind_boolean_true_condition",
    "dvwa_blind_boolean_false_control",
    "dvwa_blind_time_based_sleep",
    "dvwa_union_canary_reflection",
    "dvwa_error_based_extractvalue_canary",
)


def _all_delivered_records(payload_ids, **common_overrides):
    return [
        make_record(flow_id=f"flow-{pid}", payload_id=pid, status_code=200, error=None, **common_overrides)
        for pid in payload_ids
    ]


def test_check_coverage_proven_true_when_every_baseline_payload_delivered():
    records = _all_delivered_records(DVWA_SQLI_PAYLOAD_IDS)

    result = fl.check_coverage(records, "sqli", "dvwa", scan_id_bucket=SCAN_ID)

    assert result.proven is True
    assert result.missing_payload_ids == frozenset()
    assert result.expected_payload_ids == frozenset(DVWA_SQLI_PAYLOAD_IDS)
    assert result.coverage_ref == f"{SCAN_ID}.jsonl?vuln_class=sqli"


def test_check_coverage_proven_false_when_a_baseline_payload_is_missing():
    incomplete = DVWA_SQLI_PAYLOAD_IDS[:-1]
    records = _all_delivered_records(incomplete)

    result = fl.check_coverage(records, "sqli", "dvwa", scan_id_bucket=SCAN_ID)

    assert result.proven is False
    assert result.missing_payload_ids == {DVWA_SQLI_PAYLOAD_IDS[-1]}


def test_check_coverage_a_policy_blocked_payload_does_not_count_as_sent():
    records = _all_delivered_records(DVWA_SQLI_PAYLOAD_IDS)
    # Overwrite one payload's only record with a policy-blocked (never-delivered) one.
    blocked_id = "dvwa_union_canary_reflection"
    records = [r for r in records if r["payload_id"] != blocked_id]
    records.append(
        make_record(
            flow_id="flow-blocked", payload_id=blocked_id, status_code=403,
            error=None, policy_decision={"allowed": False, "reason": "denied"},
        )
    )

    result = fl.check_coverage(records, "sqli", "dvwa", scan_id_bucket=SCAN_ID)

    assert result.proven is False
    assert blocked_id in result.missing_payload_ids


def test_check_coverage_scopes_to_requested_scan_id_when_records_span_multiple_scans():
    scan_a_records = _all_delivered_records(DVWA_SQLI_PAYLOAD_IDS, scan_id="scan-a")
    scan_b_incomplete = _all_delivered_records(DVWA_SQLI_PAYLOAD_IDS[:1], scan_id="scan-b")
    mixed = scan_a_records + scan_b_incomplete

    result_a = fl.check_coverage(mixed, "sqli", "dvwa", scan_id_bucket="scan-a", scan_id="scan-a")
    result_b = fl.check_coverage(mixed, "sqli", "dvwa", scan_id_bucket="scan-b", scan_id="scan-b")

    assert result_a.proven is True
    assert result_b.proven is False


# ---------------------------------------------------------------------------
# extract_canary
# ---------------------------------------------------------------------------


def test_extract_canary_from_url_query_param():
    record = make_record(
        url="http://dvwa:80/vulnerabilities/sqli/?id=%27+UNION+SELECT+%27sgcanary-0123456789abcdef%27%2C%27"
        "sgcanary-0123456789abcdef%27--+&Submit=Submit"
    )
    assert fl.extract_canary(record) == "sgcanary-0123456789abcdef"


def test_extract_canary_returns_none_when_absent_anywhere():
    record = make_record(url="http://dvwa:80/vulnerabilities/sqli/?id=1&Submit=Submit")
    assert fl.extract_canary(record) is None


def test_extract_canary_returns_none_for_none_record():
    assert fl.extract_canary(None) is None


def test_extract_canary_reads_request_body_file_when_flows_root_given(tmp_path: Path):
    bodies_dir = tmp_path / "bodies"
    bodies_dir.mkdir()
    (bodies_dir / "flow-x-req.bin").write_bytes(
        b'{"email": "admin@juice-sh.op\'-- sgcanary-fedcba9876543210", "password": "x"}'
    )
    record = make_record(
        method="POST", url="http://juice-shop:3000/rest/user/login",
        request_body_ref="bodies/flow-x-req.bin",
    )

    found = fl.extract_canary(record, flows_root=tmp_path)

    assert found == "sgcanary-fedcba9876543210"


def test_extract_canary_without_flows_root_cannot_see_body_only_canary():
    record = make_record(
        method="POST", url="http://juice-shop:3000/rest/user/login",
        request_body_ref="bodies/flow-x-req.bin",
    )
    # No flows_root given -> body is never read -> nothing found (url has no canary at all here).
    assert fl.extract_canary(record, flows_root=None) is None


# ---------------------------------------------------------------------------
# read_body_text (incl. path-traversal guard)
# ---------------------------------------------------------------------------


def test_read_body_text_reads_a_real_body_file(tmp_path: Path):
    (tmp_path / "bodies").mkdir()
    (tmp_path / "bodies" / "flow-1-resp.bin").write_bytes(b"hello world")

    assert fl.read_body_text(tmp_path, "bodies/flow-1-resp.bin") == "hello world"


def test_read_body_text_none_ref_returns_none():
    assert fl.read_body_text("/tmp", None) is None


def test_read_body_text_missing_file_returns_none(tmp_path: Path):
    assert fl.read_body_text(tmp_path, "bodies/does-not-exist.bin") is None


def test_read_body_text_refuses_path_traversal_outside_flows_root(tmp_path: Path):
    outside = tmp_path.parent / "outside-secret.txt"
    outside.write_text("should never be read via a flows_root escape")
    try:
        flows_root = tmp_path / "flows"
        flows_root.mkdir()
        ref = "../" * 3 + "outside-secret.txt"

        assert fl.read_body_text(flows_root, ref) is None
    finally:
        outside.unlink(missing_ok=True)


def test_read_body_text_caps_at_max_bytes(tmp_path: Path):
    (tmp_path / "bodies").mkdir()
    (tmp_path / "bodies" / "big.bin").write_bytes(b"x" * 100)

    assert fl.read_body_text(tmp_path, "bodies/big.bin", max_bytes=10) == "x" * 10
