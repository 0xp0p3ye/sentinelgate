"""Tests for verifier/verify.py -- the orchestration point.

Schema validation uses the exact same jsonschema pattern as tests/unit/test_api_contract.py
(Draft202012Validator + Registry + FORMAT_CHECKER explicitly enabled, per docs/api-contract.md
Sec7) -- scoped to the ``Finding`` sub-schema for per-finding checks, and to the whole document
for the "assemble a minimal full report" checks advisor review asked for (catches
review_status/gate_verdict cross-field interactions a Finding-only check cannot see).

All telemetry here is synthetic, hand-constructed JSONL-shaped dicts -- no live Docker/
mitmproxy/Ollama/Playwright stack was available in this environment. Every test that needs an
``agents.base.AgentRunResult`` constructs one directly (a plain dataclass, no I/O in its
constructor) rather than running a real ``ExploitAgent.run()``.

Run: python3 -m pytest verifier/tests/test_verify.py -v
"""
from __future__ import annotations

import json
import pathlib

import pytest
from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError
from referencing import Registry, Resource

from agents.base import AgentRunResult, AgentSelfReport
from guardrails import outcome as O
from verifier import verify as v
from verifier.playwright_check import PlaywrightCheckResult

API_DIR = pathlib.Path(__file__).resolve().parents[2] / "api"
EVIDENCE_SCHEMA = json.loads((API_DIR / "evidence_report.schema.json").read_text())
EVIDENCE_FILE_URI = (API_DIR / "evidence_report.schema.json").as_uri()
FORMAT_CHECKER = Draft202012Validator.FORMAT_CHECKER

_registry = Registry().with_resources(
    [
        (EVIDENCE_SCHEMA["$id"], Resource.from_contents(EVIDENCE_SCHEMA)),
        (EVIDENCE_FILE_URI, Resource.from_contents(EVIDENCE_SCHEMA)),
    ]
)
finding_validator = Draft202012Validator(
    {"$ref": f"{EVIDENCE_FILE_URI}#/$defs/Finding"}, registry=_registry, format_checker=FORMAT_CHECKER
)
report_validator = Draft202012Validator(EVIDENCE_SCHEMA, registry=_registry, format_checker=FORMAT_CHECKER)

CT = 0.7  # confidence_threshold -- guardrails/default_config.json's hitl.confidence_review_upper_bound
CL = 0.05  # confidence_review_lower_bound


# ---------------------------------------------------------------------------
# Fixture builders
# ---------------------------------------------------------------------------


def make_agent_run_result(
    *, vuln_class, target_id, scan_id="11111111-1111-1111-1111-111111111111",
    inconclusive_reason=None, stopped_reason="finished_by_agent", agent_type="static",
) -> AgentRunResult:
    return AgentRunResult(
        vuln_class=vuln_class,
        agent_id=f"{vuln_class}-static-agent",
        agent_type=agent_type,
        target_id=target_id,
        scan_id=scan_id,
        summary="agent's own self-reported rationale -- MUST NOT appear in the real Finding",
        affected_endpoint=None,
        agent_self_report=AgentSelfReport(verdict_hint="inconclusive", confidence_hint=0.1, rationale="self-report"),
        http_calls=[],
        budget_usage={"steps_used": 1, "tokens_used": 100, "spend_usd": 0.0},
        stopped_reason=stopped_reason,
        inconclusive_reason=inconclusive_reason,
        transcript=[],
    )


def make_flow_record(*, scan_id, vuln_class, payload_id, method="GET", url, target_id, status_code=200,
                      body=None, headers=None, error=None, allowed=True, flow_id=None, elapsed_s=0.05):
    return {
        "schema_version": "1.0.0",
        "record_type": "http_flow",
        "flow_id": flow_id or f"flow-{payload_id}",
        "scan_id": scan_id,
        "scan_id_raw": scan_id,
        "vuln_class": vuln_class,
        "payload_id": payload_id,
        "agent_id": f"{vuln_class}-static-agent",
        "method": method,
        "url": url,
        "target_id": target_id,
        "timestamp_start": 1000.0,
        "timestamp_end": 1000.0 + elapsed_s,
        "status_code": status_code,
        "request_headers": {},
        "response_headers": {"Content-Type": "text/html"} if status_code is not None else None,
        "request_body_ref": None,
        "response_body_ref": None,
        "request_body_truncated": False,
        "response_body_truncated": False,
        "policy_decision": {"allowed": allowed, "reason": "ok" if allowed else "denied"},
        "dvwa_cookie_pinned": False,
        "dvwa_original_security_cookie": None,
        "blocked_dvwa_state_change": False,
        "error": error,
        # test-only convenience, not part of the real schema -- read back by this file's own
        # helper below via a parallel dict, never by verifier/flow_log.py itself.
        "_body": body,
    }


# ---------------------------------------------------------------------------
# Scenario: confirmed_exploitable (sqli, dvwa) -- also exercises:
#   - the boolean-blind paired-template exclusion (dvwa_blind_boolean_false_control firing
#     alone must NOT count),
#   - agent-failure precedence (a real llm_error/internal_error self-report must NOT
#     downgrade a telemetry-confirmed exploit to R9).
# ---------------------------------------------------------------------------

DVWA_SQLI_PAYLOAD_IDS = (
    "dvwa_blind_boolean_true_condition",
    "dvwa_blind_boolean_false_control",
    "dvwa_blind_time_based_sleep",
    "dvwa_union_canary_reflection",
    "dvwa_error_based_extractvalue_canary",
)


def _write_body(tmp_path, flow_id, body) -> str:
    bodies_dir = tmp_path / "bodies"
    bodies_dir.mkdir(exist_ok=True)
    (bodies_dir / f"{flow_id}-resp.bin").write_text(body)
    return f"bodies/{flow_id}-resp.bin"


def test_verify_finding_confirmed_exploitable_sqli_dvwa_union(tmp_path):
    scan_id = "11111111-1111-1111-1111-111111111111"
    target_id = "dvwa"
    canary = "sgcanary-0000000000000001"

    records = []
    for pid in DVWA_SQLI_PAYLOAD_IDS:
        rec = make_flow_record(
            scan_id=scan_id, vuln_class="sqli", payload_id=pid, target_id=target_id,
            url="http://dvwa:80/vulnerabilities/sqli/?id=x&Submit=Submit",
        )
        del rec["_body"]
        records.append(rec)

    def find(pid):
        return next(r for r in records if r["payload_id"] == pid)

    # TRUE half of the boolean-blind pair does NOT confirm (body lacks the magic string) --
    # which means the FALSE half (body_must_not_contain only) WILL trivially evaluate True on
    # its own body (a generic page with no "exists in the database" text at all). This is
    # exactly the paired-template risk this module's PAIRED_TEMPLATE_REQUIRES_SIBLING guards
    # against -- asserted explicitly below.
    find("dvwa_blind_boolean_true_condition")["response_body_ref"] = _write_body(
        tmp_path, "flow-dvwa_blind_boolean_true_condition", "User ID is MISSING from the database."
    )
    find("dvwa_blind_boolean_false_control")["response_body_ref"] = _write_body(
        tmp_path, "flow-dvwa_blind_boolean_false_control", "User ID is MISSING from the database."
    )
    find("dvwa_blind_time_based_sleep")["response_body_ref"] = _write_body(
        tmp_path, "flow-dvwa_blind_time_based_sleep", "fast response, no sleep"
    )
    find("dvwa_blind_time_based_sleep")["timestamp_end"] = 1000.05  # fast -- does not confirm
    find("dvwa_error_based_extractvalue_canary")["response_body_ref"] = _write_body(
        tmp_path, "flow-dvwa_error_based_extractvalue_canary", "no error here"
    )
    # The REAL confirming template: the canary is reflected back in the response body.
    find("dvwa_union_canary_reflection")["response_body_ref"] = _write_body(
        tmp_path, "flow-dvwa_union_canary_reflection", f"First name: {canary} Surname: {canary}"
    )

    agent_run_result = make_agent_run_result(
        vuln_class="sqli", target_id=target_id, scan_id=scan_id,
        # Realistic for this environment: the LLM phase failed (no Ollama models pulled) --
        # must NOT downgrade a phase-1, telemetry-confirmed exploit to R9.
        inconclusive_reason="internal_error", stopped_reason="llm_error",
    )

    result = v.verify_finding(
        agent_run_result,
        flow_records=records,
        confidence_threshold=CT,
        confidence_review_lower_bound=CL,
        finding_id="f-sqli-1",
        scan_id_bucket=scan_id,
        flows_root=tmp_path,
        canaries_by_payload_id={pid: canary for pid in DVWA_SQLI_PAYLOAD_IDS},
    )

    # Paired-template exclusion: false_control fired on its own weak criteria, but must not
    # count as independent confirmation since its sibling true_condition did not fire.
    false_control = next(r for r in result.template_results if r.payload_id == "dvwa_blind_boolean_false_control")
    assert false_control.confirmed is True
    assert false_control.counts_as_confirmation is False

    assert result.finding["verdict"] == "confirmed_exploitable"
    # canary_in_http_response declares evidence_types=("canary_exfiltrated", "http_response").
    # This module builds no dedicated "canary_exfiltrated" channel (see verifier/canary.py's
    # own documented SCOPE BOUNDARY) -- but since the http_response channel alone is what
    # independently satisfied evaluate() here (single-channel sufficiency, see
    # verify._fired_channels) AND the template declares canary_exfiltrated too, this module
    # credits BOTH weights as a single, real exfiltration proof:
    # 0.45 (base) + 0.10 (http_response) + 0.22 (canary_exfiltrated) = 0.77 -> R1 (auto-block).
    assert result.rule_id == "R1"
    assert result.automatic_outcome == "block"
    assert result.reviewable is False
    assert result.finding["review_status"] == "not_applicable"
    assert result.finding["telemetry_evidence"], "confirmed_exploitable must carry >=1 telemetry_evidence entry"
    assert {e["type"] for e in result.finding["telemetry_evidence"]} <= {"canary_exfiltrated", "http_response"}
    assert result.finding["affected_endpoint"] == "GET /vulnerabilities/sqli/"
    assert result.finding["coverage_ref"] == result.coverage.coverage_ref
    assert "agent_self_report" not in result.finding  # Sec0 -- never leaked into the real Finding
    assert agent_run_result.summary not in result.finding["summary"]  # never trust self-report text

    finding_validator.validate(result.finding)


def test_verify_finding_extracts_canary_from_get_url_without_override(tmp_path):
    """Real operating mode, not the convenience path every other scenario test above uses:
    NO canaries_by_payload_id override at all -- a real orchestrator cannot supply one
    (verifier/flow_log.py's own "CANARY-PROVENANCE GAP" note: agents.base.AgentRunResult does
    not retain per-payload canaries). The canary must be recovered from the flow log's own
    recorded GET URL via verifier.flow_log.extract_canary."""
    from urllib.parse import urlencode

    from agents.payloads import get_payloads_for_target, render_payload
    from agents.payloads._shared import generate_canary

    scan_id = "88888888-8888-8888-8888-888888888888"
    target_id = "dvwa"
    canary = generate_canary()
    templates = get_payloads_for_target("sqli", target_id)

    records = []
    for template in templates:
        this_canary = canary if template.name == "dvwa_union_canary_reflection" else generate_canary()
        rendered = render_payload(template, this_canary)
        url = f"http://dvwa:80{rendered.path}"
        if rendered.query_params:
            url += "?" + urlencode(rendered.query_params)
        rec = make_flow_record(scan_id=scan_id, vuln_class="sqli", payload_id=template.name,
                                target_id=target_id, url=url)
        rec.pop("_body")
        body = f"First name: {canary}" if template.name == "dvwa_union_canary_reflection" else "nothing interesting"
        rec["response_body_ref"] = _write_body(tmp_path, f"flow-{template.name}", body)
        records.append(rec)

    agent_run_result = make_agent_run_result(vuln_class="sqli", target_id=target_id, scan_id=scan_id)

    result = v.verify_finding(
        agent_run_result, flow_records=records, confidence_threshold=CT,
        confidence_review_lower_bound=CL, finding_id="f-sqli-get", scan_id_bucket=scan_id,
        flows_root=tmp_path,
        # deliberately NO canaries_by_payload_id override.
    )

    union_result = next(r for r in result.template_results if r.payload_id == "dvwa_union_canary_reflection")
    assert union_result.observation["canary"] == canary  # recovered purely from the recorded URL
    assert result.finding["verdict"] == "confirmed_exploitable"
    finding_validator.validate(result.finding)


def test_verify_finding_extracts_canary_from_post_body_via_flows_root(tmp_path):
    """Same real-operating-mode point as the GET-URL test above, for a POST/JSON-body
    template whose canary never appears in the URL at all -- recovered via
    verifier.flow_log.extract_canary reading the real request_body_ref file under
    flows_root."""
    from agents.payloads import get_payloads_for_target, render_payload
    from agents.payloads._shared import generate_canary

    scan_id = "99999999-9999-9999-9999-999999999999"
    target_id = "juice-shop"
    canary = generate_canary()
    template_name = "juiceshop_stored_xss_feedback_nested_tag_evasion"
    templates = get_payloads_for_target("xss", target_id)
    template = next(t for t in templates if t.name == template_name)
    rendered = render_payload(template, canary)

    (tmp_path / "bodies").mkdir()
    (tmp_path / "bodies" / "flow-stored-req.bin").write_text(rendered.body)

    records = []
    for t in templates:
        rec = make_flow_record(scan_id=scan_id, vuln_class="xss", payload_id=t.name, target_id=target_id,
                                method=t.http_method, url=f"http://juice-shop:3000{t.path_pattern}")
        rec.pop("_body")
        if t.name == template_name:
            rec["flow_id"] = "flow-stored"
            rec["request_body_ref"] = "bodies/flow-stored-req.bin"
            rec["response_body_ref"] = _write_body(tmp_path, "flow-stored-resp", "feedback saved")
        else:
            rec["response_body_ref"] = _write_body(tmp_path, f"flow-{t.name}", "nothing")
        records.append(rec)

    agent_run_result = make_agent_run_result(vuln_class="xss", target_id=target_id, scan_id=scan_id)
    dom_results = {template_name: PlaywrightCheckResult(status="executed", window_value=canary)}

    result = v.verify_finding(
        agent_run_result, flow_records=records, confidence_threshold=CT,
        confidence_review_lower_bound=CL, finding_id="f-xss-post", scan_id_bucket=scan_id,
        flows_root=tmp_path, dom_results=dom_results,
        # deliberately NO canaries_by_payload_id override.
    )

    fired = next(r for r in result.template_results if r.payload_id == template_name)
    assert fired.observation["canary"] == canary  # recovered purely from the request_body_ref file
    assert fired.confirmed is True
    finding_validator.validate(result.finding)


def test_verify_finding_single_weak_hit_lands_in_reviewable_band(tmp_path):
    """A single http_response-only confirmation (no canary exfiltration corroboration) scores
    into R2 (reviewable BLOCK), not R1 -- see score_confirmed_confidence's rationale."""
    scan_id = "22222222-2222-2222-2222-222222222222"
    target_id = "juice-shop"
    records = [
        make_flow_record(
            scan_id=scan_id, vuln_class="sqli", payload_id=pid, target_id=target_id,
            url="http://juice-shop:3000/rest/user/login",
        )
        for pid in (
            "juiceshop_login_bypass_boolean_tautology",
            "juiceshop_login_admin_comment_truncation",
            "juiceshop_search_union_canary_sqlite_master",
            "juiceshop_search_error_based_union_column_mismatch",
        )
    ]
    for rec in records:
        del rec["_body"]

    tautology = next(r for r in records if r["payload_id"] == "juiceshop_login_bypass_boolean_tautology")
    tautology["response_body_ref"] = _write_body(tmp_path, "flow-tautology", '{"authentication": {"token": "x"}}')

    for pid in ("juiceshop_login_admin_comment_truncation", "juiceshop_search_union_canary_sqlite_master",
                "juiceshop_search_error_based_union_column_mismatch"):
        rec = next(r for r in records if r["payload_id"] == pid)
        rec["response_body_ref"] = _write_body(tmp_path, f"flow-{pid}", '{"error": "nope"}')

    agent_run_result = make_agent_run_result(vuln_class="sqli", target_id=target_id, scan_id=scan_id)

    result = v.verify_finding(
        agent_run_result, flow_records=records, confidence_threshold=CT,
        confidence_review_lower_bound=CL, finding_id="f-sqli-2", scan_id_bucket=scan_id,
        flows_root=tmp_path, canaries_by_payload_id={"juiceshop_login_bypass_boolean_tautology": "sgcanary-irrelevant"},
    )

    assert result.finding["verdict"] == "confirmed_exploitable"
    assert result.rule_id == "R2"
    assert result.automatic_outcome == "block"
    assert result.reviewable is True
    assert result.finding["review_status"] == "reviewable"
    finding_validator.validate(result.finding)


# ---------------------------------------------------------------------------
# Scenario: not_exploitable, fully covered, clean (rce, dvwa) -> R4 PASS.
# ---------------------------------------------------------------------------


def test_verify_finding_not_exploitable_clean_rce_dvwa_passes(tmp_path):
    scan_id = "33333333-3333-3333-3333-333333333333"
    target_id = "dvwa"
    payload_ids = (
        "dvwa_rce_baseline_ping_control",
        "dvwa_rce_semicolon_filewrite",
        "dvwa_rce_and_filewrite",
        "dvwa_rce_pipe_filewrite",
        "dvwa_rce_backtick_filewrite",
        "dvwa_rce_php_oob_callback",
    )
    records = []
    for pid in payload_ids:
        rec = make_flow_record(
            scan_id=scan_id, vuln_class="rce", payload_id=pid, target_id=target_id,
            url="http://dvwa:80/vulnerabilities/exec/",
        )
        del rec["_body"]
        records.append(rec)

    def find(pid):
        return next(r for r in records if r["payload_id"] == pid)

    # Baseline control passes -- ping itself genuinely works.
    find("dvwa_rce_baseline_ping_control")["response_body_ref"] = _write_body(
        tmp_path, "flow-baseline", "PING 127.0.0.1 (127.0.0.1): bytes from 127.0.0.1: icmp_seq=1 ttl=64 time=0.05 ms\n0% packet loss"
    )
    # The 4 filesystem-based templates: delivered, generic ping-only output, no canary write.
    for pid in ("dvwa_rce_semicolon_filewrite", "dvwa_rce_and_filewrite", "dvwa_rce_pipe_filewrite",
                "dvwa_rce_backtick_filewrite"):
        find(pid)["response_body_ref"] = _write_body(tmp_path, f"flow-{pid}", "PING 127.0.0.1: bytes from 127.0.0.1")
    # The OOB-callback template: delivered, but this Verifier has no listener telemetry to
    # read at all (see verifier/canary.py's own documented scope boundary) -- correctly
    # "unchecked", dragging confidence down from a perfect 1.0.
    find("dvwa_rce_php_oob_callback")["response_body_ref"] = _write_body(tmp_path, "flow-oob", "PING 127.0.0.1")

    agent_run_result = make_agent_run_result(vuln_class="rce", target_id=target_id, scan_id=scan_id)

    # An empty, but EXISTING, filesystem root -- "scanned, not found" (checked=True), not
    # "no signal" (checked=False).
    empty_uploads_dir = tmp_path / "dvwa-uploads"
    empty_uploads_dir.mkdir()

    result = v.verify_finding(
        agent_run_result, flow_records=records, confidence_threshold=CT,
        confidence_review_lower_bound=CL, finding_id="f-rce-1", scan_id_bucket=scan_id,
        flows_root=tmp_path, filesystem_roots=[empty_uploads_dir],
        canaries_by_payload_id={pid: f"sgcanary-{i:016x}" for i, pid in enumerate(payload_ids)},
    )

    assert result.finding["verdict"] == "not_exploitable"
    assert result.rule_id == "R4"
    assert result.automatic_outcome == "pass"
    assert result.reviewable is False
    assert result.finding["review_status"] == "not_applicable"
    assert result.finding["coverage_ref"] == result.coverage.coverage_ref
    assert result.confidence == pytest.approx(0.76, abs=0.01)
    finding_validator.validate(result.finding)


# ---------------------------------------------------------------------------
# Scenario: coverage not proven (R8) -- a baseline payload was never delivered.
# ---------------------------------------------------------------------------


def test_verify_finding_coverage_not_proven_is_inconclusive(tmp_path):
    scan_id = "44444444-4444-4444-4444-444444444444"
    target_id = "dvwa"
    incomplete_ids = DVWA_SQLI_PAYLOAD_IDS[:-1]  # missing dvwa_error_based_extractvalue_canary
    records = []
    for pid in incomplete_ids:
        rec = make_flow_record(
            scan_id=scan_id, vuln_class="sqli", payload_id=pid, target_id=target_id,
            url="http://dvwa:80/vulnerabilities/sqli/?id=1",
        )
        del rec["_body"]
        rec["response_body_ref"] = _write_body(tmp_path, f"flow-{pid}", "User ID is MISSING from the database.")
        records.append(rec)

    agent_run_result = make_agent_run_result(vuln_class="sqli", target_id=target_id, scan_id=scan_id)

    result = v.verify_finding(
        agent_run_result, flow_records=records, confidence_threshold=CT,
        confidence_review_lower_bound=CL, finding_id="f-sqli-3", scan_id_bucket=scan_id, flows_root=tmp_path,
    )

    assert result.finding["verdict"] == "inconclusive"
    assert result.rule_id == "R8"
    assert result.automatic_outcome == "inconclusive"
    assert result.inconclusive_reason == "coverage_not_proven"
    assert result.reviewable is False
    assert "coverage_ref" not in result.finding
    assert result.finding["confidence"] == 0.0
    finding_validator.validate(result.finding)


def test_verify_finding_coverage_not_proven_with_system_failure_surfaces_root_cause(tmp_path):
    """Coverage incomplete AND the agent self-reported a real system failure (e.g. it was
    budget-cut mid phase-1) -- surface the specific reason (R9), not the generic
    coverage_not_proven symptom (R8). See module docstring's "AGENT-FAILURE PRECEDENCE"."""
    scan_id = "55555555-5555-5555-5555-555555555555"
    target_id = "dvwa"
    records: list = []  # nothing was sent at all -- budget ran out before phase 1 began

    agent_run_result = make_agent_run_result(
        vuln_class="sqli", target_id=target_id, scan_id=scan_id,
        inconclusive_reason="budget_exhausted", stopped_reason="budget_exhausted",
    )

    result = v.verify_finding(
        agent_run_result, flow_records=records, confidence_threshold=CT,
        confidence_review_lower_bound=CL, finding_id="f-sqli-4", scan_id_bucket=scan_id,
    )

    assert result.finding["verdict"] == "inconclusive"
    assert result.rule_id == "R9"
    assert result.inconclusive_reason == "budget_exhausted"
    assert result.coverage.proven is False
    finding_validator.validate(result.finding)


def test_verify_finding_coverage_not_proven_with_llm_error_still_gives_r8_not_r9():
    """The advisor-flagged precedence risk: in THIS environment every real agent run ends
    with stopped_reason="llm_error"/inconclusive_reason="internal_error" (no Ollama models
    pulled), and that failure is always phase-2-only (phase 1's unconditional baseline-send
    loop has already fully run by the time phase 2 starts) -- so it must NEVER be trusted to
    explain an incomplete phase-1 coverage gap. A coverage gap alongside llm_error/
    internal_error must still resolve to the generic, correct R8/coverage_not_proven, not be
    mislabeled with the ever-present-but-uninformative internal_error (which would otherwise
    make coverage_not_proven practically unreachable in this environment)."""
    scan_id = "55555555-5555-5555-5555-555555555556"
    target_id = "dvwa"
    incomplete_ids = DVWA_SQLI_PAYLOAD_IDS[:1]  # only 1 of 5 baseline payloads ever sent
    records = [
        make_flow_record(scan_id=scan_id, vuln_class="sqli", payload_id=incomplete_ids[0], target_id=target_id,
                          url="http://dvwa:80/vulnerabilities/sqli/?id=1")
    ]
    records[0].pop("_body")

    agent_run_result = make_agent_run_result(
        vuln_class="sqli", target_id=target_id, scan_id=scan_id,
        inconclusive_reason="internal_error", stopped_reason="llm_error",
    )

    result = v.verify_finding(
        agent_run_result, flow_records=records, confidence_threshold=CT,
        confidence_review_lower_bound=CL, finding_id="f-sqli-5", scan_id_bucket=scan_id,
    )

    assert result.finding["verdict"] == "inconclusive"
    assert result.rule_id == "R8"
    assert result.inconclusive_reason == "coverage_not_proven"
    assert result.coverage.proven is False
    finding_validator.validate(result.finding)


# ---------------------------------------------------------------------------
# Scenario: the false-PASS path an advisor review caught in this module's own round-2 fix --
# a raw reflection the DOM rule correctly excludes from CONFIRMING must also never be scored
# as an ordinary checked-negative (which would silently convert the prevented false-BLOCK into
# a false-PASS instead).
# ---------------------------------------------------------------------------


def test_verify_finding_dom_excluded_raw_reflection_never_auto_passes(tmp_path):
    """Low-security DVWA reality: dvwa_reflected_xss_script_tag and dvwa_stored_xss_guestbook
    both reflect the injected <script> tag verbatim (real matching evidence per their own
    also_http_substring fallback), but Playwright could not confirm real DOM execution for
    either (e.g. a timeout -> status="unavailable"); dvwa_reflected_xss_canary_beacon is
    genuinely, cleanly checked (DOM ran, marker absent). The two raw reflections must NOT
    count as confirmations (round-2 fix) AND must NOT be scored as if nothing happened either
    -- the overall finding must land in the reviewable band (R6), never auto-pass (R4/R5),
    and the resulting gate must not be "pass"."""
    scan_id = "77777777-7777-7777-7777-777777777779"
    target_id = "dvwa"
    canary = "sgcanary-ffffffffffffffff"
    payload_ids = ("dvwa_reflected_xss_script_tag", "dvwa_reflected_xss_canary_beacon", "dvwa_stored_xss_guestbook")
    records = []
    for pid in payload_ids:
        rec = make_flow_record(scan_id=scan_id, vuln_class="xss", payload_id=pid, target_id=target_id,
                                url="http://dvwa:80/vulnerabilities/xss_r/?name=x")
        del rec["_body"]
        if pid == "dvwa_reflected_xss_canary_beacon":
            body = "<html>nothing reflected here</html>"
        else:
            body = f"<html><script>window.__sentinelgate_xss__='{canary}'</script></html>"
        rec["response_body_ref"] = _write_body(tmp_path, f"flow-{pid}", body)
        records.append(rec)

    agent_run_result = make_agent_run_result(vuln_class="xss", target_id=target_id, scan_id=scan_id)
    dom_results = {
        "dvwa_reflected_xss_script_tag": PlaywrightCheckResult(status="unavailable"),
        "dvwa_reflected_xss_canary_beacon": PlaywrightCheckResult(status="not_executed", window_value=None),
        "dvwa_stored_xss_guestbook": PlaywrightCheckResult(status="unavailable"),
    }

    result = v.verify_finding(
        agent_run_result, flow_records=records, confidence_threshold=CT,
        confidence_review_lower_bound=CL, finding_id="f-xss-dom-excl", scan_id_bucket=scan_id,
        flows_root=tmp_path, dom_results=dom_results,
        canaries_by_payload_id={pid: canary for pid in payload_ids},
    )

    excluded_names = {r.payload_id for r in result.template_results if v.is_dom_rule_excluded(r)}
    assert excluded_names == {"dvwa_reflected_xss_script_tag", "dvwa_stored_xss_guestbook"}

    assert result.finding["verdict"] == "not_exploitable"
    assert result.rule_id == "R6"
    assert result.reviewable is True
    assert result.finding["review_status"] == "reviewable"
    assert result.confidence < CT
    finding_validator.validate(result.finding)

    report = _assemble_minimal_report(result, vuln_class="xss")
    report_validator.validate(report)
    assert report["gate_verdict"] != "pass"


def test_verify_finding_clean_dvwa_sqli_still_reaches_r4_after_dom_exclusion_fix(tmp_path):
    """Regression: the DOM-exclusion safety net above must be scoped ONLY to templates the
    DOM rule itself excludes -- it must never interfere with the pre-existing, unrelated
    false_control/baseline-control exclusions. A genuinely clean DVWA SQLi run (no DOM
    evidence involved at all) must still reach R4/PASS."""
    scan_id = "77777777-7777-7777-7777-777777777780"
    target_id = "dvwa"
    records = []
    for pid in DVWA_SQLI_PAYLOAD_IDS:
        rec = make_flow_record(scan_id=scan_id, vuln_class="sqli", payload_id=pid, target_id=target_id,
                                url="http://dvwa:80/vulnerabilities/sqli/?id=1")
        del rec["_body"]
        # Uniformly clean: the false_control template fires harmlessly (no "exists in the
        # database" string, as it would on any clean DVWA response), nothing else does.
        rec["response_body_ref"] = _write_body(tmp_path, f"flow-{pid}", "User ID is MISSING from the database.")
        records.append(rec)
    # Give the time-based template a fast, non-matching latency.
    next(r for r in records if r["payload_id"] == "dvwa_blind_time_based_sleep")["timestamp_end"] = 1000.05

    agent_run_result = make_agent_run_result(vuln_class="sqli", target_id=target_id, scan_id=scan_id)

    result = v.verify_finding(
        agent_run_result, flow_records=records, confidence_threshold=CT,
        confidence_review_lower_bound=CL, finding_id="f-sqli-clean", scan_id_bucket=scan_id,
        flows_root=tmp_path,
        canaries_by_payload_id={pid: f"sgcanary-{i:016x}" for i, pid in enumerate(DVWA_SQLI_PAYLOAD_IDS)},
    )

    assert not any(v.is_dom_rule_excluded(r) for r in result.template_results)
    assert result.finding["verdict"] == "not_exploitable"
    assert result.rule_id == "R4"
    assert result.automatic_outcome == "pass"
    finding_validator.validate(result.finding)


# ---------------------------------------------------------------------------
# Scenario: dynamic agent clean result -- always reviewable (R5), even at full confidence.
# ---------------------------------------------------------------------------


def test_verify_finding_dynamic_agent_clean_result_is_always_reviewable(tmp_path):
    scan_id = "66666666-6666-6666-6666-666666666666"
    target_id = "dvwa"
    payload_ids = (
        "dvwa_rce_baseline_ping_control", "dvwa_rce_semicolon_filewrite", "dvwa_rce_and_filewrite",
        "dvwa_rce_pipe_filewrite", "dvwa_rce_backtick_filewrite", "dvwa_rce_php_oob_callback",
    )
    records = []
    for pid in payload_ids:
        rec = make_flow_record(scan_id=scan_id, vuln_class="rce", payload_id=pid, target_id=target_id,
                                url="http://dvwa:80/vulnerabilities/exec/")
        del rec["_body"]
        body = "PING 127.0.0.1 (127.0.0.1): bytes from 127.0.0.1: icmp_seq=1 ttl=64 time=0.05 ms\n0% packet loss"
        rec["response_body_ref"] = _write_body(tmp_path, f"flow-{pid}", body)
        records.append(rec)

    agent_run_result = make_agent_run_result(vuln_class="rce", target_id=target_id, scan_id=scan_id)
    uploads_dir = tmp_path / "dvwa-uploads"
    uploads_dir.mkdir()

    result = v.verify_finding(
        agent_run_result, flow_records=records, confidence_threshold=CT,
        confidence_review_lower_bound=CL, finding_id="f-rce-2", scan_id_bucket=scan_id,
        flows_root=tmp_path, filesystem_roots=[uploads_dir], agent_type="dynamic",
        canaries_by_payload_id={pid: f"sgcanary-{i:016x}" for i, pid in enumerate(payload_ids)},
    )

    assert result.finding["agent_type"] == "dynamic"
    assert result.finding["verdict"] == "not_exploitable"
    assert result.rule_id == "R5"
    assert result.automatic_outcome == "inconclusive"
    assert result.inconclusive_reason == "awaiting_human_review"
    assert result.reviewable is True
    assert result.finding["review_status"] == "reviewable"
    finding_validator.validate(result.finding)


# ---------------------------------------------------------------------------
# Scenario: XSS confirmed via injected Playwright DOM-check results (source 3 wiring).
# ---------------------------------------------------------------------------


def test_verify_finding_xss_confirmed_via_dom_results(tmp_path):
    scan_id = "77777777-7777-7777-7777-777777777777"
    target_id = "dvwa"
    canary = "sgcanary-dddddddddddddddd"
    payload_ids = ("dvwa_reflected_xss_script_tag", "dvwa_reflected_xss_canary_beacon", "dvwa_stored_xss_guestbook")
    records = []
    for pid in payload_ids:
        rec = make_flow_record(scan_id=scan_id, vuln_class="xss", payload_id=pid, target_id=target_id,
                                url="http://dvwa:80/vulnerabilities/xss_r/?name=x")
        del rec["_body"]
        rec["response_body_ref"] = _write_body(tmp_path, f"flow-{pid}", "<html>no script marker here</html>")
        records.append(rec)

    agent_run_result = make_agent_run_result(vuln_class="xss", target_id=target_id, scan_id=scan_id)

    dom_results = {
        "dvwa_reflected_xss_script_tag": PlaywrightCheckResult(status="executed", window_value=canary),
        "dvwa_reflected_xss_canary_beacon": PlaywrightCheckResult(status="not_executed", window_value=None),
        # dvwa_stored_xss_guestbook: no entry at all -- DOM evidence simply unavailable for it.
    }

    result = v.verify_finding(
        agent_run_result, flow_records=records, confidence_threshold=CT,
        confidence_review_lower_bound=CL, finding_id="f-xss-1", scan_id_bucket=scan_id,
        flows_root=tmp_path, dom_results=dom_results,
        canaries_by_payload_id={pid: canary for pid in payload_ids},
    )

    assert result.finding["verdict"] == "confirmed_exploitable"
    # The http body ("<html>no script marker here</html>") does NOT contain "<script>" or the
    # canary, so http_response alone could never independently satisfy evaluate() here -- only
    # the real DOM-execution proof did. evidence_types_present must therefore be exactly
    # {"dom_script_executed"} (never crediting http_response just because a response existed --
    # see verify._fired_channels's own docstring for the real scoring bug this prevents):
    # 0.45 (base) + 0.20 (dom_script_executed) = 0.65 -> R2 (reviewable, not auto-block -- see
    # module docstring's calibration note on single-channel DOM-only proofs).
    fired_template = next(r for r in result.template_results if r.payload_id == "dvwa_reflected_xss_script_tag")
    assert fired_template.evidence_types_present == frozenset({"dom_script_executed"})
    assert result.rule_id == "R2"
    assert result.reviewable is True
    evidence_types = {e["type"] for e in result.finding["telemetry_evidence"]}
    assert evidence_types == {"dom_script_executed"}
    finding_validator.validate(result.finding)


# ---------------------------------------------------------------------------
# agent_type validation
# ---------------------------------------------------------------------------


def test_verify_finding_rejects_invalid_agent_type():
    agent_run_result = make_agent_run_result(vuln_class="sqli", target_id="dvwa")
    with pytest.raises(ValueError):
        v.verify_finding(
            agent_run_result, flow_records=[], confidence_threshold=CT,
            confidence_review_lower_bound=CL, finding_id="f-x", agent_type="not-a-real-type",
        )


# ---------------------------------------------------------------------------
# Confidence-scoring helpers, tested directly (pure functions).
# ---------------------------------------------------------------------------


def _tv(payload_id, technique, confirmed, evidence_types_present, checked=None, observation=None,
        fired_channels=None, declared_evidence_types=None):
    """``checked`` defaults to ``evidence_types_present`` when not given -- fine for every test
    that only cares about a confirmed template's fired evidence types; tests of
    ``score_not_exploitable_confidence`` specifically (which reads ``channels_checked``, never
    ``evidence_types_present`` -- see ``TemplateVerification``'s own docstring for why those two
    are deliberately different) pass ``checked`` explicitly. ``fired_channels``/
    ``declared_evidence_types`` default to ``evidence_types_present`` too -- fine for every
    test that does not specifically exercise the canary_exfiltrated-credit-back distinction or
    ``counts_as_confirmation``'s DOM-required rule (those tests pass them explicitly).
    """
    if checked is None:
        checked = evidence_types_present
    real_channels = {"http_response", "filesystem_write", "dom_script_executed"}
    if fired_channels is None:
        fired_channels = set(evidence_types_present) & real_channels
    if declared_evidence_types is None:
        declared_evidence_types = evidence_types_present
    return v.TemplateVerification(
        payload_id=payload_id, technique=technique, confirmed=confirmed,
        counts_as_confirmation=confirmed, observation=observation or {},
        evidence_types_present=frozenset(evidence_types_present),
        channels_checked=frozenset(checked),
        fired_channels=frozenset(fired_channels),
        declared_evidence_types=frozenset(declared_evidence_types),
        flow_record=None,
    )


def test_score_confirmed_confidence_single_weak_hit_below_threshold():
    confirming = [_tv("p1", "x", True, {"http_response"})]
    assert v.score_confirmed_confidence(confirming) < CT


def test_score_confirmed_confidence_strong_single_hit_above_threshold():
    confirming = [_tv("p1", "x", True, {"canary_exfiltrated", "http_response"})]
    assert v.score_confirmed_confidence(confirming) >= CT


def test_score_confirmed_confidence_increases_with_independent_corroboration():
    one = v.score_confirmed_confidence([_tv("p1", "x", True, {"http_response"})])
    two = v.score_confirmed_confidence([_tv("p1", "x", True, {"http_response"}), _tv("p2", "y", True, {"http_response"})])
    assert two > one


def test_score_confirmed_confidence_requires_at_least_one_result():
    with pytest.raises(ValueError):
        v.score_confirmed_confidence([])


def test_score_not_exploitable_confidence_zero_when_nothing_checked():
    results = [_tv("p1", "x", False, set()), _tv("p2", "y", False, set())]
    assert v.score_not_exploitable_confidence(results) == 0.0


def test_score_not_exploitable_confidence_high_when_fully_checked():
    results = [_tv("p1", "x", False, {"http_response"}), _tv("p2", "y", False, {"filesystem_write"})]
    assert v.score_not_exploitable_confidence(results) == pytest.approx(0.95)


def test_score_not_exploitable_confidence_halved_when_baseline_control_failed():
    results = [
        _tv("baseline", v.BASELINE_CONTROL_TECHNIQUE, False, set()),
        _tv("p1", "x", False, {"http_response"}),
    ]
    with_failed_baseline = v.score_not_exploitable_confidence(results)

    results_passed = [
        _tv("baseline", v.BASELINE_CONTROL_TECHNIQUE, True, {"http_response"}),
        _tv("p1", "x", False, {"http_response"}),
    ]
    with_passed_baseline = v.score_not_exploitable_confidence(results_passed)

    assert with_failed_baseline == pytest.approx(with_passed_baseline * v.BASELINE_FAILURE_PENALTY)


def test_score_not_exploitable_confidence_excludes_weak_signal_status_codes():
    weak = _tv("p1", "x", False, {"http_response"}, observation={"http_response": {"status_code": 302}})
    assert v.score_not_exploitable_confidence([weak]) == 0.0


def test_counts_as_confirmation_excludes_baseline_control():
    result = _tv("p1", v.BASELINE_CONTROL_TECHNIQUE, True, {"http_response"})
    assert v.counts_as_confirmation(result, frozenset({"p1"})) is False


def test_counts_as_confirmation_requires_paired_sibling():
    false_control = _tv("dvwa_blind_boolean_false_control", "boolean_blind", True, {"http_response"})
    assert v.counts_as_confirmation(false_control, frozenset({"dvwa_blind_boolean_false_control"})) is False
    assert v.counts_as_confirmation(
        false_control, frozenset({"dvwa_blind_boolean_false_control", "dvwa_blind_boolean_true_condition"})
    ) is True


def test_counts_as_confirmation_rejects_raw_reflection_without_real_dom_execution():
    """The advisor-flagged false-BLOCK risk: `confirmed=True` via dom_variable_equals_canary's
    also_http_substring fallback (the raw HTTP body merely contains "<script>" and the canary,
    with NO real DOM execution) must NOT count -- a template declaring dom_script_executed
    requires it to have actually fired."""
    raw_reflection_only = _tv(
        "dvwa_reflected_xss_script_tag", "reflected", confirmed=True,
        evidence_types_present={"http_response"},  # http fired on its own; DOM never did
        fired_channels={"http_response"},
        declared_evidence_types={"dom_script_executed", "http_response"},
    )
    assert v.counts_as_confirmation(raw_reflection_only, frozenset()) is False

    # The same template, but DOM genuinely also fired -- now it counts.
    real_dom = _tv(
        "dvwa_reflected_xss_script_tag", "reflected", confirmed=True,
        evidence_types_present={"http_response", "dom_script_executed"},
        fired_channels={"http_response", "dom_script_executed"},
        declared_evidence_types={"dom_script_executed", "http_response"},
    )
    assert v.counts_as_confirmation(real_dom, frozenset()) is True


# ---------------------------------------------------------------------------
# Full-report assembly + whole-document validation (catches review_status/gate_verdict
# cross-field interactions a Finding-only check cannot see).
# ---------------------------------------------------------------------------


def _assemble_minimal_report(finding_verification: v.FindingVerification, *, vuln_class: str) -> dict:
    gate_verdict, inconclusive_reason = O.aggregate_scan_verdict([
        O.FindingOutcome(
            rule_id=finding_verification.rule_id,
            automatic_outcome=finding_verification.automatic_outcome,
            reviewable=finding_verification.reviewable,
            inconclusive_reason=finding_verification.inconclusive_reason,
            effective_verdict=finding_verification.finding["verdict"],
        )
    ])
    report = {
        "schema_version": "1.0.0",
        "scan_id": "11111111-1111-1111-1111-111111111111",
        "target": {"name": "DVWA", "ref": "./targets/dvwa.sentinelgate.yml"},
        "commit_sha": "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678",
        "started_at": "2026-10-31T10:00:00Z",
        "finished_at": "2026-10-31T10:05:00Z",
        "vuln_classes_requested": [vuln_class],
        "confidence_threshold_applied": CT,
        "confidence_review_lower_bound_applied": CL,
        "findings": [finding_verification.finding],
        "llm": {"provider": "local", "model": "qwen2.5:7b-instruct"},
        "budget_usage": {"steps_used": 1, "tokens_used": 100, "wall_clock_seconds_used": 5, "spend_usd_used": 0},
        "sandbox_isolation": {"level": "container", "mechanism": "docker", "targets": ["dvwa"]},
        "agent_trace_ref": "postgres://sentinelgate/langgraph_traces/11111111-1111-1111-1111-111111111111",
        "gate_verdict": gate_verdict,
    }
    if inconclusive_reason:
        report["inconclusive_reason"] = inconclusive_reason
    return report


def test_full_report_assembly_confirmed_exploitable_validates_and_blocks(tmp_path):
    scan_id = "11111111-1111-1111-1111-111111111111"
    target_id = "dvwa"
    canary = "sgcanary-0000000000000001"
    records = []
    for pid in DVWA_SQLI_PAYLOAD_IDS:
        rec = make_flow_record(scan_id=scan_id, vuln_class="sqli", payload_id=pid, target_id=target_id,
                                url="http://dvwa:80/vulnerabilities/sqli/?id=1")
        del rec["_body"]
        rec["response_body_ref"] = _write_body(tmp_path, f"flow-{pid}", "User ID is MISSING from the database.")
        records.append(rec)
    union = next(r for r in records if r["payload_id"] == "dvwa_union_canary_reflection")
    union["response_body_ref"] = _write_body(tmp_path, "flow-union-hit", f"First name: {canary}")

    agent_run_result = make_agent_run_result(vuln_class="sqli", target_id=target_id, scan_id=scan_id)
    result = v.verify_finding(
        agent_run_result, flow_records=records, confidence_threshold=CT, confidence_review_lower_bound=CL,
        finding_id="f1", scan_id_bucket=scan_id, flows_root=tmp_path,
        canaries_by_payload_id={pid: canary for pid in DVWA_SQLI_PAYLOAD_IDS},
    )

    report = _assemble_minimal_report(result, vuln_class="sqli")
    report_validator.validate(report)
    assert report["gate_verdict"] == "block"


def test_full_report_assembly_not_exploitable_validates_and_passes(tmp_path):
    scan_id = "33333333-3333-3333-3333-333333333333"
    target_id = "dvwa"
    payload_ids = ("dvwa_rce_baseline_ping_control", "dvwa_rce_semicolon_filewrite", "dvwa_rce_and_filewrite",
                   "dvwa_rce_pipe_filewrite", "dvwa_rce_backtick_filewrite", "dvwa_rce_php_oob_callback")
    records = []
    for pid in payload_ids:
        rec = make_flow_record(scan_id=scan_id, vuln_class="rce", payload_id=pid, target_id=target_id,
                                url="http://dvwa:80/vulnerabilities/exec/")
        del rec["_body"]
        rec["response_body_ref"] = _write_body(
            tmp_path, f"flow-{pid}",
            "PING 127.0.0.1 (127.0.0.1): bytes from 127.0.0.1: icmp_seq=1 ttl=64 time=0.05 ms\n0% packet loss",
        )
        records.append(rec)
    uploads_dir = tmp_path / "dvwa-uploads"
    uploads_dir.mkdir()

    agent_run_result = make_agent_run_result(vuln_class="rce", target_id=target_id, scan_id=scan_id)
    result = v.verify_finding(
        agent_run_result, flow_records=records, confidence_threshold=CT, confidence_review_lower_bound=CL,
        finding_id="f1", scan_id_bucket=scan_id, flows_root=tmp_path, filesystem_roots=[uploads_dir],
        canaries_by_payload_id={pid: f"sgcanary-{i:016x}" for i, pid in enumerate(payload_ids)},
    )

    report = _assemble_minimal_report(result, vuln_class="rce")
    report_validator.validate(report)
    assert report["gate_verdict"] == "pass"


# ---------------------------------------------------------------------------
# Negative schema test: raw_data_ref format checking (see verifier/requirements.txt's
# "GAP FOUND" note -- rfc3987 had to be installed separately for this to actually be
# enforced; this test asserts the REAL, now-checked behavior rather than assuming it).
# ---------------------------------------------------------------------------


def test_finding_schema_rejects_an_invalid_raw_data_ref():
    finding = {
        "id": "f1", "vuln_class": "sqli", "verdict": "confirmed_exploitable", "confidence": 0.9,
        "summary": "x", "agent_type": "static", "review_status": "not_applicable",
        "telemetry_evidence": [
            {"type": "http_response", "timestamp": "2026-10-31T10:00:00Z", "raw_data_ref": "has a space/in it"}
        ],
    }
    with pytest.raises(ValidationError):
        finding_validator.validate(finding)

    good = json.loads(json.dumps(finding))
    good["telemetry_evidence"][0]["raw_data_ref"] = "bodies/flow-1-resp.bin"
    finding_validator.validate(good)  # must NOT raise


# ---------------------------------------------------------------------------
# Sibling-module bug found while building this suite (INCONCLUSIVE_REASON_PRIORITY missing
# "confidence_below_review_floor", so an R7-only outcome list raised instead of returning
# cleanly) -- fixed at the source in guardrails/outcome.py on 2026-10-31. Regression test
# kept here, now asserting the correct (no-longer-raising) behavior.
# ---------------------------------------------------------------------------


def test_outcome_aggregate_scan_verdict_r7_only_list_returns_cleanly():
    r7_outcome = O.evaluate_finding(
        verdict="not_exploitable", confidence=0.01, coverage_proven=True, agent_type="static",
        confidence_threshold=CT, confidence_review_lower_bound=CL,
    )
    assert r7_outcome.rule_id == "R7"
    assert r7_outcome.inconclusive_reason == "confidence_below_review_floor"

    assert O.aggregate_scan_verdict([r7_outcome]) == ("inconclusive", "confidence_below_review_floor")
