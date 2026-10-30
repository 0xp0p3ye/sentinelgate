"""Tests for guardrails/outcome.py -- THE core guardrails module.

Independently verifies all nine R1-R9 rows of guardrails/POLICY.md
Sec6.1's table, cross-checked two ways:

  1. Directly against the table itself (hand-built inputs per row).
  2. Against tests/unit/test_api_contract.py's existing fixtures for the
     same rows (reviewable_block_report / dynamic_clean_report /
     coverage_not_proven_report / pass_report / block_report /
     inconclusive_report) -- loaded from that file directly via
     importlib (not copy-pasted), so a later edit to those fixtures
     cannot silently drift out of sync with this cross-check. This
     module's evaluate_finding() output for equivalent inputs is
     asserted to agree with what those fixtures assert is schema-valid.

Also empirically demonstrates the genuine, newly-surfaced contract
conflict documented in guardrails/outcome.py's own module docstring (gap
2): a dismissed R5 (dynamic agent clean result, released to PASS by a
confirm_not_exploitable decision) is policy-correct per POLICY.md Sec6.1
step 4, but can never be expressed as a schema-valid evidence report,
unlike the equivalent R2 case.

Run: python3 -m pytest guardrails/tests/test_outcome.py -v
"""
from __future__ import annotations

import importlib.util
import json
import pathlib
import types

import pytest
from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError

from guardrails import outcome as O

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
API_DIR = REPO_ROOT / "api"
CONTRACT_TEST_PATH = REPO_ROOT / "tests" / "unit" / "test_api_contract.py"

CT = 0.7  # confidence_threshold (confidence_review_upper_bound)
CL = 0.05  # confidence_review_lower_bound


def _load_contract_fixtures() -> types.ModuleType:
    """Load tests/unit/test_api_contract.py BY FILE PATH, under a
    deliberately distinct module name, so this import can never collide
    with pytest's own separate collection of that same file when the
    full suite runs (see this project's final response for the
    `pytest guardrails/tests tests/unit` invocation that proves this).
    """
    spec = importlib.util.spec_from_file_location(
        "_sentinelgate_contract_fixtures_for_guardrails_tests", CONTRACT_TEST_PATH
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def contract():
    return _load_contract_fixtures()


@pytest.fixture(scope="module")
def evidence_validator():
    schema = json.loads((API_DIR / "evidence_report.schema.json").read_text())
    return Draft202012Validator(schema, format_checker=Draft202012Validator.FORMAT_CHECKER)


def ev(**kw):
    kw.setdefault("confidence_threshold", CT)
    kw.setdefault("confidence_review_lower_bound", CL)
    return O.evaluate_finding(**kw)


# =========================================================================
# Part 1: all nine rows, directly against the table (POLICY.md Sec6.1)
# =========================================================================
@pytest.mark.parametrize(
    "rule_id,kwargs,expected_outcome,expected_reviewable,expected_reason",
    [
        ("R1", dict(verdict="confirmed_exploitable", confidence=0.95, coverage_proven=True, agent_type="static"), "block", False, None),
        ("R1_boundary", dict(verdict="confirmed_exploitable", confidence=CT, coverage_proven=True, agent_type="static"), "block", False, None),
        ("R2", dict(verdict="confirmed_exploitable", confidence=0.3, coverage_proven=True, agent_type="static"), "block", True, None),
        ("R2_boundary_low", dict(verdict="confirmed_exploitable", confidence=CL, coverage_proven=True, agent_type="static"), "block", True, None),
        ("R3", dict(verdict="confirmed_exploitable", confidence=0.04, coverage_proven=True, agent_type="static"), "block", False, None),
        ("R3_zero", dict(verdict="confirmed_exploitable", confidence=0.0, coverage_proven=True, agent_type="dynamic"), "block", False, None),
        ("R4", dict(verdict="not_exploitable", confidence=0.9, coverage_proven=True, agent_type="static"), "pass", False, None),
        ("R4_boundary", dict(verdict="not_exploitable", confidence=CT, coverage_proven=True, agent_type="static"), "pass", False, None),
        ("R5", dict(verdict="not_exploitable", confidence=0.95, coverage_proven=True, agent_type="dynamic"), "inconclusive", True, "awaiting_human_review"),
        ("R5_boundary", dict(verdict="not_exploitable", confidence=CT, coverage_proven=True, agent_type="dynamic"), "inconclusive", True, "awaiting_human_review"),
        ("R6_static", dict(verdict="not_exploitable", confidence=0.3, coverage_proven=True, agent_type="static"), "inconclusive", True, "awaiting_human_review"),
        ("R6_dynamic", dict(verdict="not_exploitable", confidence=0.3, coverage_proven=True, agent_type="dynamic"), "inconclusive", True, "awaiting_human_review"),
        ("R6_boundary_low", dict(verdict="not_exploitable", confidence=CL, coverage_proven=True, agent_type="static"), "inconclusive", True, "awaiting_human_review"),
        ("R7_static", dict(verdict="not_exploitable", confidence=0.04, coverage_proven=True, agent_type="static"), "inconclusive", False, O.R7_INCONCLUSIVE_REASON),
        ("R7_dynamic", dict(verdict="not_exploitable", confidence=0.0, coverage_proven=True, agent_type="dynamic"), "inconclusive", False, O.R7_INCONCLUSIVE_REASON),
        ("R8_not_exploitable_no_coverage", dict(verdict="not_exploitable", confidence=0.99, coverage_proven=False, agent_type="static"), "inconclusive", False, "coverage_not_proven"),
        ("R8_not_exploitable_no_coverage_low_conf", dict(verdict="not_exploitable", confidence=0.0, coverage_proven=False, agent_type="dynamic"), "inconclusive", False, "coverage_not_proven"),
        ("R9", dict(verdict="inconclusive", confidence=0.0, coverage_proven=False, agent_type="static", inconclusive_reason="sandbox_failure"), "inconclusive", False, "sandbox_failure"),
    ],
)
def test_all_nine_rows_against_the_table(rule_id, kwargs, expected_outcome, expected_reviewable, expected_reason):
    out = ev(**kwargs)
    expected_rule_id = rule_id.split("_")[0]
    assert out.rule_id == expected_rule_id, f"{rule_id}: expected rule {expected_rule_id}, got {out.rule_id}"
    assert out.automatic_outcome == expected_outcome, f"{rule_id}: outcome mismatch"
    assert out.reviewable == expected_reviewable, f"{rule_id}: reviewable mismatch"
    assert out.inconclusive_reason == expected_reason, f"{rule_id}: inconclusive_reason mismatch"


def test_r9_inconclusive_reason_may_be_any_system_failure_value():
    for reason in sorted(O.SYSTEM_FAILURE_REASONS):
        out = ev(verdict="inconclusive", confidence=0.0, coverage_proven=False, agent_type="static", inconclusive_reason=reason)
        assert out.rule_id == "R9"
        assert out.inconclusive_reason == reason


# =========================================================================
# Part 2: step 2/4 -- human_review decision application (R2/R5/R6 only)
# =========================================================================
def test_r2_confirm_exploitable_is_terminal_block_not_reviewable():
    out = ev(
        verdict="confirmed_exploitable", confidence=0.3, coverage_proven=True, agent_type="static",
        human_review={"decision": "confirm_exploitable", "reviewer_identity": "alice"},
    )
    assert out.rule_id == "R2"
    assert out.automatic_outcome == "block"
    assert out.reviewable is False


def test_r2_confirm_not_exploitable_with_coverage_proven_resolves_to_pass():
    out = ev(
        verdict="confirmed_exploitable", confidence=0.3, coverage_proven=True, agent_type="static",
        human_review={"decision": "confirm_not_exploitable", "reviewer_identity": "alice", "reason": "fixture noise"},
    )
    assert out.rule_id == "R2"
    assert out.automatic_outcome == "pass"
    assert out.reviewable is False
    assert out.effective_verdict == "not_exploitable"


def test_r2_confirm_not_exploitable_without_coverage_resolves_to_r8_not_pass():
    """POLICY.md Sec6.1 prose: 'confirm_not_exploitable on R2 resolves to
    PASS if coverage turns out to be proven, or to INCONCLUSIVE (R8) if
    not, never straight to PASS by itself.'"""
    out = ev(
        verdict="confirmed_exploitable", confidence=0.3, coverage_proven=False, agent_type="static",
        human_review={"decision": "confirm_not_exploitable", "reviewer_identity": "alice", "reason": "fixture noise"},
    )
    assert out.rule_id == "R8"
    assert out.automatic_outcome == "inconclusive"
    assert out.inconclusive_reason == "coverage_not_proven"


def test_r5_confirm_not_exploitable_resolves_to_pass():
    out = ev(
        verdict="not_exploitable", confidence=0.95, coverage_proven=True, agent_type="dynamic",
        human_review={"decision": "confirm_not_exploitable", "reviewer_identity": "bob", "reason": "reviewed, genuinely clean"},
    )
    assert out.rule_id == "R5"
    assert out.automatic_outcome == "pass"


def test_r5_confirm_exploitable_resolves_to_block():
    out = ev(
        verdict="not_exploitable", confidence=0.95, coverage_proven=True, agent_type="dynamic",
        human_review={"decision": "confirm_exploitable", "reviewer_identity": "bob"},
    )
    assert out.rule_id == "R5"
    assert out.automatic_outcome == "block"


def test_r6_confirm_not_exploitable_resolves_to_pass():
    out = ev(
        verdict="not_exploitable", confidence=0.3, coverage_proven=True, agent_type="static",
        human_review={"decision": "confirm_not_exploitable", "reviewer_identity": "carol", "reason": "reviewed"},
    )
    assert out.rule_id == "R6"
    assert out.automatic_outcome == "pass"


def test_decision_is_never_fed_back_into_the_confidence_band_it_came_from():
    """Regression for the dead-end the first draft of Sec6.1 had: a
    dismissal must not re-enter the table with its original confidence
    and land back in a reviewable row -- it is terminal."""
    out = ev(
        verdict="confirmed_exploitable", confidence=0.3, coverage_proven=True, agent_type="static",
        human_review={"decision": "confirm_not_exploitable", "reviewer_identity": "alice", "reason": "x"},
    )
    assert out.reviewable is False
    assert out.automatic_outcome in ("pass", "block", "inconclusive")
    assert out.automatic_outcome != "block" or out.rule_id != "R2"  # not re-entering R2's own BLOCK


# --- decisions illegally attached to non-reviewable rows raise ---------
@pytest.mark.parametrize(
    "kwargs",
    [
        dict(verdict="confirmed_exploitable", confidence=0.95, coverage_proven=True, agent_type="static"),  # R1
        dict(verdict="confirmed_exploitable", confidence=0.0, coverage_proven=True, agent_type="static"),  # R3
        dict(verdict="not_exploitable", confidence=0.9, coverage_proven=True, agent_type="static"),  # R4
        dict(verdict="not_exploitable", confidence=0.0, coverage_proven=True, agent_type="static"),  # R7
    ],
)
def test_decision_on_a_non_reviewable_row_raises(kwargs):
    with pytest.raises(ValueError):
        ev(**kwargs, human_review={"decision": "confirm_exploitable", "reviewer_identity": "x"})


@pytest.mark.parametrize(
    "kwargs",
    [
        dict(verdict="confirmed_exploitable", confidence=0.95, coverage_proven=False, agent_type="static"),  # R1
        dict(verdict="confirmed_exploitable", confidence=0.0, coverage_proven=False, agent_type="static"),  # R3
    ],
)
def test_confirm_not_exploitable_on_r1_or_r3_with_no_coverage_still_raises(kwargs):
    """Regression: a confirm_not_exploitable decision flips the EFFECTIVE
    verdict to not_exploitable (step 2), which -- if origin validation
    only ran at step 4 -- let step 3's coverage check short-circuit a
    decision on R1/R3 (never reviewable in the first place) straight to
    R8, silently, instead of raising. Origin is now validated against
    the decision BEFORE step 2/3 run, specifically to close this gap."""
    with pytest.raises(ValueError):
        ev(**kwargs, human_review={"decision": "confirm_not_exploitable", "reviewer_identity": "x", "reason": "y"})


def test_confirm_exploitable_on_r6_band_with_no_coverage_raises_not_silently_blocks():
    """A would-be-R6-confidence-band not_exploitable finding whose
    coverage was never actually proven was never a legitimate R6 (R6
    requires coverage=proven as a precondition) -- so no review record
    should exist for it, and attaching confirm_exploitable to it must
    raise, not silently resolve to BLOCK."""
    with pytest.raises(ValueError):
        ev(
            verdict="not_exploitable", confidence=0.3, coverage_proven=False, agent_type="static",
            human_review={"decision": "confirm_exploitable", "reviewer_identity": "x"},
        )


# =========================================================================
# Part 3: input validation
# =========================================================================
def test_confirm_not_exploitable_requires_reviewer_identity():
    with pytest.raises(ValueError):
        ev(
            verdict="confirmed_exploitable", confidence=0.3, coverage_proven=True, agent_type="static",
            human_review={"decision": "confirm_not_exploitable", "reviewer_identity": "", "reason": "x"},
        )


def test_confirm_not_exploitable_requires_non_empty_reason():
    with pytest.raises(ValueError):
        ev(
            verdict="confirmed_exploitable", confidence=0.3, coverage_proven=True, agent_type="static",
            human_review={"decision": "confirm_not_exploitable", "reviewer_identity": "alice"},
        )


def test_confirm_exploitable_does_not_require_a_reason():
    out = ev(
        verdict="confirmed_exploitable", confidence=0.3, coverage_proven=True, agent_type="static",
        human_review={"decision": "confirm_exploitable", "reviewer_identity": "alice"},
    )
    assert out.automatic_outcome == "block"


def test_verdict_inconclusive_requires_a_system_failure_reason():
    with pytest.raises(ValueError):
        ev(verdict="inconclusive", confidence=0.0, coverage_proven=False, agent_type="static")


def test_verdict_inconclusive_rejects_a_non_system_failure_reason():
    with pytest.raises(ValueError):
        ev(
            verdict="inconclusive", confidence=0.0, coverage_proven=False, agent_type="static",
            inconclusive_reason="coverage_not_proven",
        )


@pytest.mark.parametrize("bad_confidence", [-0.01, 1.01, 2.0, -1.0])
def test_confidence_out_of_range_raises(bad_confidence):
    with pytest.raises(ValueError):
        ev(verdict="not_exploitable", confidence=bad_confidence, coverage_proven=True, agent_type="static")


def test_lower_bound_not_strictly_less_than_threshold_raises():
    with pytest.raises(ValueError):
        O.evaluate_finding(
            verdict="not_exploitable", confidence=0.5, coverage_proven=True, agent_type="static",
            confidence_threshold=0.5, confidence_review_lower_bound=0.5,
        )


def test_invalid_verdict_string_raises():
    with pytest.raises(ValueError):
        ev(verdict="maybe", confidence=0.5, coverage_proven=True, agent_type="static")


def test_invalid_agent_type_raises():
    with pytest.raises(ValueError):
        ev(verdict="not_exploitable", confidence=0.5, coverage_proven=True, agent_type="robot")


# =========================================================================
# Part 4: aggregate_scan_verdict (Sec2.5)
# =========================================================================
def test_aggregate_all_pass_is_pass():
    fo = ev(verdict="not_exploitable", confidence=0.9, coverage_proven=True, agent_type="static")
    assert O.aggregate_scan_verdict([fo, fo]) == ("pass", None)


def test_aggregate_any_block_dominates_regardless_of_others():
    pass_fo = ev(verdict="not_exploitable", confidence=0.9, coverage_proven=True, agent_type="static")
    block_fo = ev(verdict="confirmed_exploitable", confidence=0.95, coverage_proven=True, agent_type="static")
    assert O.aggregate_scan_verdict([pass_fo, block_fo]) == ("block", None)
    assert O.aggregate_scan_verdict([block_fo, pass_fo]) == ("block", None)


def test_aggregate_inconclusive_when_no_block_but_any_inconclusive():
    pass_fo = ev(verdict="not_exploitable", confidence=0.9, coverage_proven=True, agent_type="static")
    inc_fo = ev(verdict="inconclusive", confidence=0.0, coverage_proven=False, agent_type="static", inconclusive_reason="budget_exhausted")
    assert O.aggregate_scan_verdict([pass_fo, inc_fo]) == ("inconclusive", "budget_exhausted")


def test_aggregate_block_beats_inconclusive():
    block_fo = ev(verdict="confirmed_exploitable", confidence=0.95, coverage_proven=True, agent_type="static")
    inc_fo = ev(verdict="inconclusive", confidence=0.0, coverage_proven=False, agent_type="static", inconclusive_reason="budget_exhausted")
    assert O.aggregate_scan_verdict([block_fo, inc_fo]) == ("block", None)


def test_aggregate_dynamic_clean_result_awaiting_review_blocks_pass():
    r5_fo = ev(verdict="not_exploitable", confidence=0.95, coverage_proven=True, agent_type="dynamic")
    pass_fo = ev(verdict="not_exploitable", confidence=0.9, coverage_proven=True, agent_type="static")
    assert O.aggregate_scan_verdict([pass_fo, r5_fo]) == ("inconclusive", "awaiting_human_review")


def test_aggregate_empty_list_raises_never_pass():
    with pytest.raises(ValueError):
        O.aggregate_scan_verdict([])


def test_aggregate_reason_priority_is_deterministic_with_mixed_reasons():
    r9_fo = ev(verdict="inconclusive", confidence=0.0, coverage_proven=False, agent_type="static", inconclusive_reason="sandbox_failure")
    r8_fo = ev(verdict="not_exploitable", confidence=0.9, coverage_proven=False, agent_type="static")
    # sandbox_failure outranks coverage_not_proven in this module's own
    # documented tie-break convention (INCONCLUSIVE_REASON_PRIORITY).
    assert O.aggregate_scan_verdict([r9_fo, r8_fo]) == ("inconclusive", "sandbox_failure")


# =========================================================================
# Part 5: cross-check against tests/unit/test_api_contract.py's fixtures
# =========================================================================
def test_pass_report_fixture_findings_are_all_r4(contract):
    for finding in contract.pass_report["findings"]:
        out = ev(
            verdict=finding["verdict"], confidence=finding["confidence"], coverage_proven=True,
            agent_type=finding["agent_type"],
        )
        assert out.rule_id == "R4"
        assert out.automatic_outcome == "pass"
    outcomes = [
        ev(verdict=f["verdict"], confidence=f["confidence"], coverage_proven=True, agent_type=f["agent_type"])
        for f in contract.pass_report["findings"]
    ]
    assert O.aggregate_scan_verdict(outcomes) == ("pass", None) == (contract.pass_report["gate_verdict"], None)


def test_block_report_fixture_finding_is_r1(contract):
    finding = contract.block_report["findings"][0]
    out = ev(verdict=finding["verdict"], confidence=finding["confidence"], coverage_proven=True, agent_type=finding["agent_type"])
    assert out.rule_id == "R1"
    assert out.automatic_outcome == "block"
    assert O.aggregate_scan_verdict([out]) == ("block", None) == (contract.block_report["gate_verdict"], None)


def test_inconclusive_report_fixture_findings_are_all_r9(contract):
    report = contract.inconclusive_report
    outcomes = [
        ev(verdict=f["verdict"], confidence=f["confidence"], coverage_proven=False, agent_type=f["agent_type"], inconclusive_reason=report["inconclusive_reason"])
        for f in report["findings"]
    ]
    for out in outcomes:
        assert out.rule_id == "R9"
    assert O.aggregate_scan_verdict(outcomes) == (report["gate_verdict"], report["inconclusive_reason"])


def test_reviewable_block_report_fixture_is_r2(contract):
    report = contract.reviewable_block_report
    finding = report["findings"][0]
    out = ev(verdict=finding["verdict"], confidence=finding["confidence"], coverage_proven=True, agent_type=finding["agent_type"])
    assert out.rule_id == "R2"
    assert out.reviewable is True
    assert finding["review_status"] == "reviewable"  # the fixture itself agrees
    assert O.aggregate_scan_verdict([out]) == ("block", None) == (report["gate_verdict"], None)


def test_dynamic_clean_report_fixture_is_r5(contract):
    report = contract.dynamic_clean_report
    finding = report["findings"][0]
    out = ev(
        verdict=finding["verdict"], confidence=finding["confidence"], coverage_proven=True,
        agent_type=finding["agent_type"],
    )
    assert out.rule_id == "R5"
    assert out.reviewable is True
    assert out.inconclusive_reason == "awaiting_human_review" == report["inconclusive_reason"]
    assert O.aggregate_scan_verdict([out]) == (report["gate_verdict"], report["inconclusive_reason"])


def test_coverage_not_proven_report_fixture_is_r8(contract):
    """The fixture stores verdict='inconclusive' directly (the Verifier's
    OWN persisted rewrite of an unprovable not_exploitable claim -- see
    guardrails/outcome.py's docstring on verdict ownership). This
    function's INPUT is the agent's pre-rewrite claim
    (verdict='not_exploitable', coverage_proven=False), which is what
    actually produces R8 -- confirming the two representations describe
    the same underlying event."""
    report = contract.coverage_not_proven_report
    out = ev(verdict="not_exploitable", confidence=0.0, coverage_proven=False, agent_type="static")
    assert out.rule_id == "R8"
    assert out.inconclusive_reason == "coverage_not_proven" == report["inconclusive_reason"]
    assert O.aggregate_scan_verdict([out]) == (report["gate_verdict"], report["inconclusive_reason"])


def test_human_review_confirm_not_exploitable_fixture_matches_our_r2_pass_path(contract):
    """Mirrors tests/unit/test_api_contract.py's own
    test_human_review_confirm_not_exploitable_requires_reason: the same
    finding (R2's reviewable_block_report), with the same decision
    shape, must produce the same PASS-eligible result here as that test
    asserts is schema-valid once given a non-empty reason."""
    finding = contract.reviewable_block_report["findings"][0]
    human_review = {
        "reviewer_identity": "alice@acme-corp.example",
        "decision": "confirm_not_exploitable",
        "reason": "Reviewed canary log; signal was a false positive from test fixture noise.",
    }
    out = ev(
        verdict=finding["verdict"], confidence=finding["confidence"], coverage_proven=True,
        agent_type=finding["agent_type"], human_review=human_review,
    )
    assert out.rule_id == "R2"
    assert out.automatic_outcome == "pass"


# =========================================================================
# Part 6: the genuine, newly-surfaced schema conflict (gap 2 in
# guardrails/outcome.py's module docstring) -- empirically demonstrated,
# not just asserted in prose.
# =========================================================================
_BASE_REPORT = {
    "schema_version": "1.0.0",
    "target": {"name": "DVWA", "ref": "./targets/dvwa.sentinelgate.yml"},
    "commit_sha": "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678",
    "started_at": "2026-10-30T10:00:00Z",
    "finished_at": "2026-10-30T10:12:00Z",
    "llm": {"provider": "local", "model": "qwen2.5:7b-instruct"},
    "budget_usage": {"steps_used": 18, "tokens_used": 42000, "wall_clock_seconds_used": 720, "spend_usd_used": 0},
    "sandbox_isolation": {"level": "container", "mechanism": "docker", "targets": ["ghcr.io/digininja/dvwa:latest"]},
    "agent_trace_ref": "postgres://sentinelgate/langgraph_traces/11111111-1111-1111-1111-111111111111",
    "confidence_threshold_applied": 0.7,
    "confidence_review_lower_bound_applied": 0.05,
}


def test_r2_dismissed_to_pass_IS_expressible_once_verdict_is_rewritten(evidence_validator):
    """Once the Verifier rewrites the persisted verdict to match the
    settled effective verdict (not_exploitable), attaches coverage_ref,
    and sets review_status=not_applicable, the resulting PASS report
    validates cleanly."""
    out = ev(
        verdict="confirmed_exploitable", confidence=0.3, coverage_proven=True, agent_type="static",
        human_review={"decision": "confirm_not_exploitable", "reviewer_identity": "alice", "reason": "fixture noise"},
    )
    assert out.automatic_outcome == "pass"

    report = {
        **_BASE_REPORT,
        "scan_id": "44444444-4444-4444-4444-444444444444",
        "vuln_classes_requested": ["sqli"],
        "findings": [
            {
                "id": "f1", "vuln_class": "sqli", "verdict": out.effective_verdict, "confidence": 0.3,
                "summary": "Dismissed on review: canary signal was test-fixture noise.",
                "telemetry_evidence": [],
                "agent_type": "static", "review_status": "not_applicable",
                "coverage_ref": "s3://evidence/44444444/coverage-sqli.log",
                "human_review": {
                    "reviewer_identity": "alice", "decision": "confirm_not_exploitable",
                    "reason": "Reviewed canary log; signal was fixture noise.", "recorded_at": "2026-10-31T09:00:00Z",
                },
            }
        ],
        "gate_verdict": "pass",
    }
    evidence_validator.validate(report)  # must not raise


def test_r5_dismissed_to_pass_is_NOT_expressible_in_the_frozen_schema(evidence_validator):
    """guardrails/outcome.py's module docstring, gap (2): a dynamic
    agent's dismissed clean result is POLICY-correct as a PASS (asserted
    first, below), but api/evidence_report.schema.json's Finding-level
    allOf unconditionally forces review_status='reviewable' for
    (agent_type=dynamic, verdict=not_exploitable), and the report-level
    allOf unconditionally forbids gate_verdict=pass alongside any
    review_status='reviewable' finding. This test proves the conflict
    is real, not a hypothetical reading -- it is NOT this function's
    job to silently "fix" it by lying about review_status, and the
    frozen schema file is not modified by this task.
    """
    out = ev(
        verdict="not_exploitable", confidence=0.95, coverage_proven=True, agent_type="dynamic",
        human_review={"decision": "confirm_not_exploitable", "reviewer_identity": "bob", "reason": "reviewed, genuinely clean"},
    )
    assert out.automatic_outcome == "pass"  # policy semantics: this IS what POLICY.md Sec6.1 step 4 says

    report = {
        **_BASE_REPORT,
        "scan_id": "55555555-5555-5555-5555-555555555555",
        "vuln_classes_requested": ["rce"],
        "findings": [
            {
                "id": "f1", "vuln_class": "rce", "verdict": out.effective_verdict, "confidence": 0.95,
                "summary": "New-CVE dynamic agent found no exploitable path; human reviewed and agreed.",
                "telemetry_evidence": [],
                "agent_type": "dynamic",
                "review_status": "reviewable",  # FORCED by the schema's own allOf for this combination
                "coverage_ref": "s3://evidence/55555555/coverage-rce.log",
                "source_cve": "CVE-2026-99999", "ingestion_timestamp": "2026-10-30T09:50:00Z",
                "human_review": {
                    "reviewer_identity": "bob", "decision": "confirm_not_exploitable",
                    "reason": "Reviewed evidence, genuinely clean.", "recorded_at": "2026-10-31T09:00:00Z",
                },
            }
        ],
        "gate_verdict": "pass",
    }
    with pytest.raises(ValidationError):
        evidence_validator.validate(report)

    # Confirm review_status really is FORCED (not just a choice the
    # Verifier could make differently to dodge the conflict): setting it
    # to not_applicable on this same dynamic+not_exploitable finding is
    # independently rejected too.
    forced = json.loads(json.dumps(report))
    forced["findings"][0]["review_status"] = "not_applicable"
    with pytest.raises(ValidationError):
        evidence_validator.validate(forced)
