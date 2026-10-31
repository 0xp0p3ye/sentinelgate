"""orchestrator/tests/test_graph.py

Tests orchestrator/graph.py at two levels:
  * directly against ``verify_and_aggregate`` (fast, precise, no LangGraph/agent machinery --
    this is where the two documented fail-open-gap closures, and the aggregate_scan_verdict R7
    workaround, are proven surgically);
  * end to end through the real, compiled LangGraph (``build_scan_graph``/``run_scan``) with
    dependency-injected fake and/or real-but-mocked-transport agents -- never the real LLM/
    Ollama/Groq/mitmproxy/Playwright (none of which are running in this environment) -- proving
    the actual wiring (``make_langgraph_node`` integration, fan-out/fan-in, resolve_target,
    report_builder assembly) is genuinely correct, not merely documented as such.

Run: python3 -m pytest orchestrator/tests/test_graph.py -v
"""
from __future__ import annotations

import json
import tempfile
import threading
import types
import uuid
from datetime import datetime, timezone
from pathlib import Path

import httpx
import pytest

import agents as agents_pkg
from agents.base import HttpCallRecord, TargetConfig
from agents.payloads import get_payloads_for_target
from agents.tests._fakes import FakeLlmClient, make_tool_call_result, mock_http_client
from guardrails import outcome as O
from guardrails.allowlist import AllowlistEntry
from guardrails.budgets import BudgetExceededError, BudgetTracker
from verifier.playwright_check import PlaywrightCheckResult

from orchestrator import graph, report_builder
from orchestrator.tests._fixtures import (
    make_agent_run_result,
    make_flow_record,
    write_flow_log,
    write_response_body,
)

ALLOWLIST_ENTRIES = [
    AllowlistEntry(target_id="juice-shop", base_url="http://juice-shop:3000", network_class="sandbox-private", isolation_claim="container"),
    AllowlistEntry(target_id="dvwa", base_url="http://dvwa:80", network_class="sandbox-private", isolation_claim="container"),
]

_SMALL_BUDGET_POLICY = {
    "max_steps_per_agent": 15, "max_steps_per_scan": 80, "max_retries_per_step": 2,
    "max_tokens_per_agent": 40000, "max_tokens_per_scan": 220000,
    "max_wallclock_seconds_per_agent": 900, "max_wallclock_seconds_per_scan": 2400,
    "max_spend_usd_per_scan": 1.0,
}


def _sqli_agent(http_handler) -> object:
    """A real agents.get_agent("sqli", ...) agent with its LLM/HTTP layers faked -- never the
    real Ollama/Groq. Matches agents/tests/test_langgraph_node.py's own established pattern.
    """
    return agents_pkg.get_agent(
        "sqli",
        rag_context=None,
        http_client_factory=lambda target: mock_http_client(http_handler),
        llm_client_factory=lambda decision, cfg: FakeLlmClient(
            [make_tool_call_result("finish", {"verdict_hint": "not_exploitable", "summary": "clean", "confidence_hint": 0.6})]
        ),
    )


class _FakeAgent:
    """A minimal, duck-typed stand-in for agents.base.ExploitAgent -- exposes only the
    ``.run(**kwargs) -> AgentRunResult`` signature ``agents.base.make_langgraph_node`` actually
    calls (confirmed directly against that function). Used where real payload/LLM machinery is
    irrelevant to what the test is proving (pure graph wiring, budget-breach behavior).
    """

    def __init__(self, run_fn):
        self._run_fn = run_fn

    def run(self, **kwargs):
        return self._run_fn(**kwargs)


# ---------------------------------------------------------------------------
# End-to-end: real LangGraph, proving genuine concurrent fan-out.
# ---------------------------------------------------------------------------


def test_parallel_fanout_runs_concurrently_via_barrier():
    """Two sibling agent nodes both wait on a 2-party Barrier with a finite timeout -- if
    LangGraph serialized them (ran "a" to completion before ever starting "b"), the second to
    reach the barrier would block alone past the timeout and raise BrokenBarrierError, which
    this test would see as the node's own node-exception path (agent_errors), not a clean
    pass-through. A finite timeout keeps this test itself bounded even if the assumption is
    wrong.
    """
    barrier = threading.Barrier(2, timeout=5)
    calls: list[str] = []

    def make_runner(name):
        def run(**kwargs):
            calls.append(name)
            barrier.wait()
            return make_agent_run_result(vuln_class=name, target_id="juice-shop", scan_id="scan-parallel")

        return run

    agents_by_class = {"sqli": _FakeAgent(make_runner("sqli")), "xss": _FakeAgent(make_runner("xss"))}
    compiled = graph.build_scan_graph(agents_by_class, ["sqli", "xss"])

    final_state = compiled.invoke(
        {
            "target": TargetConfig(target_id="juice-shop", base_url="http://juice-shop:3000"),
            "budget_tracker": graph.ThreadSafeBudgetTracker(BudgetTracker(_SMALL_BUDGET_POLICY)),
            "scan_id": "scan-parallel",
            "allowlist_entries": ALLOWLIST_ENTRIES,
            "vuln_classes": ["sqli", "xss"],
            "confidence_threshold": 0.7,
            "confidence_review_lower_bound": 0.05,
            "findings": [], "agent_run_results": [], "agent_errors": [],
        }
    )

    assert sorted(calls) == ["sqli", "xss"]
    assert len(final_state["agent_run_results"]) == 2
    assert final_state["gate_verdict"] in ("pass", "block", "inconclusive")
    assert len(final_state["final_findings"]) == 2


def test_target_not_allowed_aborts_before_any_agent_runs():
    """A target_id not present in allowlist_entries must abort BEFORE any agent node runs
    (guardrails/POLICY.md Sec3.1) -- every requested class ends up a synthesized
    inconclusive_reason=sandbox_failure finding, and the fake agents are never invoked at all.
    """
    calls: list[str] = []

    def never_called(**kwargs):
        calls.append("called")
        raise AssertionError("this agent must never be invoked when the target is not allowed")

    agents_by_class = {"sqli": _FakeAgent(never_called), "xss": _FakeAgent(never_called)}
    compiled = graph.build_scan_graph(agents_by_class, ["sqli", "xss"])

    final_state = compiled.invoke(
        {
            "target": TargetConfig(target_id="not-a-real-target", base_url="http://evil:1"),
            "budget_tracker": BudgetTracker(_SMALL_BUDGET_POLICY),
            "scan_id": "scan-not-allowed",
            "allowlist_entries": ALLOWLIST_ENTRIES,
            "vuln_classes": ["sqli", "xss"],
            "confidence_threshold": 0.7,
            "confidence_review_lower_bound": 0.05,
            "findings": [], "agent_run_results": [], "agent_errors": [],
        }
    )

    assert calls == []
    assert final_state["gate_verdict"] == "inconclusive"
    assert final_state["inconclusive_reason"] == "sandbox_failure"
    findings = final_state["final_findings"]
    assert sorted(f["vuln_class"] for f in findings) == ["sqli", "xss"]
    for f in findings:
        assert f["verdict"] == "inconclusive"
        assert f["review_status"] == "not_applicable"


def test_agent_node_exception_is_isolated_to_its_own_class():
    """agents.base.make_langgraph_node itself does not catch anything -- orchestrator.graph's
    own node wrapper must, so one buggy/raising agent never loses every sibling class's result
    (POLICY.md Sec4's fail-safe default applied within a single scan, not just across scans).
    """

    def raises(**kwargs):
        raise RuntimeError("boom: simulated agent bug")

    def clean(**kwargs):
        return make_agent_run_result(vuln_class="xss", target_id="juice-shop", scan_id="scan-partial-fail")

    agents_by_class = {"sqli": _FakeAgent(raises), "xss": _FakeAgent(clean)}
    compiled = graph.build_scan_graph(agents_by_class, ["sqli", "xss"])

    final_state = compiled.invoke(
        {
            "target": TargetConfig(target_id="juice-shop", base_url="http://juice-shop:3000"),
            "budget_tracker": BudgetTracker(_SMALL_BUDGET_POLICY),
            "scan_id": "scan-partial-fail",
            "allowlist_entries": ALLOWLIST_ENTRIES,
            "vuln_classes": ["sqli", "xss"],
            "confidence_threshold": 0.7,
            "confidence_review_lower_bound": 0.05,
            "findings": [], "agent_run_results": [], "agent_errors": [],
        }
    )

    findings_by_class = {f["vuln_class"]: f for f in final_state["final_findings"]}
    assert findings_by_class["sqli"]["verdict"] == "inconclusive"
    assert len(final_state["agent_errors"]) == 1
    assert final_state["agent_errors"][0]["vuln_class"] == "sqli"
    assert "boom" in final_state["agent_errors"][0]["error"]
    # the OTHER class's own result is unaffected by sqli's own node raising.
    assert findings_by_class["xss"]["vuln_class"] == "xss"
    assert final_state["gate_verdict"] == "inconclusive"  # sqli's own synthesized R9 alone forces this


# ---------------------------------------------------------------------------
# verify_and_aggregate, direct calls -- precise proof of the two fail-open-gap closures.
# ---------------------------------------------------------------------------


def test_verify_and_aggregate_confirmed_exploitable_blocks():
    """``HttpCallRecord.url`` is deliberately REALISTIC here -- just ``base_url + path``, no
    query string -- matching what ``agents.base.ExploitAgent._send_payload_template`` actually
    records (confirmed directly against that real function: it sets ``url = target.base_url +
    rendered.path`` BEFORE httpx appends the ``params=`` query string, so a query-param-based
    template's canary is NEVER present in the agent's own recorded URL -- see
    ``orchestrator.graph._canaries_from_http_calls``'s own corrected docstring). This test
    therefore proves confirmation comes from the REAL flow record's own ``url`` (which, like a
    real mitmproxy capture, DOES include the full query string) via
    ``verifier.flow_log.extract_canary``'s flow-log fallback -- not from the agent's own,
    narrower self-recorded URL.
    """
    scan_id = "scan-confirmed"
    canary = "sgcanary-aaaaaaaaaaaaaaaa"
    payload_id = "juiceshop_search_union_canary_sqlite_master"
    agent_recorded_url = "http://juice-shop:3000/rest/products/search"  # no query string -- realistic
    flow_log_url = f"http://juice-shop:3000/rest/products/search?q=X%27%20UNION%20SELECT%20{canary}--"

    agent_result = make_agent_run_result(
        vuln_class="sqli", target_id="juice-shop", scan_id=scan_id,
        http_calls=[HttpCallRecord(payload_id=payload_id, method="GET", url=agent_recorded_url, status_code=200, elapsed_ms=5.0, error=None)],
    )

    # Confirms _canaries_from_http_calls' own documented limitation directly: it finds nothing
    # from this realistic HttpCallRecord.
    assert graph._canaries_from_http_calls(agent_result) == {}

    with tempfile.TemporaryDirectory() as tmp:
        flows_root = Path(tmp)
        body_ref = write_response_body(flows_root, f"flow-{payload_id}", f"<html>results for {canary}</html>")
        record = make_flow_record(
            scan_id=scan_id, vuln_class="sqli", payload_id=payload_id, target_id="juice-shop",
            url=flow_log_url, status_code=200, response_body_ref=body_ref,
        )
        write_flow_log(flows_root, scan_id, [record])

        result = graph.verify_and_aggregate(
            vuln_classes=["sqli"], agent_run_results=[agent_result], agent_errors=[],
            allowlist_decision=None, confidence_threshold=0.7, confidence_review_lower_bound=0.05,
            scan_id=scan_id, flows_root=flows_root,
        )

    assert result["gate_verdict"] == "block"
    [finding] = result["final_findings"]
    assert finding["verdict"] == "confirmed_exploitable"
    assert finding["telemetry_evidence"]
    assert len(result["finding_verifications"]) == 1


def test_verify_and_aggregate_clean_full_coverage_passes():
    scan_id = "scan-clean"
    templates = get_payloads_for_target("sqli", "juice-shop")
    assert templates  # sanity: this target/class really has templates

    agent_result = make_agent_run_result(vuln_class="sqli", target_id="juice-shop", scan_id=scan_id)

    with tempfile.TemporaryDirectory() as tmp:
        flows_root = Path(tmp)
        records = [
            make_flow_record(
                scan_id=scan_id, vuln_class="sqli", payload_id=t.name, target_id="juice-shop",
                url=f"http://juice-shop:3000/x?p={t.name}", status_code=200, response_body_ref=None,
            )
            for t in templates
        ]
        write_flow_log(flows_root, scan_id, records)

        result = graph.verify_and_aggregate(
            vuln_classes=["sqli"], agent_run_results=[agent_result], agent_errors=[],
            allowlist_decision=None, confidence_threshold=0.7, confidence_review_lower_bound=0.05,
            scan_id=scan_id, flows_root=flows_root,
        )

    assert result["gate_verdict"] == "pass"
    assert result["inconclusive_reason"] is None
    [finding] = result["final_findings"]
    assert finding["verdict"] == "not_exploitable"
    assert finding["review_status"] == "not_applicable"
    assert "coverage_ref" in finding


def test_verify_and_aggregate_budget_exhausted_overrides_otherwise_clean_r4_to_inconclusive():
    """THE fail-open gap this module exists to close: full phase-1 coverage completed (every
    baseline payload delivered, nothing fired) PLUS stopped_reason="budget_exhausted" -- without
    the override, verifier.verify.verify_finding legitimately scores this as a clean,
    high-confidence not_exploitable (R4/PASS), because coverage genuinely is proven and nothing
    in verify_finding's own, narrower design looks at stopped_reason once coverage is proven.
    This test proves BOTH halves: that the raw, un-overridden verify_finding call really would
    land on R4 (so this is a real gap, not a strawman), and that
    orchestrator.graph.verify_and_aggregate forces it to R9/budget_exhausted/inconclusive
    instead.
    """
    scan_id = "scan-budget-after-coverage"
    templates = get_payloads_for_target("sqli", "juice-shop")
    agent_result = make_agent_run_result(
        vuln_class="sqli", target_id="juice-shop", scan_id=scan_id, stopped_reason="budget_exhausted",
        inconclusive_reason="budget_exhausted",
    )

    with tempfile.TemporaryDirectory() as tmp:
        flows_root = Path(tmp)
        records = [
            make_flow_record(
                scan_id=scan_id, vuln_class="sqli", payload_id=t.name, target_id="juice-shop",
                url=f"http://juice-shop:3000/x?p={t.name}", status_code=200, response_body_ref=None,
            )
            for t in templates
        ]
        write_flow_log(flows_root, scan_id, records)

        # Half 1: prove the gap is real -- the raw verifier call, with no orchestrator override,
        # really does land on R4/PASS from this fixture.
        from verifier.verify import verify_finding

        raw = verify_finding(
            agent_result, flow_records=records, confidence_threshold=0.7,
            confidence_review_lower_bound=0.05, finding_id="raw-check", flows_root=flows_root,
        )
        assert raw.rule_id == "R4"
        assert raw.automatic_outcome == "pass"

        # Half 2: the orchestrator's own override closes it.
        result = graph.verify_and_aggregate(
            vuln_classes=["sqli"], agent_run_results=[agent_result], agent_errors=[],
            allowlist_decision=None, confidence_threshold=0.7, confidence_review_lower_bound=0.05,
            scan_id=scan_id, flows_root=flows_root,
        )

    assert result["gate_verdict"] == "inconclusive"
    assert result["inconclusive_reason"] == "budget_exhausted"
    [finding] = result["final_findings"]
    assert finding["verdict"] == "inconclusive"
    assert finding["confidence"] == 0.0


def test_verify_and_aggregate_does_not_override_a_confirmed_exploit_for_budget_exhaustion():
    """A confirmed_exploitable finding is never downgraded just because the SAME agent later ran
    out of budget (e.g. during further phase-2 probing after already confirming the exploit in
    phase 1) -- R1-R3 block unconditionally, per guardrails/POLICY.md.
    """
    scan_id = "scan-confirmed-then-budget"
    canary = "sgcanary-bbbbbbbbbbbbbbbb"
    payload_id = "juiceshop_search_union_canary_sqlite_master"
    agent_recorded_url = "http://juice-shop:3000/rest/products/search"  # realistic: no query string
    flow_log_url = f"http://juice-shop:3000/rest/products/search?q={canary}"
    agent_result = make_agent_run_result(
        vuln_class="sqli", target_id="juice-shop", scan_id=scan_id, stopped_reason="budget_exhausted",
        inconclusive_reason="budget_exhausted",
        http_calls=[HttpCallRecord(payload_id=payload_id, method="GET", url=agent_recorded_url, status_code=200, elapsed_ms=5.0, error=None)],
    )

    with tempfile.TemporaryDirectory() as tmp:
        flows_root = Path(tmp)
        body_ref = write_response_body(flows_root, f"flow-{payload_id}", f"<html>{canary}</html>")
        write_flow_log(
            flows_root, scan_id,
            [make_flow_record(scan_id=scan_id, vuln_class="sqli", payload_id=payload_id, target_id="juice-shop", url=flow_log_url, status_code=200, response_body_ref=body_ref)],
        )
        result = graph.verify_and_aggregate(
            vuln_classes=["sqli"], agent_run_results=[agent_result], agent_errors=[],
            allowlist_decision=None, confidence_threshold=0.7, confidence_review_lower_bound=0.05,
            scan_id=scan_id, flows_root=flows_root,
        )

    assert result["gate_verdict"] == "block"
    [finding] = result["final_findings"]
    assert finding["verdict"] == "confirmed_exploitable"


def test_verify_and_aggregate_telemetry_unreachable_overrides_to_telemetry_failure():
    """No flows_root configured at all (this environment's actual default -- no mitmproxy, no
    host bind-mount for its named volume) must be reported as telemetry_failure, a STRONGER
    statement than R8/coverage_not_proven ("the collector itself could not be consulted" vs. "it
    ran but this class's coverage wasn't proven").
    """
    scan_id = "scan-no-telemetry"
    agent_result = make_agent_run_result(vuln_class="sqli", target_id="juice-shop", scan_id=scan_id)

    result = graph.verify_and_aggregate(
        vuln_classes=["sqli"], agent_run_results=[agent_result], agent_errors=[],
        allowlist_decision=None, confidence_threshold=0.7, confidence_review_lower_bound=0.05,
        scan_id=scan_id, flows_root=None,
    )

    assert result["gate_verdict"] == "inconclusive"
    assert result["inconclusive_reason"] == "telemetry_failure"
    [finding] = result["final_findings"]
    assert finding["verdict"] == "inconclusive"


def test_verify_and_aggregate_collector_reachable_but_scan_absent_is_left_as_coverage_not_proven():
    """Distinguishes the two telemetry-absence cases this module documents: flows_root EXISTS
    as a real directory (the collector is reachable), it simply has no file for THIS scan_id --
    verify_finding's own, correctly-derived R8/coverage_not_proven must be left uncorrected.
    """
    scan_id = "scan-collector-reachable-nothing-for-this-scan"
    agent_result = make_agent_run_result(vuln_class="sqli", target_id="juice-shop", scan_id=scan_id)

    with tempfile.TemporaryDirectory() as tmp:
        flows_root = Path(tmp)
        # the directory exists (and even has a file for a DIFFERENT scan), proving the collector
        # itself is reachable -- just nothing for THIS scan_id.
        write_flow_log(flows_root, "a-different-scan", [])

        result = graph.verify_and_aggregate(
            vuln_classes=["sqli"], agent_run_results=[agent_result], agent_errors=[],
            allowlist_decision=None, confidence_threshold=0.7, confidence_review_lower_bound=0.05,
            scan_id=scan_id, flows_root=flows_root,
        )

    assert result["gate_verdict"] == "inconclusive"
    assert result["inconclusive_reason"] == "coverage_not_proven"


# ---------------------------------------------------------------------------
# _safe_aggregate -- the now-fixed guardrails.outcome R7-priority gap (kept as a defensive
# wrapper for anything else unexpected; see its docstring).
# ---------------------------------------------------------------------------


def test_real_aggregate_scan_verdict_returns_cleanly_on_an_r7_only_list():
    """Proves the fix, against the REAL, unmodified guardrails.outcome.aggregate_scan_verdict --
    not just asserted by reading its docstring. An all-R7 scan (every finding's coverage was
    proven, confidence fell below the review floor) is exactly the shape a real all-302
    unauthenticated DVWA run would produce; INCONCLUSIVE_REASON_PRIORITY now includes
    "confidence_below_review_floor", so this no longer raises.
    """
    r7 = O.FindingOutcome(rule_id="R7", automatic_outcome="inconclusive", reviewable=False, inconclusive_reason="confidence_below_review_floor", effective_verdict="not_exploitable")
    assert O.aggregate_scan_verdict([r7, r7]) == ("inconclusive", "confidence_below_review_floor")


def test_safe_aggregate_fails_closed_on_the_r7_only_list():
    r7 = O.FindingOutcome(rule_id="R7", automatic_outcome="inconclusive", reviewable=False, inconclusive_reason="confidence_below_review_floor", effective_verdict="not_exploitable")
    gate_verdict, reason = graph._safe_aggregate([r7, r7])
    assert gate_verdict == "inconclusive"
    assert reason == "confidence_below_review_floor"


def test_safe_aggregate_still_blocks_when_a_block_outcome_is_mixed_with_the_r7_gap():
    r7 = O.FindingOutcome(rule_id="R7", automatic_outcome="inconclusive", reviewable=False, inconclusive_reason="confidence_below_review_floor", effective_verdict="not_exploitable")
    r1 = O.FindingOutcome(rule_id="R1", automatic_outcome="block", reviewable=False, inconclusive_reason=None, effective_verdict="confirmed_exploitable")
    gate_verdict, reason = graph._safe_aggregate([r7, r1])
    assert gate_verdict == "block"
    assert reason is None


# ---------------------------------------------------------------------------
# run_scan -- the full entry point, end to end.
# ---------------------------------------------------------------------------


def _params(scan_id="scan-e2e", vuln_classes=("sqli",), budget_policy=None, target_id="juice-shop"):
    return graph.ScanRequestParams(
        scan_id=scan_id,
        target=TargetConfig(target_id=target_id, base_url=f"http://{target_id}:3000" if target_id == "juice-shop" else f"http://{target_id}:80"),
        target_name="OWASP Juice Shop" if target_id == "juice-shop" else "DVWA",
        target_ref="./sandbox/juice-shop/docker-compose.fragment.yml",
        allowlist_entries=ALLOWLIST_ENTRIES,
        isolation_level="container",
        sandbox_targets=["bkimminich/juice-shop:v20.3.0"],
        commit_sha="a" * 40,
        image_digest=None,
        vuln_classes=list(vuln_classes),
        llm_config={"provider": "local"},
        policy_cloud_opt_in=None,
        acknowledged_at=None,
        confidence_threshold=0.7,
        confidence_review_lower_bound=0.05,
        budget_policy=budget_policy or dict(_SMALL_BUDGET_POLICY),
        budget_override=None,
        started_at=datetime.now(timezone.utc),
    )


def test_run_scan_end_to_end_real_exploit_agent_produces_schema_valid_pass_report(tmp_path):
    scan_id = str(uuid.uuid4())
    templates = get_payloads_for_target("sqli", "juice-shop")
    records = [
        make_flow_record(
            scan_id=scan_id, vuln_class="sqli", payload_id=t.name, target_id="juice-shop",
            url=f"http://juice-shop:3000/x?p={t.name}", status_code=200, response_body_ref=None,
        )
        for t in templates
    ]
    write_flow_log(tmp_path, scan_id, records)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="nothing interesting here")

    report = graph.run_scan(
        _params(scan_id=scan_id),
        agent_builder=lambda vc: _sqli_agent(handler),
        flows_root=str(tmp_path),
        trace_dir=str(tmp_path / "traces"),
    )

    problems = report_builder.validate_evidence_report(report)
    assert problems == [], problems
    assert report["gate_verdict"] == "pass"
    assert report["scan_id"] == scan_id
    assert report["vuln_classes_requested"] == ["sqli"]
    assert len(report["findings"]) == 1


def test_run_scan_budget_breach_mid_scan_never_passes(tmp_path):
    """Full graph.run_scan(), end to end: one class completes its own run cleanly and never
    touches the shared tracker again; a second, deliberately budget-breaking fake agent exhausts
    the SAME shared scan-level ceiling for real (a genuine guardrails.budgets.BudgetExceededError,
    not a simulated one). The overall report must never be "pass".
    """
    scan_id = str(uuid.uuid4())
    tiny_budget = dict(_SMALL_BUDGET_POLICY)
    tiny_budget["max_steps_per_scan"] = 3

    def clean_upload_traversal(**kwargs):
        # Deliberately never touches budget_tracker at all -- this class's own result is
        # unambiguous regardless of whatever the OTHER class does to the shared tracker.
        return make_agent_run_result(
            vuln_class="upload_traversal", target_id="juice-shop", scan_id=scan_id,
            stopped_reason="finished_by_agent",
        )

    def budget_breaking_rce(**kwargs):
        tracker = kwargs["budget_tracker"]
        agent_id = kwargs.get("agent_id") or "rce-static-agent"
        tracker.start_agent(agent_id)
        try:
            while True:
                tracker.record_step(agent_id, tokens=10)
        except BudgetExceededError:
            pass
        return make_agent_run_result(
            vuln_class="rce", target_id="juice-shop", scan_id=scan_id,
            stopped_reason="budget_exhausted", inconclusive_reason="budget_exhausted",
        )

    agents_by_class = {"upload_traversal": _FakeAgent(clean_upload_traversal), "rce": _FakeAgent(budget_breaking_rce)}

    # An EXISTING but empty flows_root (not None/missing) -- the telemetry collector is
    # "reachable" (so the unrelated _override_telemetry_unreachable path does not also fire and
    # mask this test's actual point), it simply has nothing for this scan: upload_traversal
    # correctly lands on R8/coverage_not_proven from real, empty telemetry, and rce's real
    # budget breach is what this test is actually about. INCONCLUSIVE_REASON_PRIORITY
    # (guardrails/outcome.py, unmodified) ranks budget_exhausted above coverage_not_proven, so
    # the report-level reason is unambiguously the budget breach.
    flows_root = tmp_path / "flows"
    flows_root.mkdir()

    report = graph.run_scan(
        _params(scan_id=scan_id, vuln_classes=("upload_traversal", "rce"), budget_policy=tiny_budget),
        agent_builder=lambda vc: agents_by_class[vc],
        flows_root=str(flows_root),
        trace_dir=str(tmp_path / "traces"),
    )

    problems = report_builder.validate_evidence_report(report)
    assert problems == [], problems
    assert report["gate_verdict"] != "pass"
    assert report["gate_verdict"] == "inconclusive"
    assert report["inconclusive_reason"] == "budget_exhausted"
    reasons = {f["verdict"] for f in report["findings"]}
    assert reasons == {"inconclusive"}

    findings_by_class = {f["vuln_class"]: f for f in report["findings"]}
    # rce's own Finding is the real budget-breach override; upload_traversal's is the real,
    # un-overridden R8 coverage_not_proven derivation (proving the two overrides don't bleed
    # into each other).
    assert "budget exhaustion" in findings_by_class["rce"]["summary"]


# ---------------------------------------------------------------------------
# _run_dom_checker -- the new, real DOM-evidence wiring (orchestrator/dom_verification.py is
# tested on its own terms in orchestrator/tests/test_dom_verification.py; these tests are about
# THIS module's own merge/opt-in/fail-safe logic, surgically, the same "fast, precise, no
# LangGraph machinery" posture every other direct-function test in this file already uses).
# ---------------------------------------------------------------------------


def _state(**overrides):
    base = {
        "vuln_classes": ["xss"],
        "target": TargetConfig(target_id="dvwa", base_url="http://dvwa:80"),
        "scan_id": "scan-dom-checker-unit",
    }
    base.update(overrides)
    return base


def test_run_dom_checker_is_a_noop_when_no_dom_checker_given():
    """Every pre-existing end-to-end LangGraph test above never sets state["dom_checker"] at
    all -- this is the exact path they all take, proving this new function changes nothing for
    them."""
    assert graph._run_dom_checker(_state()) == {}


def test_run_dom_checker_returns_static_dom_results_unchanged_when_no_checker_given():
    static = {"xss": {"t1": PlaywrightCheckResult(status="executed")}}
    assert graph._run_dom_checker(_state(dom_results_by_class=static)) == static


def test_run_dom_checker_calls_the_injected_checker_with_target_vuln_classes_scan_id():
    calls = []

    def fake(target, vuln_classes, scan_id):
        calls.append((target, vuln_classes, scan_id))
        return {"xss": {"tA": "computed"}}

    target = TargetConfig(target_id="dvwa", base_url="http://dvwa:80")
    result = graph._run_dom_checker(_state(target=target, vuln_classes=["xss"], scan_id="scan-99", dom_checker=fake))

    assert calls == [(target, ["xss"], "scan-99")]
    assert result == {"xss": {"tA": "computed"}}


def test_run_dom_checker_static_result_for_a_class_wins_over_the_computed_one():
    def fake(target, vuln_classes, scan_id):
        return {"xss": {"computed": "should-be-shadowed"}}

    result = graph._run_dom_checker(
        _state(dom_checker=fake, dom_results_by_class={"xss": {"static": "wins"}})
    )

    assert result == {"xss": {"static": "wins"}}


def test_run_dom_checker_merges_computed_classes_the_static_mapping_never_mentioned():
    def fake(target, vuln_classes, scan_id):
        return {"xss": {"computed": "value"}}

    result = graph._run_dom_checker(_state(dom_checker=fake, dom_results_by_class={"sqli": {"static": "value"}}))

    assert result == {"xss": {"computed": "value"}, "sqli": {"static": "value"}}


def test_run_dom_checker_swallows_a_raising_checker_and_falls_back_to_static():
    def raising(target, vuln_classes, scan_id):
        raise RuntimeError("boom: simulated dom_checker bug")

    result = graph._run_dom_checker(
        _state(dom_checker=raising, dom_results_by_class={"sqli": {"x": 1}})
    )

    assert result == {"sqli": {"x": 1}}


# ---------------------------------------------------------------------------
# The real gap this whole task closes, proven end to end through the REAL compiled LangGraph
# (not just the plain verify_and_aggregate function) -- a dom_checker that was never wired into
# a real scan before this task.
# ---------------------------------------------------------------------------


def test_dom_checker_closes_the_dom_only_confirmation_gap_end_to_end(tmp_path):
    """dvwa_reflected_xss_canary_beacon's success_criteria is PURE
    agents.payloads._shared.dom_variable_equals_canary with NO http fallback at all
    (agents/payloads/xss.py, confirmed directly) -- confirmed=True (hence
    confirmed_exploitable) is IMPOSSIBLE for this exact template without real DOM evidence, no
    matter what the HTTP response looks like. A dom_checker reporting status="executed" for
    this exact payload_id (exactly what orchestrator.dom_verification.check_xss_dom_findings
    reports for a genuinely vulnerable DVWA -- see orchestrator/tests/test_dom_verification.py's
    own live-integration test, and this task's final response, for proof this isn't
    hypothetical) is what makes this reachable at all through a real graph.run -- previously,
    dom_results_by_class was always {} for a real scan (this task's own brief).
    """
    scan_id = "scan-dom-gap-closed"
    canary = "sgcanary-0123456789abcdef"
    payload_id = "dvwa_reflected_xss_canary_beacon"
    templates = get_payloads_for_target("xss", "dvwa")

    def run_xss(**kwargs):
        return make_agent_run_result(vuln_class="xss", target_id="dvwa", scan_id=scan_id)

    flows_root = tmp_path
    records = [
        make_flow_record(
            scan_id=scan_id, vuln_class="xss", payload_id=t.name, target_id="dvwa",
            url=(
                f"http://dvwa:80/vulnerabilities/xss_r/?name=<img%20src=x%20onerror=x>{canary}"
                if t.name == payload_id else
                f"http://dvwa:80/vulnerabilities/xss_r/?x={t.name}"
            ),
            status_code=200, response_body_ref=None,
        )
        for t in templates
    ]
    write_flow_log(flows_root, scan_id, records)

    def fake_dom_checker(target, vuln_classes, s_id):
        assert vuln_classes == ["xss"]
        assert s_id == scan_id
        return {"xss": {payload_id: PlaywrightCheckResult(status="executed", window_value=canary)}}

    agents_by_class = {"xss": _FakeAgent(run_xss)}
    compiled = graph.build_scan_graph(agents_by_class, ["xss"])

    final_state = compiled.invoke(
        {
            "target": TargetConfig(target_id="dvwa", base_url="http://dvwa:80"),
            "budget_tracker": BudgetTracker(_SMALL_BUDGET_POLICY),
            "scan_id": scan_id,
            "allowlist_entries": ALLOWLIST_ENTRIES,
            "vuln_classes": ["xss"],
            "confidence_threshold": 0.7,
            "confidence_review_lower_bound": 0.05,
            "flows_root": str(flows_root),
            "dom_checker": fake_dom_checker,
            "findings": [], "agent_run_results": [], "agent_errors": [],
        }
    )

    [finding] = final_state["final_findings"]
    assert finding["verdict"] == "confirmed_exploitable"
    assert final_state["gate_verdict"] == "block"

    # Control: the IDENTICAL fixture, MINUS a dom_checker (today's pre-this-task default), must
    # NOT confirm -- proving the gap was real, not a strawman (the same "half 1 / half 2"
    # pattern test_verify_and_aggregate_budget_exhausted_overrides_otherwise_clean_r4_to_inconclusive
    # above already uses).
    without_dom = graph.verify_and_aggregate(
        vuln_classes=["xss"], agent_run_results=[make_agent_run_result(vuln_class="xss", target_id="dvwa", scan_id=scan_id)],
        agent_errors=[], allowlist_decision=None, confidence_threshold=0.7, confidence_review_lower_bound=0.05,
        scan_id=scan_id, flows_root=flows_root,
    )
    [finding_without] = without_dom["final_findings"]
    assert finding_without["verdict"] != "confirmed_exploitable"


def test_run_scan_threads_dom_checker_through_to_a_real_finding(tmp_path):
    """The SAME gap/fixture as test_dom_checker_closes_the_dom_only_confirmation_gap_end_to_end
    above, but through orchestrator.graph.run_scan() itself -- the exact function api/main.py's
    real background task calls -- not just the compiled graph invoked directly.
    """
    scan_id = str(uuid.uuid4())
    canary = "sgcanary-fedcba9876543210"
    payload_id = "dvwa_reflected_xss_canary_beacon"
    templates = get_payloads_for_target("xss", "dvwa")

    records = [
        make_flow_record(
            scan_id=scan_id, vuln_class="xss", payload_id=t.name, target_id="dvwa",
            url=(
                f"http://dvwa:80/vulnerabilities/xss_r/?name=x{canary}"
                if t.name == payload_id else
                f"http://dvwa:80/vulnerabilities/xss_r/?x={t.name}"
            ),
            status_code=200, response_body_ref=None,
        )
        for t in templates
    ]
    write_flow_log(tmp_path, scan_id, records)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="nothing interesting here")

    def xss_agent_builder(vc):
        return agents_pkg.get_agent(
            "xss",
            rag_context=None,
            http_client_factory=lambda target: mock_http_client(handler),
            llm_client_factory=lambda decision, cfg: FakeLlmClient(
                [make_tool_call_result("finish", {"verdict_hint": "not_exploitable", "summary": "clean", "confidence_hint": 0.6})]
            ),
        )

    def fake_dom_checker(target, vuln_classes, s_id):
        return {"xss": {payload_id: PlaywrightCheckResult(status="executed", window_value=canary)}}

    report = graph.run_scan(
        _params(scan_id=scan_id, vuln_classes=("xss",), target_id="dvwa"),
        agent_builder=xss_agent_builder,
        flows_root=str(tmp_path),
        dom_checker=fake_dom_checker,
        trace_dir=str(tmp_path / "traces"),
    )

    problems = report_builder.validate_evidence_report(report)
    assert problems == [], problems
    assert report["gate_verdict"] == "block"
    [finding] = report["findings"]
    assert finding["verdict"] == "confirmed_exploitable"


def test_run_scan_without_dom_checker_preserves_prior_behavior(tmp_path):
    """dom_checker defaults to None -- run_scan's own pre-this-task callers/tests (every one of
    them, since none pass this new parameter) must be completely unaffected."""
    scan_id = str(uuid.uuid4())
    templates = get_payloads_for_target("sqli", "juice-shop")
    records = [
        make_flow_record(
            scan_id=scan_id, vuln_class="sqli", payload_id=t.name, target_id="juice-shop",
            url=f"http://juice-shop:3000/x?p={t.name}", status_code=200, response_body_ref=None,
        )
        for t in templates
    ]
    write_flow_log(tmp_path, scan_id, records)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="nothing interesting here")

    report = graph.run_scan(
        _params(scan_id=scan_id),
        agent_builder=lambda vc: _sqli_agent(handler),
        flows_root=str(tmp_path),
        trace_dir=str(tmp_path / "traces"),
    )

    problems = report_builder.validate_evidence_report(report)
    assert problems == [], problems
    assert report["gate_verdict"] == "pass"


# ---------------------------------------------------------------------------
# "Model thinking" visibility: AgentRunResult.transcript (agents/base.py, pre-existing and
# UNCHANGED by this task) making it through _agent_run_result_to_dict into the persisted
# agent_traces/<scan_id>.json file. See that function's own docstring for why agents/base.py
# itself needed no change at all -- the gap was purely this one serialization boundary.
# ---------------------------------------------------------------------------


def test_agent_run_result_to_dict_includes_transcript_verbatim():
    """The literal fix for this task's brief ("no messages ... ever gets persisted anywhere"):
    AgentRunResult.transcript already existed; only this function was dropping it.
    """
    fake_transcript = [
        {"role": "system", "content": "you are a security tester"},
        {
            "role": "assistant",
            "content": "",
            "tool_calls": [
                {"id": "call-1", "type": "function", "function": {"name": "finish", "arguments": "{}"}}
            ],
        },
        {
            "role": "tool",
            "tool_call_id": "call-1",
            "name": "finish",
            "content": '{"observation_type": "finished"}',
        },
    ]
    result = make_agent_run_result(
        vuln_class="sqli", target_id="juice-shop", scan_id="scan-transcript", transcript=fake_transcript
    )

    serialized = graph._agent_run_result_to_dict(result)

    assert serialized["transcript"] == fake_transcript
    # A defensive copy, not the same list object -- mutating the caller's own list afterward must
    # never silently change what was already handed to report_builder.persist_agent_trace.
    assert serialized["transcript"] is not result.transcript


def test_agent_run_result_to_dict_defaults_missing_transcript_to_empty_list():
    """Defense-in-depth only (see this function's own docstring): a duck-typed AgentLike result
    stand-in that genuinely has no ``transcript`` attribute must not crash trace persistence --
    every REAL AgentRunResult always has one (it is a required dataclass field with no default),
    so this scenario cannot occur with a real agent run; this only proves the fallback itself.
    """
    stand_in = types.SimpleNamespace(
        vuln_class="sqli",
        agent_id="sqli-static-agent",
        agent_type="static",
        target_id="juice-shop",
        scan_id="scan-x",
        summary="no transcript attribute at all",
        affected_endpoint=None,
        agent_self_report=types.SimpleNamespace(verdict_hint="inconclusive", confidence_hint=0.0, rationale="x"),
        http_calls=[],
        budget_usage={},
        stopped_reason="finished_by_agent",
        inconclusive_reason=None,
    )

    serialized = graph._agent_run_result_to_dict(stand_in)

    assert serialized["transcript"] == []


def test_run_scan_persists_the_real_phase2_transcript_to_the_trace_file(tmp_path):
    """End-to-end: the real ``agents.base.ExploitAgent.run()`` phase-2 loop (FakeLlmClient
    immediately calling finish()) produces a real transcript, and this proves it actually lands
    in the on-disk ``agent_traces/<scan_id>.json`` file ``run_scan`` writes -- not merely in the
    in-memory ``AgentRunResult`` the two unit tests above already cover directly.
    """
    scan_id = str(uuid.uuid4())
    templates = get_payloads_for_target("sqli", "juice-shop")
    records = [
        make_flow_record(
            scan_id=scan_id, vuln_class="sqli", payload_id=t.name, target_id="juice-shop",
            url=f"http://juice-shop:3000/x?p={t.name}", status_code=200, response_body_ref=None,
        )
        for t in templates
    ]
    write_flow_log(tmp_path, scan_id, records)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="nothing interesting here")

    trace_dir = tmp_path / "traces"
    report = graph.run_scan(
        _params(scan_id=scan_id),
        agent_builder=lambda vc: _sqli_agent(handler),
        flows_root=str(tmp_path),
        trace_dir=str(trace_dir),
    )
    assert report["agent_trace_ref"].endswith(f"{scan_id}.json")

    trace = json.loads((trace_dir / f"{scan_id}.json").read_text())
    [agent_entry] = trace["agent_run_results"]
    transcript = agent_entry["transcript"]
    assert transcript, "the real ExploitAgent.run() phase-2 loop must have produced a non-empty transcript"

    assistant_messages = [m for m in transcript if m["role"] == "assistant"]
    assert assistant_messages, "expected at least one assistant turn in the transcript"
    finish_calls = [
        tc for m in assistant_messages for tc in m.get("tool_calls", []) if tc["function"]["name"] == "finish"
    ]
    assert finish_calls, "FakeLlmClient was scripted to call finish() -- the transcript must record that call"

    tool_messages = [m for m in transcript if m["role"] == "tool"]
    assert tool_messages, "expected at least one tool-role result message in the transcript"
