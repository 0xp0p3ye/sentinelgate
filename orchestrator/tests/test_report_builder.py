"""orchestrator/tests/test_report_builder.py

Run: python3 -m pytest orchestrator/tests/test_report_builder.py -v
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

import pytest

from orchestrator import report_builder


def _base_kwargs(**overrides):
    kwargs = dict(
        scan_id=str(uuid.uuid4()),
        target_name="OWASP Juice Shop",
        target_ref="./sandbox/juice-shop/docker-compose.fragment.yml",
        commit_sha="a" * 40,
        image_digest=None,
        started_at=datetime(2026, 10, 31, 10, 0, 0, tzinfo=timezone.utc),
        finished_at=datetime(2026, 10, 31, 10, 5, 0, tzinfo=timezone.utc),
        vuln_classes_requested=["sqli"],
        confidence_threshold_applied=0.7,
        confidence_review_lower_bound_applied=0.05,
        findings=[
            {
                "id": str(uuid.uuid4()),
                "vuln_class": "sqli",
                "verdict": "not_exploitable",
                "confidence": 0.9,
                "summary": "clean",
                "telemetry_evidence": [],
                "agent_type": "static",
                "review_status": "not_applicable",
                "coverage_ref": "somefile.jsonl?vuln_class=sqli",
            }
        ],
        llm_config={"provider": "local"},
        policy_cloud_opt_in=None,
        acknowledged_at=None,
        budget_usage={"steps_used": 4, "tokens_used": 120, "wall_clock_seconds_used": 300.0, "spend_usd_used": 0.0},
        isolation_level="container",
        sandbox_targets=["bkimminich/juice-shop:v20.3.0"],
        agent_trace_ref="agent_traces/x.json",
        gate_verdict="pass",
        inconclusive_reason=None,
    )
    kwargs.update(overrides)
    return kwargs


def test_build_evidence_report_produces_a_schema_valid_report():
    report = report_builder.build_evidence_report(**_base_kwargs())
    assert report_builder.validate_evidence_report(report) == []
    assert report["schema_version"] == "1.0.0"
    assert report["llm"]["provider"] == "local"
    assert report["llm"]["model"] == "qwen2.5:7b-instruct"
    # llm_routing_used is an audit record of the raw-content-tier routing decision -- always
    # populated (even for a local-only run, where it simply confirms "stayed local"), per
    # guardrails.llm_routing.to_llm_routing_used's own, unconditional-for-this-tier shape.
    assert report["llm"]["llm_routing_used"] == {"raw_content_provider": "local", "cloud_opt_in_scope": "planning_only"}
    assert report["sandbox_isolation"]["mechanism"] == report_builder.CONTAINER_MECHANISM


def test_build_evidence_report_raises_reportbuilderror_when_commit_and_digest_both_missing():
    with pytest.raises(report_builder.ReportBuildError) as excinfo:
        report_builder.build_evidence_report(**_base_kwargs(commit_sha=None, image_digest=None))
    assert excinfo.value.problems  # the schema's allOf requires at least one -- some problem must be reported


def test_build_evidence_report_raises_when_gate_verdict_pass_but_a_finding_is_inconclusive():
    bad_finding = {
        "id": str(uuid.uuid4()), "vuln_class": "sqli", "verdict": "inconclusive", "confidence": 0.0,
        "summary": "oops", "telemetry_evidence": [], "agent_type": "static", "review_status": "not_applicable",
    }
    with pytest.raises(report_builder.ReportBuildError):
        report_builder.build_evidence_report(**_base_kwargs(findings=[bad_finding], gate_verdict="pass"))


def test_build_evidence_report_requires_inconclusive_reason_when_gate_verdict_inconclusive():
    with pytest.raises(report_builder.ReportBuildError) as excinfo:
        report_builder.build_evidence_report(
            **_base_kwargs(
                gate_verdict="inconclusive",
                inconclusive_reason=None,
                findings=[
                    {
                        "id": str(uuid.uuid4()), "vuln_class": "sqli", "verdict": "inconclusive",
                        "confidence": 0.0, "summary": "x", "telemetry_evidence": [], "agent_type": "static",
                        "review_status": "not_applicable",
                    }
                ],
            )
        )
    assert any("inconclusive_reason" in p for p in excinfo.value.problems)


def test_build_evidence_report_includes_vuln_class_coverage_requirement():
    """vuln_classes_requested containing e.g. 'xss' but findings not covering it must fail --
    this is the schema's own per-class structural requirement, proven here against the real
    schema file, not asserted by reading its description.
    """
    with pytest.raises(report_builder.ReportBuildError):
        report_builder.build_evidence_report(**_base_kwargs(vuln_classes_requested=["sqli", "xss"]))


def test_resolve_llm_run_info_local_default():
    provider, model, routing_used = report_builder.resolve_llm_run_info({"provider": "local"}, None, None)
    assert provider == "local"
    assert model == "qwen2.5:7b-instruct"
    assert routing_used == {"raw_content_provider": "local", "cloud_opt_in_scope": "planning_only"}


def test_resolve_llm_run_info_respects_explicit_model_override():
    provider, model, _ = report_builder.resolve_llm_run_info({"provider": "local", "model": "custom:tag"}, None, None)
    assert provider == "local"
    assert model == "custom:tag"


def test_resolve_llm_run_info_cloud_requested_but_policy_disabled_falls_back_to_local():
    """Self-contained: passes a literal disabled policy dict directly, independent of whatever
    guardrails/default_config.json's own llm_routing.cloud_opt_in.enabled currently is (it is
    now true by default -- see api/tests/test_main.py's own routing tests for the real-default-
    config case). openai/anthropic always resolve to 'local' for raw content whenever the
    POLICY PASSED HERE has cloud disabled, regardless of what the request asks (guardrails.
    llm_routing.route_content's own documented fail-safe default).
    """
    provider, model, _ = report_builder.resolve_llm_run_info(
        {"provider": "openai", "model": "gpt-4.1"}, {"enabled": False}, None
    )
    assert provider == "local"
    assert model == "qwen2.5:7b-instruct"


def test_persist_agent_trace_writes_a_real_file_and_returns_a_relative_uri_reference(tmp_path):
    scan_id = str(uuid.uuid4())
    ref = report_builder.persist_agent_trace(scan_id, {"hello": "world"}, trace_dir=str(tmp_path / "traces"))
    assert ref == f"{tmp_path / 'traces'}/{scan_id}.json".replace(str(tmp_path) + "/", "", 1) or ref.endswith(f"{scan_id}.json")
    written = tmp_path / "traces" / f"{scan_id}.json"
    assert written.is_file()
    assert json.loads(written.read_text()) == {"hello": "world"}


def test_persist_agent_trace_degrades_gracefully_when_directory_cannot_be_created(tmp_path):
    """A trace_dir path that collides with an existing FILE (not a directory) cannot be
    mkdir'd -- this must log and return the reference anyway, never raise (telemetry/trace
    persistence is a convenience, never a hard dependency for the scan itself)."""
    blocking_file = tmp_path / "blocked"
    blocking_file.write_text("not a directory")
    ref = report_builder.persist_agent_trace("scan-x", {"a": 1}, trace_dir=str(blocking_file / "traces"))
    assert ref.endswith("scan-x.json")
