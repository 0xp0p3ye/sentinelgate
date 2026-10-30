#!/usr/bin/env python3
"""tests/_cli_harness.py -- test-only process entry point for tests/test_cli.py.

NOT production code, NOT imported by cli.py or api/main.py, and adds NO backdoor/override flag
to either of them -- this script is the thing tests/test_cli.py launches via
``subprocess.run([sys.executable, "tests/_cli_harness.py", <mode>, <cli.py argv...>])`` to get a
REAL, separate-process exit code out of the REAL, unmodified ``cli.main()`` while still
controlling what the (real, unmodified) ``api.main.app``'s already-documented
``app.state.run_scan_fn`` dependency-injection seam resolves to, for exactly this one process.
Mirrors the api/tests/test_main.py fixtures.

Usage: python3 tests/_cli_harness.py <pass|block|inconclusive|invalid> <cli.py argv...>
"""
from __future__ import annotations

import sys
import uuid
from datetime import datetime, timezone

MODE = sys.argv[1]
CLI_ARGV = sys.argv[2:]

from api.main import app as api_app  # noqa: E402
from orchestrator import report_builder  # noqa: E402


def _fake_run_scan(params, *, agent_builder, flows_root=None, **kwargs):
    if MODE == "invalid":
        return {"this_is": "not a valid evidence report"}

    verdict_for_mode = {
        "pass": "not_exploitable", "block": "confirmed_exploitable", "inconclusive": "inconclusive",
    }[MODE]
    findings = []
    for vuln_class in params.vuln_classes:
        finding = {
            "id": str(uuid.uuid4()),
            "vuln_class": vuln_class,
            "verdict": verdict_for_mode,
            "confidence": 0.9 if verdict_for_mode != "inconclusive" else 0.0,
            "summary": f"harness fixture: {verdict_for_mode}",
            "telemetry_evidence": (
                [{"type": "http_response", "timestamp": "2026-10-31T00:00:00Z", "raw_data_ref": "x.jsonl"}]
                if verdict_for_mode == "confirmed_exploitable" else []
            ),
            "agent_type": "static",
            "review_status": "not_applicable",
        }
        if verdict_for_mode == "not_exploitable":
            finding["coverage_ref"] = f"x.jsonl?vuln_class={vuln_class}"
        findings.append(finding)

    return report_builder.build_evidence_report(
        scan_id=params.scan_id, target_name=params.target_name, target_ref=params.target_ref,
        commit_sha=params.commit_sha, image_digest=params.image_digest,
        started_at=params.started_at, finished_at=datetime.now(timezone.utc),
        vuln_classes_requested=params.vuln_classes,
        confidence_threshold_applied=params.confidence_threshold,
        confidence_review_lower_bound_applied=params.confidence_review_lower_bound,
        findings=findings, llm_config=params.llm_config, policy_cloud_opt_in=params.policy_cloud_opt_in,
        acknowledged_at=params.acknowledged_at,
        budget_usage={"steps_used": 1, "tokens_used": 1, "wall_clock_seconds_used": 0.1, "spend_usd_used": 0.0},
        isolation_level=params.isolation_level, sandbox_targets=params.sandbox_targets,
        agent_trace_ref="agent_traces/harness.json",
        gate_verdict=MODE, inconclusive_reason=("internal_error" if MODE == "inconclusive" else None),
    )


api_app.state.run_scan_fn = _fake_run_scan

import cli  # noqa: E402

if __name__ == "__main__":
    sys.exit(cli.main(CLI_ARGV))
