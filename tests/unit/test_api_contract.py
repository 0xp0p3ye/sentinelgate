"""Contract tests for api/openapi.yaml and api/evidence_report.schema.json.

These validate the schema/spec files themselves against real tooling
(jsonschema), not a Pydantic model generated from them -- per
docs/api-contract.md Sec7, codegen drops the if/then/allOf invariants these
tests exist to protect. Originally written by the api-designer agent during
Phase 0; extended after the fail-open bug (a confirmed_exploitable finding
below the confidence threshold being allowed to pass) was found and fixed,
and again after reconciling with guardrails/POLICY.md's Sec6.1 R1-R9
outcome table (coverage proof, review_status, agent_type, human_review,
commit_sha/image_digest, the confidence_review_lower_bound, and the LLM
routing-tier audit fields).

Run: python3 -m pytest tests/unit/test_api_contract.py -v
"""

import json
import pathlib
import sys

import pytest
import yaml
from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

API_DIR = pathlib.Path(__file__).resolve().parents[2] / "api"

evidence_schema = json.loads((API_DIR / "evidence_report.schema.json").read_text())
dashboard_schema = json.loads((API_DIR / "dashboard_post.schema.json").read_text())
openapi_doc = yaml.safe_load((API_DIR / "openapi.yaml").read_text())

FORMAT_CHECKER = Draft202012Validator.FORMAT_CHECKER

evidence_resource = Resource.from_contents(evidence_schema)
dashboard_resource = Resource.from_contents(dashboard_schema)
openapi_resource = Resource.from_contents(openapi_doc, default_specification=DRAFT202012)

EVIDENCE_FILE_URI = (API_DIR / "evidence_report.schema.json").as_uri()
OPENAPI_FILE_URI = (API_DIR / "openapi.yaml").as_uri()

registry = Registry().with_resources(
    [
        (evidence_schema["$id"], evidence_resource),
        (EVIDENCE_FILE_URI, evidence_resource),
        (dashboard_schema["$id"], dashboard_resource),
        (OPENAPI_FILE_URI, openapi_resource),
    ]
)

evidence_validator = Draft202012Validator(evidence_schema, registry=registry, format_checker=FORMAT_CHECKER)
dashboard_validator = Draft202012Validator(dashboard_schema, registry=registry, format_checker=FORMAT_CHECKER)
scan_status_validator = Draft202012Validator(
    {"$ref": f"{OPENAPI_FILE_URI}#/components/schemas/ScanStatus"},
    registry=registry,
    format_checker=FORMAT_CHECKER,
)
scan_create_validator = Draft202012Validator(
    {"$ref": f"{OPENAPI_FILE_URI}#/components/schemas/ScanCreateRequest"},
    registry=registry,
    format_checker=FORMAT_CHECKER,
)


def test_check_schema_meta_validation():
    Draft202012Validator.check_schema(evidence_schema)
    Draft202012Validator.check_schema(dashboard_schema)


BASE = {
    "schema_version": "1.0.0",
    "target": {"name": "OWASP Juice Shop", "ref": "./targets/juice-shop.sentinelgate.yml"},
    "commit_sha": "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678",
    "started_at": "2026-10-30T10:00:00Z",
    "finished_at": "2026-10-30T10:12:00Z",
    "llm": {"provider": "local", "model": "qwen2.5:7b-instruct"},
    "budget_usage": {
        "steps_used": 18,
        "tokens_used": 42000,
        "wall_clock_seconds_used": 720,
        "spend_usd_used": 0,
    },
    "sandbox_isolation": {
        "level": "container",
        "mechanism": "docker (bridge network, default seccomp profile)",
        "targets": ["bkimminich/juice-shop:latest"],
    },
    "agent_trace_ref": "postgres://sentinelgate/langgraph_traces/11111111-1111-1111-1111-111111111111",
}


def not_exploitable_finding(id_="f1", vuln_class="sqli", confidence=0.9, agent_type="static", **overrides):
    finding = {
        "id": id_,
        "vuln_class": vuln_class,
        "verdict": "not_exploitable",
        "confidence": confidence,
        "summary": "No injectable parameters found on search endpoint.",
        "telemetry_evidence": [],
        "agent_type": agent_type,
        "review_status": "not_applicable",
        "coverage_ref": "s3://evidence/11111111/coverage-sqli.log",
    }
    finding.update(overrides)
    return finding


pass_report = {
    **BASE,
    "scan_id": "11111111-1111-1111-1111-111111111111",
    "vuln_classes_requested": ["sqli", "xss"],
    "confidence_threshold_applied": 0.7,
    "confidence_review_lower_bound_applied": 0.05,
    "findings": [
        not_exploitable_finding("f1", "sqli", confidence=0.9),
        {
            "id": "f2",
            "vuln_class": "xss",
            "verdict": "not_exploitable",
            "confidence": 0.85,
            "summary": "Reflected input is encoded; no script executed.",
            "telemetry_evidence": [
                {
                    "type": "dom_script_executed",
                    "timestamp": "2026-10-30T10:05:00Z",
                    "raw_data_ref": "s3://evidence/11111111/xss-attempt-1.png",
                    "description": "Attempted payload did not execute in headless browser.",
                }
            ],
            "agent_type": "static",
            "review_status": "not_applicable",
            "coverage_ref": "s3://evidence/11111111/coverage-xss.log",
        },
    ],
    "gate_verdict": "pass",
}

block_report = {
    **BASE,
    "scan_id": "22222222-2222-2222-2222-222222222222",
    "target": {"name": "DVWA", "ref": "./targets/dvwa.sentinelgate.yml"},
    "vuln_classes_requested": ["sqli"],
    "confidence_threshold_applied": 0.7,
    "confidence_review_lower_bound_applied": 0.05,
    "findings": [
        {
            "id": "f1",
            "vuln_class": "sqli",
            "verdict": "confirmed_exploitable",
            "confidence": 0.95,
            "summary": "Boolean-based blind SQLi on id parameter exfiltrated a planted canary row.",
            "affected_endpoint": "GET /vulnerabilities/sqli/?id=",
            "telemetry_evidence": [
                {
                    "type": "canary_exfiltrated",
                    "timestamp": "2026-10-30T10:06:00Z",
                    "raw_data_ref": "s3://evidence/22222222/canary.json",
                }
            ],
            "agent_type": "static",
            "review_status": "not_applicable",
        }
    ],
    "llm": {"provider": "openai", "model": "gpt-4.1"},
    "gate_verdict": "block",
}

inconclusive_report = {
    **BASE,
    "scan_id": "33333333-3333-3333-3333-333333333333",
    "vuln_classes_requested": ["sqli", "xss", "rce", "upload_traversal"],
    "confidence_threshold_applied": 0.7,
    "confidence_review_lower_bound_applied": 0.05,
    "findings": [
        {
            "id": f"f-{cls}",
            "vuln_class": cls,
            "verdict": "inconclusive",
            "confidence": 0.0,
            "summary": "Sandbox target container failed to become healthy before the budget was exhausted; not evaluated.",
            "telemetry_evidence": [],
            "agent_type": "static",
            "review_status": "not_applicable",
        }
        for cls in ["sqli", "xss", "rce", "upload_traversal"]
    ],
    "inconclusive_reason": "sandbox_failure",
    "gate_verdict": "inconclusive",
}

# R2: sub-threshold confirmed_exploitable -- BLOCK now, reviewable.
reviewable_block_report = {
    **BASE,
    "scan_id": "44444444-4444-4444-4444-444444444444",
    "target": {"name": "DVWA", "ref": "./targets/dvwa.sentinelgate.yml"},
    "vuln_classes_requested": ["sqli"],
    "confidence_threshold_applied": 0.7,
    "confidence_review_lower_bound_applied": 0.05,
    "findings": [
        {
            "id": "f1",
            "vuln_class": "sqli",
            "verdict": "confirmed_exploitable",
            "confidence": 0.3,  # lower_bound <= 0.3 < upper_bound -> R2
            "summary": "Possible blind SQLi; canary signal present but weak.",
            "telemetry_evidence": [
                {
                    "type": "canary_exfiltrated",
                    "timestamp": "2026-10-30T10:06:00Z",
                    "raw_data_ref": "s3://evidence/44444444/canary.json",
                }
            ],
            "agent_type": "static",
            "review_status": "reviewable",
        }
    ],
    "gate_verdict": "block",
}

# R5: dynamic agent clean result -- mandatory review, held INCONCLUSIVE even at full confidence.
dynamic_clean_report = {
    **BASE,
    "scan_id": "55555555-5555-5555-5555-555555555555",
    "vuln_classes_requested": ["rce"],
    "confidence_threshold_applied": 0.7,
    "confidence_review_lower_bound_applied": 0.05,
    "findings": [
        {
            "id": "f1",
            "vuln_class": "rce",
            "verdict": "not_exploitable",
            "confidence": 0.95,
            "summary": "New-CVE dynamic agent found no exploitable path.",
            "telemetry_evidence": [],
            "agent_type": "dynamic",
            "review_status": "reviewable",
            "coverage_ref": "s3://evidence/55555555/coverage-rce.log",
            "source_cve": "CVE-2026-99999",
            "ingestion_timestamp": "2026-10-30T09:50:00Z",
        }
    ],
    "inconclusive_reason": "awaiting_human_review",
    "gate_verdict": "inconclusive",
}

# R8: non-confirmed finding, coverage never proven -- terminal INCONCLUSIVE, never reviewable.
coverage_not_proven_report = {
    **BASE,
    "scan_id": "66666666-6666-6666-6666-666666666666",
    "vuln_classes_requested": ["xss"],
    "confidence_threshold_applied": 0.7,
    "confidence_review_lower_bound_applied": 0.05,
    "findings": [
        {
            "id": "f1",
            "vuln_class": "xss",
            "verdict": "inconclusive",
            "confidence": 0.0,
            "summary": "Agent completed its steps but mitmproxy coverage log shows the baseline payload set was never sent.",
            "telemetry_evidence": [],
            "agent_type": "static",
            "review_status": "not_applicable",
        }
    ],
    "inconclusive_reason": "coverage_not_proven",
    "gate_verdict": "inconclusive",
}


@pytest.mark.parametrize(
    "report",
    [
        pass_report,
        block_report,
        inconclusive_report,
        reviewable_block_report,
        dynamic_clean_report,
        coverage_not_proven_report,
    ],
    ids=["pass", "block", "inconclusive", "R2_reviewable_block", "R5_dynamic_clean", "R8_coverage_not_proven"],
)
def test_positive_reports_are_valid(report):
    evidence_validator.validate(report)


def assert_invalid(report, validator=evidence_validator):
    with pytest.raises(ValidationError):
        validator.validate(report)


def test_confirmed_exploitable_requires_telemetry_evidence():
    bad = json.loads(json.dumps(block_report))
    bad["findings"][0]["telemetry_evidence"] = []
    assert_invalid(bad)


def test_requested_class_missing_from_findings_is_rejected():
    bad = json.loads(json.dumps(pass_report))
    bad["vuln_classes_requested"] = ["sqli", "xss", "rce"]
    assert_invalid(bad)


def test_block_requires_a_confirmed_exploitable_finding():
    bad = json.loads(json.dumps(pass_report))
    bad["gate_verdict"] = "block"
    assert_invalid(bad)


def test_inconclusive_requires_inconclusive_reason():
    bad = json.loads(json.dumps(inconclusive_report))
    del bad["inconclusive_reason"]
    assert_invalid(bad)


def test_sandbox_isolation_level_kernel_is_rejected():
    # There is no kernel-level isolation in this prototype (no gVisor/
    # Firecracker/eBPF) -- 'kernel' must not be a valid enum value at all.
    bad = json.loads(json.dumps(pass_report))
    bad["sandbox_isolation"]["level"] = "kernel"
    assert_invalid(bad)


def test_pass_dominated_by_inconclusive_finding():
    bad = json.loads(json.dumps(pass_report))
    bad["findings"][0]["verdict"] = "inconclusive"
    assert_invalid(bad)


def test_pass_dominated_by_inconclusive_reason():
    bad = json.loads(json.dumps(pass_report))
    bad["inconclusive_reason"] = "timeout"
    assert_invalid(bad)


def test_format_assertion_is_active_for_date_time():
    bad = json.loads(json.dumps(pass_report))
    bad["started_at"] = "yesterday"
    assert_invalid(bad)


def test_pass_dominated_by_confirmed_exploitable_regardless_of_confidence():
    """Regression test for the fail-open bug found and fixed on 2026-10-31 (round 1).

    The first draft of this contract re-checked confidence_threshold_applied
    at gate_verdict derivation time, which let a confirmed, telemetry-backed
    exploit ship (gate_verdict=pass) if its confidence landed under the
    threshold -- directly contradicting the project's own acceptance rule
    ("never pass a provably-exploitable build, zero false-negatives"). The
    fix moved the threshold check to Verifier finding-construction time: a
    confirmed_exploitable finding now always blocks, with no confidence
    escape hatch at this layer. See docs/api-contract.md Sec3, "Where
    confidence actually applies".
    """
    bad = json.loads(json.dumps(block_report))
    bad["findings"][0]["confidence"] = 0.4  # below confidence_threshold_applied=0.7
    bad["gate_verdict"] = "pass"  # the exact fail-open shape
    assert_invalid(bad)

    # Same low-confidence confirmed_exploitable finding, correct verdict: still blocks.
    good = json.loads(json.dumps(bad))
    good["gate_verdict"] = "block"
    evidence_validator.validate(good)


def test_not_exploitable_requires_coverage_ref():
    """Regression test for the fail-open bug found and fixed on 2026-10-31 (round 2).

    A not_exploitable finding with zero telemetry and no proof the baseline
    payload set was ever sent used to satisfy gate_verdict=pass exactly as
    easily as a well-evidenced one -- a hijacked or silently-failing agent's
    "nothing found" could pass with no proof it ever looked
    (guardrails/POLICY.md Sec0/Sec2.5/Sec4.3(a), R8 in Sec6.1's table). Fix:
    verdict=not_exploitable now requires coverage_ref; a non-confirmed
    finding lacking it must instead be verdict=inconclusive with
    inconclusive_reason=coverage_not_proven (R8), never not_exploitable.
    """
    bad = json.loads(json.dumps(pass_report))
    del bad["findings"][0]["coverage_ref"]
    assert_invalid(bad)


def test_pass_dominated_by_reviewable_finding():
    """A reviewable finding (R2/R5/R6) never resolves a scan to pass -- its
    automatic outcome is always BLOCK or INCONCLUSIVE already (guardrails/
    POLICY.md Sec6.1); review_status=reviewable is metadata on top of that,
    never a route around it."""
    bad = json.loads(json.dumps(pass_report))
    bad["findings"][0]["review_status"] = "reviewable"
    assert_invalid(bad)


def test_dynamic_agent_not_exploitable_must_be_reviewable():
    """R5: a dynamic agent's clean result is reviewable, unconditionally,
    regardless of confidence (guardrails/POLICY.md Sec6.4) -- review_status
    may not be not_applicable when agent_type=dynamic and verdict=not_exploitable."""
    bad = json.loads(json.dumps(dynamic_clean_report))
    bad["findings"][0]["review_status"] = "not_applicable"
    assert_invalid(bad)


def test_human_review_confirm_not_exploitable_requires_reason():
    good = json.loads(json.dumps(reviewable_block_report))
    good["findings"][0]["human_review"] = {
        "reviewer_identity": "alice@acme-corp.example",
        "decision": "confirm_exploitable",
        "recorded_at": "2026-10-31T09:00:00Z",
    }
    evidence_validator.validate(good)  # confirm_exploitable needs no reason

    bad = json.loads(json.dumps(good))
    bad["findings"][0]["human_review"]["decision"] = "confirm_not_exploitable"
    assert_invalid(bad)  # missing reason

    good2 = json.loads(json.dumps(bad))
    good2["findings"][0]["human_review"]["reason"] = "Reviewed canary log; signal was a false positive from test fixture noise."
    evidence_validator.validate(good2)


def test_report_requires_commit_sha_or_image_digest():
    bad = json.loads(json.dumps(pass_report))
    del bad["commit_sha"]
    assert_invalid(bad)  # neither commit_sha nor image_digest present

    good = json.loads(json.dumps(bad))
    good["image_digest"] = "sha256:" + "a" * 64
    evidence_validator.validate(good)


def test_dashboard_post_wraps_evidence_report_via_cross_file_ref():
    payload = {
        "routing": {
            "repository": "acme-corp/webapp",
            "pipeline_run_id": "gha-run-123456",
            "commit_sha": "deadbeefcafef00d",
        },
        "report": block_report,
    }
    dashboard_validator.validate(payload)


def test_dashboard_post_rejects_an_invalid_nested_report():
    bad_report = json.loads(json.dumps(block_report))
    bad_report["findings"][0]["telemetry_evidence"] = []
    payload = {
        "routing": {"repository": "acme-corp/webapp", "pipeline_run_id": "gha-run-123456"},
        "report": bad_report,
    }
    assert_invalid(payload, validator=dashboard_validator)


queued_status = {
    "scan_id": "11111111-1111-1111-1111-111111111111",
    "status": "queued",
    "gate_verdict": None,
    "target": {"ref": "./targets/juice-shop.sentinelgate.yml"},
    "vuln_classes": ["sqli", "xss"],
    "error": None,
    "created_at": "2026-10-30T10:00:00Z",
    "started_at": None,
    "finished_at": None,
    "evidence_url": None,
}

completed_status_good = {
    **queued_status,
    "status": "completed",
    "gate_verdict": "pass",
    "started_at": "2026-10-30T10:00:05Z",
    "finished_at": "2026-10-30T10:12:00Z",
    "evidence_url": "/scans/11111111-1111-1111-1111-111111111111/evidence",
}


def test_scan_status_queued_is_valid():
    scan_status_validator.validate(queued_status)


def test_scan_status_completed_is_valid():
    scan_status_validator.validate(completed_status_good)


def test_scan_status_completed_requires_gate_verdict():
    bad = {**completed_status_good, "gate_verdict": None}
    assert_invalid(bad, validator=scan_status_validator)


def test_scan_status_completed_requires_evidence_url():
    bad = {**completed_status_good, "evidence_url": None}
    assert_invalid(bad, validator=scan_status_validator)


def test_scan_status_failed_must_carry_inconclusive_verdict():
    bad = {**completed_status_good, "status": "failed", "gate_verdict": "pass"}
    assert_invalid(bad, validator=scan_status_validator)


def test_scan_create_local_default_needs_no_llm_block():
    scan_create_validator.validate({"target": {"ref": "./targets/juice-shop.sentinelgate.yml"}})


def test_scan_create_explicit_local_needs_no_api_key_env():
    scan_create_validator.validate(
        {"target": {"ref": "./targets/juice-shop.sentinelgate.yml"}, "llm": {"provider": "local"}}
    )


def test_scan_create_byok_cloud_provider_requires_api_key_env():
    scan_create_validator.validate(
        {
            "target": {"ref": "./targets/dvwa.sentinelgate.yml"},
            "llm": {"provider": "openai", "api_key_env": "SENTINELGATE_OPENAI_API_KEY"},
        }
    )
    assert_invalid(
        {"target": {"ref": "./targets/dvwa.sentinelgate.yml"}, "llm": {"provider": "openai"}},
        validator=scan_create_validator,
    )


def test_scan_create_rejects_a_raw_key_pasted_instead_of_an_env_var_name():
    assert_invalid(
        {
            "target": {"ref": "./targets/dvwa.sentinelgate.yml"},
            "llm": {"provider": "openai", "api_key_env": "sk-proj-abc123"},
        },
        validator=scan_create_validator,
    )


def test_scan_create_raw_content_tier_requires_acknowledgment():
    assert_invalid(
        {
            "target": {"ref": "./targets/dvwa.sentinelgate.yml"},
            "llm": {
                "provider": "openai",
                "api_key_env": "SENTINELGATE_OPENAI_API_KEY",
                "scope": "planning_and_raw_content",
            },
        },
        validator=scan_create_validator,
    )
    scan_create_validator.validate(
        {
            "target": {"ref": "./targets/dvwa.sentinelgate.yml"},
            "llm": {
                "provider": "openai",
                "api_key_env": "SENTINELGATE_OPENAI_API_KEY",
                "scope": "planning_and_raw_content",
                "raw_content_tradeoff_acknowledged": True,
                "raw_content_tradeoff_acknowledged_at": "2026-10-31T00:00:00Z",
            },
        }
    )


def test_scan_create_raw_content_ack_requires_a_companion_timestamp():
    """raw_content_tradeoff_acknowledged=true has no companion timestamp field in the request
    on its own (api/openapi.yaml LlmConfig) -- the new, required-together rule this task closes,
    mirroring the existing scope->raw_content_tradeoff_acknowledged allOf pattern one link
    further down the same chain. Deliberately exercised with scope OMITTED (defaults to
    planning_only) to prove this rule fires on raw_content_tradeoff_acknowledged alone, not only
    when scope=planning_and_raw_content also holds -- the two allOf conditionals are independent.
    """
    assert_invalid(
        {
            "target": {"ref": "./targets/dvwa.sentinelgate.yml"},
            "llm": {
                "provider": "openai",
                "api_key_env": "SENTINELGATE_OPENAI_API_KEY",
                "raw_content_tradeoff_acknowledged": True,
            },
        },
        validator=scan_create_validator,
    )
    scan_create_validator.validate(
        {
            "target": {"ref": "./targets/dvwa.sentinelgate.yml"},
            "llm": {
                "provider": "openai",
                "api_key_env": "SENTINELGATE_OPENAI_API_KEY",
                "raw_content_tradeoff_acknowledged": True,
                "raw_content_tradeoff_acknowledged_at": "2026-10-31T00:00:00Z",
            },
        }
    )


def test_scan_create_raw_content_ack_timestamp_must_be_a_real_date_time():
    """Format assertion (docs/api-contract.md Sec7's "enable format assertion explicitly") is
    active on this validator chain too, not just on the evidence-report side -- a malformed
    raw_content_tradeoff_acknowledged_at must fail, not silently pass through as an opaque
    string.
    """
    assert_invalid(
        {
            "target": {"ref": "./targets/dvwa.sentinelgate.yml"},
            "llm": {
                "provider": "openai",
                "api_key_env": "SENTINELGATE_OPENAI_API_KEY",
                "raw_content_tradeoff_acknowledged": True,
                "raw_content_tradeoff_acknowledged_at": "yesterday",
            },
        },
        validator=scan_create_validator,
    )


def test_llm_routing_used_raw_content_scope_requires_acknowledged_at():
    """The report-side mirror of the above: api/evidence_report.schema.json's LlmRun.
    llm_routing_used.acknowledged_at was previously documented ("wants the timestamp the flag
    was actually set") but never schema-enforced -- a report could claim
    cloud_opt_in_scope=planning_and_raw_content with no acknowledged_at at all and still
    validate. Now required whenever cloud_opt_in_scope=planning_and_raw_content, exactly like
    LlmConfig's own raw_content_tradeoff_acknowledged->raw_content_tradeoff_acknowledged_at rule
    above (same chain, report side).
    """
    good = json.loads(json.dumps(block_report))
    good["llm"] = {
        "provider": "openai",
        "model": "gpt-4.1",
        "llm_routing_used": {
            "raw_content_provider": "openai",
            "cloud_opt_in_scope": "planning_and_raw_content",
            "acknowledged_at": "2026-10-30T09:55:00Z",
        },
    }
    evidence_validator.validate(good)

    bad = json.loads(json.dumps(good))
    del bad["llm"]["llm_routing_used"]["acknowledged_at"]
    assert_invalid(bad)

    # planning_only never needed an acknowledgment in the first place -- still valid without one.
    local_only = json.loads(json.dumps(pass_report))
    local_only["llm"] = {
        "provider": "local",
        "model": "qwen2.5:7b-instruct",
        "llm_routing_used": {"raw_content_provider": "local", "cloud_opt_in_scope": "planning_only"},
    }
    evidence_validator.validate(local_only)


def test_scan_create_confidence_threshold_floor_is_0_7():
    assert_invalid(
        {"target": {"ref": "./targets/juice-shop.sentinelgate.yml"}, "confidence_threshold": 0.5},
        validator=scan_create_validator,
    )
    scan_create_validator.validate(
        {"target": {"ref": "./targets/juice-shop.sentinelgate.yml"}, "confidence_threshold": 0.85}
    )


def test_scan_create_budget_rejects_above_image_ceiling():
    assert_invalid(
        {"target": {"ref": "./targets/juice-shop.sentinelgate.yml"}, "budget": {"max_steps": 500}},
        validator=scan_create_validator,
    )
    scan_create_validator.validate(
        {"target": {"ref": "./targets/juice-shop.sentinelgate.yml"}, "budget": {"max_steps": 100}}
    )


def test_scan_create_accepts_commit_sha_and_image_digest():
    scan_create_validator.validate(
        {
            "target": {"ref": "./targets/juice-shop.sentinelgate.yml"},
            "commit_sha": "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678",
        }
    )
    scan_create_validator.validate(
        {
            "target": {"ref": "./targets/juice-shop.sentinelgate.yml"},
            "image_digest": "sha256:" + "b" * 64,
        }
    )


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
