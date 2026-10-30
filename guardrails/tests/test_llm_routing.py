"""Tests for guardrails/llm_routing.py.

Run: python3 -m pytest guardrails/tests/test_llm_routing.py -v
"""
from __future__ import annotations

import json
import pathlib

import pytest
from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError
from referencing import Registry, Resource

from guardrails import llm_routing as R

API_DIR = pathlib.Path(__file__).resolve().parents[2] / "api"
_evidence_schema = json.loads((API_DIR / "evidence_report.schema.json").read_text())
_evidence_resource = Resource.from_contents(_evidence_schema)
_EVIDENCE_FILE_URI = (API_DIR / "evidence_report.schema.json").as_uri()
_registry = Registry().with_resources(
    [(_evidence_schema["$id"], _evidence_resource), (_EVIDENCE_FILE_URI, _evidence_resource)]
)
_llmrun_validator = Draft202012Validator(
    {"$ref": f"{_EVIDENCE_FILE_URI}#/$defs/LlmRun"},
    registry=_registry,
    format_checker=Draft202012Validator.FORMAT_CHECKER,
)

POLICY_DISABLED = {"enabled": False}
POLICY_PLANNING_ONLY = {
    "enabled": True,
    "provider": "openai",
    "scope": "planning_only",
    "raw_content_tradeoff_acknowledged": False,
}
POLICY_RAW_CONTENT_OK = {
    "enabled": True,
    "provider": "openai",
    "scope": "planning_and_raw_content",
    "raw_content_tradeoff_acknowledged": True,
}


# --- Sec5.1: local-only, always, with no policy configured --------------
def test_default_with_no_policy_configured_is_local_for_local_request():
    decision = R.route_content({"provider": "local"}, "planning", policy_cloud_opt_in=None)
    assert decision.provider_used == "local"


def test_no_policy_configured_rejects_a_request_wanting_cloud():
    """An ABSENT policy means 'cloud not enabled at all' (Sec5.1's
    fail-safe default) -- a request asking for a cloud provider anyway
    must be rejected, never silently honored and never silently
    downgraded without telling the caller."""
    with pytest.raises(R.RoutingPolicyViolation):
        R.route_content({"provider": "openai"}, "planning", policy_cloud_opt_in=None)


def test_raw_hostile_content_defaults_local_even_with_cloud_opt_in_for_planning():
    decision = R.route_content(
        {"provider": "openai", "scope": "planning_and_raw_content", "raw_content_tradeoff_acknowledged": True},
        "raw_hostile_content",
        policy_cloud_opt_in=POLICY_PLANNING_ONLY,  # policy only allows planning tier
        acknowledged_at="2026-10-31T00:00:00Z",
    )
    assert decision.provider_used == "local"
    assert decision.cloud_opt_in_scope == "planning_only"
    assert decision.acknowledged_at is None


# --- Sec5.2 tier 1: planning --------------------------------------------
def test_planning_tier_routes_to_cloud_when_policy_enabled():
    decision = R.route_content({"provider": "openai"}, "planning", policy_cloud_opt_in=POLICY_PLANNING_ONLY)
    assert decision.provider_used == "openai"


def test_planning_tier_does_not_require_scope_or_ack():
    policy = {"enabled": True, "provider": "openai"}
    decision = R.route_content({"provider": "openai"}, "planning", policy_cloud_opt_in=policy)
    assert decision.provider_used == "openai"


# --- Sec5.2 tier 2: raw hostile content needs ALL five switches ----------
#
# Given policy.enabled=True (so "is cloud allowed at all" is satisfied --
# a policy.enabled=False case is a hard reject, tested separately below,
# not a graceful local fallback), each of the remaining four switches
# (policy.scope, policy.raw_content_tradeoff_acknowledged, request.scope,
# request.raw_content_tradeoff_acknowledged) is varied one at a time off
# of an otherwise-fully-satisfied baseline, to prove each is
# independently necessary.
@pytest.mark.parametrize(
    "policy,request_scope,request_ack",
    [
        (POLICY_PLANNING_ONLY, "planning_and_raw_content", True),  # policy scope too low
        ({**POLICY_RAW_CONTENT_OK, "raw_content_tradeoff_acknowledged": False}, "planning_and_raw_content", True),  # policy not acked
        (POLICY_RAW_CONTENT_OK, "planning_only", True),  # request scope too low
        (POLICY_RAW_CONTENT_OK, "planning_and_raw_content", False),  # request not acked
    ],
)
def test_raw_content_falls_back_to_local_unless_all_four_remaining_switches_true(policy, request_scope, request_ack):
    llm_config = {
        "provider": "openai",
        "scope": request_scope,
        "raw_content_tradeoff_acknowledged": request_ack,
    }
    decision = R.route_content(
        llm_config, "raw_hostile_content", policy_cloud_opt_in=policy, acknowledged_at="2026-10-31T00:00:00Z"
    )
    assert decision.provider_used == "local"
    assert decision.acknowledged_at is None


def test_raw_content_with_policy_not_enabled_at_all_is_a_hard_reject_not_a_fallback():
    """Distinct from the four graceful-fallback cases above: when the
    policy has not enabled cloud AT ALL, wanting a non-local provider for
    ANY tier is rejected outright (RoutingPolicyViolation), matching
    test_no_policy_configured_rejects_a_request_wanting_cloud -- it is
    not treated as "one of the raw-content switches is off, fall back to
    local silently"."""
    llm_config = {"provider": "openai", "scope": "planning_and_raw_content", "raw_content_tradeoff_acknowledged": True}
    with pytest.raises(R.RoutingPolicyViolation):
        R.route_content(llm_config, "raw_hostile_content", policy_cloud_opt_in=POLICY_DISABLED, acknowledged_at="t")


def test_raw_content_routes_to_cloud_when_all_five_switches_true():
    llm_config = {
        "provider": "openai",
        "scope": "planning_and_raw_content",
        "raw_content_tradeoff_acknowledged": True,
    }
    decision = R.route_content(
        llm_config, "raw_hostile_content", policy_cloud_opt_in=POLICY_RAW_CONTENT_OK, acknowledged_at="2026-10-31T00:00:00Z"
    )
    assert decision.provider_used == "openai"
    assert decision.cloud_opt_in_scope == "planning_and_raw_content"
    assert decision.acknowledged_at == "2026-10-31T00:00:00Z"


def test_raw_content_to_cloud_requires_an_explicit_acknowledged_at_timestamp():
    llm_config = {
        "provider": "openai",
        "scope": "planning_and_raw_content",
        "raw_content_tradeoff_acknowledged": True,
    }
    with pytest.raises(ValueError):
        R.route_content(llm_config, "raw_hostile_content", policy_cloud_opt_in=POLICY_RAW_CONTENT_OK, acknowledged_at=None)


def test_acknowledged_at_is_taken_as_input_not_synthesized():
    """route_content must never invent its own timestamp -- the exact
    string passed in must be returned verbatim."""
    llm_config = {
        "provider": "openai",
        "scope": "planning_and_raw_content",
        "raw_content_tradeoff_acknowledged": True,
    }
    decision = R.route_content(
        llm_config, "raw_hostile_content", policy_cloud_opt_in=POLICY_RAW_CONTENT_OK, acknowledged_at="2020-01-01T00:00:00Z"
    )
    assert decision.acknowledged_at == "2020-01-01T00:00:00Z"


# --- provider mismatch against policy -----------------------------------
def test_request_provider_mismatching_policy_provider_is_rejected():
    with pytest.raises(R.RoutingPolicyViolation):
        R.route_content({"provider": "anthropic"}, "planning", policy_cloud_opt_in=POLICY_PLANNING_ONLY)


# --- malformed inputs -----------------------------------------------------
def test_unknown_content_tier_raises():
    with pytest.raises(ValueError):
        R.route_content({"provider": "local"}, "something_else")


def test_unknown_provider_raises():
    with pytest.raises(ValueError):
        R.route_content({"provider": "not-a-real-provider"}, "planning")


# --- to_llm_routing_used shape + schema validation ----------------------
def test_to_llm_routing_used_cloud_case_validates_against_llmrun_schema():
    llm_config = {
        "provider": "openai",
        "scope": "planning_and_raw_content",
        "raw_content_tradeoff_acknowledged": True,
    }
    decision = R.route_content(
        llm_config, "raw_hostile_content", policy_cloud_opt_in=POLICY_RAW_CONTENT_OK, acknowledged_at="2026-10-31T00:00:00Z"
    )
    used = R.to_llm_routing_used(decision)
    assert used == {
        "raw_content_provider": "openai",
        "cloud_opt_in_scope": "planning_and_raw_content",
        "acknowledged_at": "2026-10-31T00:00:00Z",
    }
    _llmrun_validator.validate({"provider": "openai", "model": "gpt-4.1", "llm_routing_used": used})


def test_to_llm_routing_used_local_fallback_omits_acknowledged_at_key():
    decision = R.route_content({"provider": "openai"}, "raw_hostile_content", policy_cloud_opt_in=POLICY_PLANNING_ONLY)
    used = R.to_llm_routing_used(decision)
    assert "acknowledged_at" not in used
    _llmrun_validator.validate({"provider": "local", "model": "qwen2.5:7b-instruct", "llm_routing_used": used})


def test_to_llm_routing_used_with_null_acknowledged_at_would_fail_schema():
    """Demonstrates WHY the key must be omitted, not set to null: the
    schema's acknowledged_at field is a string/date-time, so an explicit
    null is itself invalid -- confirming to_llm_routing_used's
    omit-don't-null-out behavior is load-bearing, not cosmetic."""
    bad = {"raw_content_provider": "local", "cloud_opt_in_scope": "planning_only", "acknowledged_at": None}
    with pytest.raises(ValidationError):
        _llmrun_validator.validate({"provider": "local", "model": "qwen2.5:7b-instruct", "llm_routing_used": bad})


def test_to_llm_routing_used_rejects_a_planning_tier_decision():
    decision = R.route_content({"provider": "local"}, "planning")
    with pytest.raises(ValueError):
        R.to_llm_routing_used(decision)
