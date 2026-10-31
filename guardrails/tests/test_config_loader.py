"""Tests for guardrails/config_loader.py.

Run: python3 -m pytest guardrails/tests/test_config_loader.py -v
"""
from __future__ import annotations

import copy
import json
import pathlib

import pytest

from guardrails import config_loader

GUARDRAILS_DIR = pathlib.Path(__file__).resolve().parents[1]


def _default_instance() -> dict:
    return json.loads((GUARDRAILS_DIR / "default_config.json").read_text())


# --- schema meta-validation --------------------------------------------
def test_schema_itself_is_a_valid_draft_2020_12_schema():
    config_loader.load_schema()  # raises on meta-schema failure


def test_image_ceiling_reads_straight_from_the_schema_file():
    assert config_loader.image_ceiling(
        "properties", "budgets", "properties", "max_steps_per_agent", "maximum"
    ) == 50
    assert config_loader.image_ceiling(
        "properties", "hitl", "properties", "confidence_review_upper_bound", "minimum"
    ) == 0.7


# --- positive: default_config.json ----------------------------------
def test_default_config_file_validates_and_loads():
    resolved = config_loader.load_config()
    assert resolved["mode"] == "gate"
    assert resolved["budgets"]["max_steps_per_agent"] == 15
    assert resolved["hitl"]["confidence_review_upper_bound"] == 0.7


def test_default_config_matches_every_documented_default():
    resolved = config_loader.load_config()
    assert resolved["budgets"] == {
        "max_steps_per_agent": 15,
        "max_steps_per_scan": 80,
        "max_retries_per_step": 2,
        "max_tokens_per_agent": 40000,
        "max_tokens_per_scan": 220000,
        "max_wallclock_seconds_per_agent": 900,
        "max_wallclock_seconds_per_scan": 2400,
        "max_spend_usd_per_scan": 1.00,
        "on_breach": "inconclusive",
    }
    assert resolved["fail_safe"] == {"enabled": True, "unresolved_verdict_action": "block"}
    assert resolved["hitl"] == {
        "enabled": True,
        "confidence_review_lower_bound": 0.05,
        "confidence_review_upper_bound": 0.7,
        "stale_after_seconds": 86400,
        "mandatory_for_dynamic_agent_pass": True,
    }
    assert resolved["prompt_injection_defense"] == {
        "max_observation_chars": 8000,
        "ml_classifier_enabled": False,
    }
    assert resolved["llm_routing"]["default_provider"] == "local"
    # cloud_opt_in.enabled is a deliberate non-default here (owner choice, not a schema
    # default) -- a GitHub-hosted runner has no local Ollama to fall back to, so the real
    # default_config.json opts in to planning_and_raw_content cloud routing out of the box.
    # Every value below is pinned exactly, not just enabled -- a schema `default` keyword is
    # annotation-only (POLICY.md Sec8) and does not substitute itself, so this is the one place
    # that proves the file itself, not just the schema, actually carries these values.
    assert resolved["llm_routing"]["cloud_opt_in"] == {
        "enabled": True,
        "provider": "openai",
        # RESOLVED 2026-10-31: this names agents/llm_pool.py's SHARED_POOL_SENTINEL_ENV_VAR, not
        # a real env var -- see that module's docstring and agents/base.py's
        # _default_llm_client_factory. The policy's api_key_env value isn't actually read by
        # guardrails/llm_routing.route_content() (only .provider is), but it should still tell
        # the same story as the request-level config, not name a key that was never set.
        "api_key_env": "__SENTINELGATE_SHARED_GROQ_NIM_POOL__",
        "scope": "planning_and_raw_content",
        "raw_content_tradeoff_acknowledged": True,
        "pricing_usd_per_million": {"input": 0.0, "output": 0.0},
    }


# --- default resolution (POLICY.md Sec8) -------------------------------
def test_omitted_optional_fields_are_resolved_to_documented_defaults():
    raw = _default_instance()
    del raw["prompt_injection_defense"]
    raw["hitl"] = {k: v for k, v in raw["hitl"].items() if k in ("enabled", "confidence_review_lower_bound", "confidence_review_upper_bound")}
    raw["budgets"] = {k: v for k, v in raw["budgets"].items() if k != "max_spend_usd_per_scan"}

    resolved = config_loader.load_config_from_dict(raw)

    assert resolved["prompt_injection_defense"] == {"max_observation_chars": 8000, "ml_classifier_enabled": False}
    assert resolved["hitl"]["stale_after_seconds"] == 86400
    assert resolved["hitl"]["mandatory_for_dynamic_agent_pass"] is True
    assert resolved["budgets"]["max_spend_usd_per_scan"] == 1.00


def test_cloud_opt_in_scope_and_ack_default_when_enabled_true_and_omitted():
    raw = _default_instance()
    raw["llm_routing"]["cloud_opt_in"] = {
        "enabled": True,
        "provider": "openai",
        "api_key_env": "SENTINELGATE_OPENAI_API_KEY",
        "pricing_usd_per_million": {"input": 1.0, "output": 2.0},
        # scope and raw_content_tradeoff_acknowledged deliberately omitted
    }
    resolved = config_loader.load_config_from_dict(raw)
    cloud = resolved["llm_routing"]["cloud_opt_in"]
    assert cloud["scope"] == "planning_only"
    assert cloud["raw_content_tradeoff_acknowledged"] is False


def test_load_config_from_dict_never_mutates_caller_dict():
    raw = _default_instance()
    del raw["prompt_injection_defense"]
    original = copy.deepcopy(raw)
    config_loader.load_config_from_dict(raw)
    assert raw == original


# --- negative: schema-shape problems -----------------------------------
def test_missing_required_top_level_field_is_rejected():
    raw = _default_instance()
    del raw["hitl"]
    with pytest.raises(config_loader.ConfigValidationError):
        config_loader.load_config_from_dict(raw)


def test_budget_above_image_ceiling_is_rejected_not_clamped():
    raw = _default_instance()
    raw["budgets"]["max_steps_per_agent"] = 500  # image ceiling is 50
    with pytest.raises(config_loader.ConfigValidationError) as excinfo:
        config_loader.load_config_from_dict(raw)
    assert any("50" in m or "maximum" in m for m in excinfo.value.messages)


def test_confidence_review_upper_bound_below_image_floor_is_rejected():
    raw = _default_instance()
    raw["hitl"]["confidence_review_upper_bound"] = 0.5  # image floor is 0.7
    with pytest.raises(config_loader.ConfigValidationError):
        config_loader.load_config_from_dict(raw)


def test_gate_mode_requires_fail_safe_and_hitl_enabled():
    raw = _default_instance()
    raw["mode"] = "gate"
    raw["fail_safe"]["enabled"] = False
    with pytest.raises(config_loader.ConfigValidationError):
        config_loader.load_config_from_dict(raw)


def test_evaluation_mode_may_disable_fail_safe_and_hitl():
    raw = _default_instance()
    raw["mode"] = "evaluation"
    raw["fail_safe"]["enabled"] = False
    raw["hitl"]["enabled"] = False
    resolved = config_loader.load_config_from_dict(raw)
    assert resolved["mode"] == "evaluation"


def test_target_allowlist_cannot_be_empty():
    raw = _default_instance()
    raw["target_allowlist"] = []
    with pytest.raises(config_loader.ConfigValidationError):
        config_loader.load_config_from_dict(raw)


def test_additional_unknown_top_level_property_is_rejected():
    raw = _default_instance()
    raw["totally_unknown_field"] = True
    with pytest.raises(config_loader.ConfigValidationError):
        config_loader.load_config_from_dict(raw)


# --- negative: Sec8 runtime cross-field invariant -----------------------
def test_confidence_lower_bound_must_be_strictly_less_than_upper_bound():
    raw = _default_instance()
    raw["hitl"]["confidence_review_lower_bound"] = 0.9
    raw["hitl"]["confidence_review_upper_bound"] = 0.9  # equal -- not strictly less
    with pytest.raises(config_loader.ConfigValidationError) as excinfo:
        config_loader.load_config_from_dict(raw)
    assert any("strictly less" in m for m in excinfo.value.messages)


def test_load_config_from_file_path(tmp_path: pathlib.Path):
    raw = _default_instance()
    p = tmp_path / "sentinelgate.config.json"
    p.write_text(json.dumps(raw))
    resolved = config_loader.load_config(p)
    assert resolved["mode"] == "gate"


def test_load_config_from_bad_file_path_raises_config_validation_error(tmp_path: pathlib.Path):
    raw = _default_instance()
    raw["hitl"]["confidence_review_lower_bound"] = 0.99
    p = tmp_path / "bad.config.json"
    p.write_text(json.dumps(raw))
    with pytest.raises(config_loader.ConfigValidationError):
        config_loader.load_config(p)
