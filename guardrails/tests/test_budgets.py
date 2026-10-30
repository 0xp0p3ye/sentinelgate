"""Tests for guardrails/budgets.py.

Run: python3 -m pytest guardrails/tests/test_budgets.py -v
"""
from __future__ import annotations

import pytest

from guardrails import budgets, config_loader

POLICY_BUDGETS = config_loader.load_config()["budgets"]
POLICY_HITL = config_loader.load_config()["hitl"]


def make_tracker(clock=None, **overrides):
    policy = dict(POLICY_BUDGETS)
    policy.update(overrides)
    kwargs = {}
    if clock is not None:
        kwargs["clock"] = clock
    return budgets.BudgetTracker(policy, **kwargs)


# --- basic accounting --------------------------------------------------
def test_steps_and_tokens_accumulate_per_agent_and_per_scan():
    bt = make_tracker()
    bt.start_scan()
    bt.start_agent("sqli")
    for _ in range(3):
        bt.record_step("sqli", tokens=100)
    usage = bt.usage()
    assert usage["steps_used"] == 3
    assert usage["tokens_used"] == 300
    assert not bt.is_breached("sqli")


def test_two_agents_are_tracked_independently():
    bt = make_tracker()
    bt.start_scan()
    bt.start_agent("sqli")
    bt.start_agent("xss")
    bt.record_step("sqli", tokens=10)
    bt.record_step("xss", tokens=20)
    assert bt.usage()["steps_used"] == 2
    assert bt.usage()["tokens_used"] == 30


# --- per-agent ceilings --------------------------------------------------
def test_per_agent_step_ceiling_breach_is_budget_exhausted():
    bt = make_tracker(max_steps_per_agent=3)
    bt.start_scan()
    bt.start_agent("rce")
    bt.record_step("rce")
    bt.record_step("rce")
    bt.record_step("rce")
    with pytest.raises(budgets.BudgetExceededError) as excinfo:
        bt.record_step("rce")
    assert excinfo.value.breach.inconclusive_reason == "budget_exhausted"
    assert excinfo.value.breach.scope == "agent"
    assert excinfo.value.breach.dimension == "steps"


def test_per_agent_token_ceiling_breach():
    bt = make_tracker(max_tokens_per_agent=1000)
    bt.start_scan()
    bt.start_agent("xss")
    with pytest.raises(budgets.BudgetExceededError) as excinfo:
        bt.record_step("xss", tokens=1001)
    assert excinfo.value.breach.dimension == "tokens"


def test_check_wallclock_with_no_agent_id_checks_scan_level_only():
    """Regression: check_wallclock(None) used to raise KeyError
    (_check_all_ceilings(None) did self._agents[None]). This is the call
    that matters for a hung/paused scan with no specific agent in mind
    (sandbox/ISOLATION.md Sec5: `docker pause` never hands the caller an
    error, so the orchestrator has to poll on its own)."""
    fake_time = [0.0]

    def clock():
        return fake_time[0]

    bt = make_tracker(clock=clock, max_wallclock_seconds_per_scan=10)
    bt.start_scan()
    # No agents started, no steps recorded at all.
    fake_time[0] = 11.0
    with pytest.raises(budgets.BudgetExceededError) as excinfo:
        bt.check_wallclock()
    assert excinfo.value.breach.scope == "scan"
    assert excinfo.value.breach.dimension == "wallclock_seconds"


def test_scan_wallclock_ceiling_is_tracked_even_if_start_scan_is_never_called():
    """Regression: the scan clock used to stay None until a caller
    remembered to call start_scan(), silently disabling the scan-level
    wall-clock ceiling entirely -- a fail-OPEN bug in the module the
    brief calls most safety-critical. The clock now starts at
    construction time."""
    fake_time = [0.0]

    def clock():
        return fake_time[0]

    bt = make_tracker(clock=clock, max_wallclock_seconds_per_scan=10)
    # Deliberately never call bt.start_scan().
    bt.start_agent("sqli")
    fake_time[0] = 11.0
    with pytest.raises(budgets.BudgetExceededError) as excinfo:
        bt.record_step("sqli")
    assert excinfo.value.breach.scope == "scan"
    assert excinfo.value.breach.dimension == "wallclock_seconds"


def test_per_agent_wallclock_ceiling_breach_with_fake_clock():
    fake_time = [0.0]

    def clock():
        return fake_time[0]

    bt = make_tracker(clock=clock, max_wallclock_seconds_per_agent=10)
    bt.start_scan()
    bt.start_agent("rce")
    bt.record_step("rce")  # at t=0, fine
    fake_time[0] = 11.0
    with pytest.raises(budgets.BudgetExceededError) as excinfo:
        bt.record_step("rce")
    assert excinfo.value.breach.dimension == "wallclock_seconds"
    assert excinfo.value.breach.inconclusive_reason == "budget_exhausted"


def test_check_wallclock_can_detect_a_breach_without_a_new_step():
    fake_time = [0.0]

    def clock():
        return fake_time[0]

    bt = make_tracker(clock=clock, max_wallclock_seconds_per_agent=10)
    bt.start_scan()
    bt.start_agent("rce")
    bt.record_step("rce")
    fake_time[0] = 50.0
    with pytest.raises(budgets.BudgetExceededError):
        bt.check_wallclock("rce")


# --- no silent retry-forever --------------------------------------------
def test_breach_is_sticky_no_silent_retry_forever():
    bt = make_tracker(max_steps_per_agent=1)
    bt.start_scan()
    bt.start_agent("rce")
    bt.record_step("rce")
    with pytest.raises(budgets.BudgetExceededError):
        bt.record_step("rce")
    # Calling again must keep raising -- never silently resume.
    with pytest.raises(budgets.BudgetExceededError) as excinfo:
        bt.record_step("rce")
    assert excinfo.value.breach.inconclusive_reason == "budget_exhausted"


def test_scan_level_breach_blocks_every_agent_not_just_the_trigger():
    bt = make_tracker(max_steps_per_scan=2)
    bt.start_scan()
    bt.start_agent("sqli")
    bt.start_agent("xss")
    bt.record_step("sqli")
    bt.record_step("xss")  # scan steps now at 2, == ceiling, still OK
    with pytest.raises(budgets.BudgetExceededError):
        bt.record_step("sqli")  # 3rd scan-wide step breaches scan ceiling
    # A DIFFERENT agent is also now blocked by the scan-level breach.
    with pytest.raises(budgets.BudgetExceededError):
        bt.record_step("xss")


# --- bounded retries, counted against budget, not free -----------------
def test_retries_are_bounded_and_not_free():
    bt = make_tracker(max_retries_per_step=2)
    bt.start_scan()
    bt.start_agent("xss")
    bt.record_step("xss", tokens=5, is_retry=False)  # step 1
    bt.record_step("xss", tokens=5, is_retry=True)  # retry 1
    bt.record_step("xss", tokens=5, is_retry=True)  # retry 2
    with pytest.raises(budgets.StepRetriesExhaustedError) as excinfo:
        bt.record_step("xss", tokens=5, is_retry=True)  # retry 3 -- exceeds max
    assert excinfo.value.breach.dimension == "retries"
    assert excinfo.value.breach.inconclusive_reason == "budget_exhausted"
    # Every attempt (including retries) counted fully against steps/tokens:
    # 3 attempts recorded before the 4th raised.
    assert bt.usage()["steps_used"] == 3
    assert bt.usage()["tokens_used"] == 15


def test_a_new_step_resets_the_retry_counter():
    bt = make_tracker(max_retries_per_step=1)
    bt.start_scan()
    bt.start_agent("sqli")
    bt.record_step("sqli", is_retry=False)
    bt.record_step("sqli", is_retry=True)  # 1 retry, at the limit, OK
    bt.record_step("sqli", is_retry=False)  # a genuinely new step resets the counter
    bt.record_step("sqli", is_retry=True)  # 1 retry again, still OK
    assert not bt.is_breached("sqli")


# --- Sec2.2 three-layer precedence: budgets -----------------------------
def test_resolve_budget_override_accepts_value_at_or_below_policy_ceiling():
    effective = budgets.resolve_budget_override(POLICY_BUDGETS, {"max_steps": 50})
    assert effective["max_steps_per_scan"] == 50
    effective2 = budgets.resolve_budget_override(POLICY_BUDGETS, None)
    assert effective2["max_steps_per_scan"] == POLICY_BUDGETS["max_steps_per_scan"]


def test_resolve_budget_override_rejects_value_above_policy_ceiling_not_clamp():
    with pytest.raises(budgets.PolicyPrecedenceViolation):
        budgets.resolve_budget_override(POLICY_BUDGETS, {"max_steps": 10_000})


def test_resolve_budget_override_maps_every_openapi_field_name():
    override = {
        "max_steps": 50,
        "max_tokens": 100_000,
        "max_wall_clock_seconds": 1200,
        "max_spend_usd": 0.5,
    }
    effective = budgets.resolve_budget_override(POLICY_BUDGETS, override)
    assert effective == {
        "max_steps_per_scan": 50,
        "max_tokens_per_scan": 100_000,
        "max_wallclock_seconds_per_scan": 1200,
        "max_spend_usd_per_scan": 0.5,
    }


def test_resolve_budget_override_rejects_unknown_field():
    with pytest.raises(ValueError):
        budgets.resolve_budget_override(POLICY_BUDGETS, {"max_steps_per_agent": 5})


def test_budget_tracker_rejects_request_override_above_policy_at_construction():
    with pytest.raises(budgets.PolicyPrecedenceViolation):
        budgets.BudgetTracker(POLICY_BUDGETS, request_override={"max_tokens": 10_000_000})


def test_budget_tracker_honors_a_valid_tighter_override():
    bt = budgets.BudgetTracker(POLICY_BUDGETS, request_override={"max_steps": 2})
    bt.start_scan()
    bt.start_agent("sqli")
    bt.record_step("sqli")
    bt.record_step("sqli")
    with pytest.raises(budgets.BudgetExceededError):
        bt.record_step("sqli")


def test_policy_itself_exceeding_image_ceiling_is_rejected_defense_in_depth():
    bad_policy = dict(POLICY_BUDGETS)
    bad_policy["max_steps_per_agent"] = 999  # image ceiling is 50
    with pytest.raises(budgets.PolicyPrecedenceViolation):
        budgets.BudgetTracker(bad_policy)


# --- Sec2.2 mirrored precedence: confidence bounds ----------------------
def test_resolve_confidence_bounds_allows_raising_threshold():
    resolved = budgets.resolve_confidence_bounds(POLICY_HITL, request_confidence_threshold=0.9)
    assert resolved["confidence_threshold"] == 0.9
    assert resolved["confidence_review_lower_bound"] == POLICY_HITL["confidence_review_lower_bound"]


def test_resolve_confidence_bounds_rejects_lowering_threshold():
    with pytest.raises(budgets.PolicyPrecedenceViolation):
        budgets.resolve_confidence_bounds(POLICY_HITL, request_confidence_threshold=0.5)


def test_resolve_confidence_bounds_rejects_lowering_review_floor():
    with pytest.raises(budgets.PolicyPrecedenceViolation):
        budgets.resolve_confidence_bounds(POLICY_HITL, request_confidence_review_floor=0.01)


def test_resolve_confidence_bounds_allows_raising_review_floor():
    resolved = budgets.resolve_confidence_bounds(POLICY_HITL, request_confidence_review_floor=0.1)
    assert resolved["confidence_review_lower_bound"] == 0.1


def test_resolve_confidence_bounds_defaults_to_policy_values_when_no_override():
    resolved = budgets.resolve_confidence_bounds(POLICY_HITL)
    assert resolved == {
        "confidence_threshold": POLICY_HITL["confidence_review_upper_bound"],
        "confidence_review_lower_bound": POLICY_HITL["confidence_review_lower_bound"],
    }


def test_resolve_confidence_bounds_rejects_inverted_result():
    with pytest.raises(ValueError):
        budgets.resolve_confidence_bounds(
            POLICY_HITL, request_confidence_threshold=0.2, request_confidence_review_floor=0.3
        )


# --- usage() shape matches BudgetUsage ----------------------------------
def test_usage_shape_matches_evidence_report_budget_usage_fields():
    bt = make_tracker()
    bt.start_scan()
    bt.start_agent("sqli")
    bt.record_step("sqli", tokens=1, spend_usd=0.01)
    usage = bt.usage()
    assert set(usage) == {"steps_used", "tokens_used", "wall_clock_seconds_used", "spend_usd_used"}
    assert usage["spend_usd_used"] == pytest.approx(0.01)
