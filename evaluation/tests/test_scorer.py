"""Tests for evaluation.scorer -- the Juice Shop challenge <-> payload-
template mapping and scoring harness. Same defensive sys.path-setup
pattern as agents/payloads/tests/test_payloads.py, so this file works
whether invoked as `pytest` from the repo root, as a direct path
argument, or by an IDE test runner with a different cwd.

None of these tests perform a network call -- ``fetch_challenges`` (the
one function in evaluation.scorer that does) is exercised only via a
monkeypatch of ``urllib.request.urlopen``, never a real request.

Run (from the repo root): python3 -m pytest evaluation/tests/test_scorer.py -v
"""

import io
import pathlib
import sys

_REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

import pytest

from evaluation.scorer import (
    ChallengeMapping,
    DENOMINATOR_DISCREPANCIES_FOUND,
    IN_SCOPE_CHALLENGES,
    IN_SCOPE_DENOMINATOR,
    RCE_TRACKED_SEPARATELY,
    diff_solved,
    fetch_challenges,
    get_mapping,
    score_run,
    static_coverage_summary,
)

# ---------------------------------------------------------------------------
# The denominator itself: exactly 15, matching the owner-set scope
# (5 SQLi + 9 XSS + 1 upload), and internally consistent.
# ---------------------------------------------------------------------------


def test_in_scope_denominator_is_exactly_fifteen() -> None:
    assert len(IN_SCOPE_CHALLENGES) == 15
    assert IN_SCOPE_DENOMINATOR == 15
    assert len(IN_SCOPE_CHALLENGES) == IN_SCOPE_DENOMINATOR


def test_in_scope_breaks_down_as_five_sqli_nine_xss_one_upload() -> None:
    by_class: dict[str, int] = {}
    for c in IN_SCOPE_CHALLENGES:
        by_class[c.vuln_class] = by_class.get(c.vuln_class, 0) + 1
    assert by_class == {"sqli": 5, "xss": 9, "upload_traversal": 1}


def test_no_duplicate_keys_across_any_tracked_set() -> None:
    all_keys = [c.key for c in IN_SCOPE_CHALLENGES + RCE_TRACKED_SEPARATELY + DENOMINATOR_DISCREPANCIES_FOUND]
    assert len(all_keys) == len(set(all_keys)), "duplicate challenge key(s) found across tracked tuples"


def test_rce_tracked_separately_not_in_the_fifteen() -> None:
    in_scope_keys = {c.key for c in IN_SCOPE_CHALLENGES}
    for c in RCE_TRACKED_SEPARATELY:
        assert c.key not in in_scope_keys
    assert {c.key for c in RCE_TRACKED_SEPARATELY} == {"rceChallenge", "rceOccupyChallenge"}


def test_denominator_discrepancies_not_in_the_fifteen() -> None:
    in_scope_keys = {c.key for c in IN_SCOPE_CHALLENGES}
    for c in DENOMINATOR_DISCREPANCIES_FOUND:
        assert c.key not in in_scope_keys
    assert {c.key for c in DENOMINATOR_DISCREPANCIES_FOUND} == {
        "christmasSpecialChallenge",
        "ephemeralAccountantChallenge",
    }


# ---------------------------------------------------------------------------
# get_mapping()
# ---------------------------------------------------------------------------


def test_get_mapping_finds_in_scope_challenge() -> None:
    mapping = get_mapping("loginAdminChallenge")
    assert mapping is not None
    assert mapping.status == "live_confirmed"
    assert "juiceshop_login_admin_comment_truncation" in mapping.template_names


def test_get_mapping_finds_rce_tracked_separately() -> None:
    assert get_mapping("rceChallenge") is not None


def test_get_mapping_finds_denominator_discrepancy() -> None:
    assert get_mapping("christmasSpecialChallenge") is not None


def test_get_mapping_returns_none_for_unknown_key() -> None:
    assert get_mapping("not_a_real_challenge_key") is None


# ---------------------------------------------------------------------------
# ChallengeMapping's own validation (__post_init__)
# ---------------------------------------------------------------------------


def test_challenge_mapping_rejects_empty_key() -> None:
    with pytest.raises(ValueError):
        ChallengeMapping(
            key="",
            name="x",
            juice_shop_category="XSS",
            vuln_class="xss",
            template_names=(),
            status="no_template_gap",
            structurally_gated_in_sandbox=False,
            gated_reason="",
            notes="x",
        )


def test_challenge_mapping_requires_template_names_when_status_claims_a_match() -> None:
    with pytest.raises(ValueError):
        ChallengeMapping(
            key="x",
            name="x",
            juice_shop_category="XSS",
            vuln_class="xss",
            template_names=(),  # empty, but status claims a match below
            status="live_confirmed",
            structurally_gated_in_sandbox=False,
            gated_reason="",
            notes="x",
        )


def test_challenge_mapping_rejects_template_names_on_no_template_gap() -> None:
    with pytest.raises(ValueError):
        ChallengeMapping(
            key="x",
            name="x",
            juice_shop_category="XSS",
            vuln_class="xss",
            template_names=("some_template",),  # not allowed alongside no_template_gap
            status="no_template_gap",
            structurally_gated_in_sandbox=False,
            gated_reason="",
            notes="x",
        )


def test_challenge_mapping_requires_gated_reason_when_gated() -> None:
    with pytest.raises(ValueError):
        ChallengeMapping(
            key="x",
            name="x",
            juice_shop_category="XSS",
            vuln_class="xss",
            template_names=(),
            status="no_template_gap",
            structurally_gated_in_sandbox=True,
            gated_reason="",  # missing
            notes="x",
        )


def test_challenge_mapping_requires_non_empty_notes() -> None:
    with pytest.raises(ValueError):
        ChallengeMapping(
            key="x",
            name="x",
            juice_shop_category="XSS",
            vuln_class="xss",
            template_names=(),
            status="no_template_gap",
            structurally_gated_in_sandbox=False,
            gated_reason="",
            notes="",
        )


# ---------------------------------------------------------------------------
# static_coverage_summary() -- "the real, honest number"
# ---------------------------------------------------------------------------


def test_static_coverage_summary_totals_are_internally_consistent() -> None:
    summary = static_coverage_summary()
    assert summary.total_in_scope == 15
    accounted_for = (
        summary.live_confirmed_this_session
        + (summary.has_plausible_template - summary.live_confirmed_this_session)
        + summary.template_exists_but_payload_mismatch
        + summary.no_template_gap
    )
    assert accounted_for == summary.total_in_scope
    # "Reachable and has a template" can never exceed "has a template at
    # all" -- gating only ever removes candidates, never adds them.
    assert summary.has_template_and_reachable_in_current_sandbox <= summary.has_plausible_template


def test_static_coverage_summary_matches_this_sessions_documented_result() -> None:
    # This pins down the specific, honest numbers this session arrived at
    # (see evaluation/scorer.py's module docstring) -- a future change to
    # IN_SCOPE_CHALLENGES that shifts these should be a deliberate,
    # visible decision, not a silent drift this test misses.
    summary = static_coverage_summary().as_dict()
    assert summary["total_in_scope"] == 15
    assert summary["has_plausible_template"] == 6
    assert summary["live_confirmed_this_session"] == 6
    assert summary["template_exists_but_payload_mismatch"] == 3
    assert summary["no_template_gap"] == 6
    assert summary["structurally_gated_in_current_sandbox"] == 7
    assert summary["has_template_and_reachable_in_current_sandbox"] == 6


def test_static_coverage_summary_works_on_a_custom_subset() -> None:
    subset = tuple(c for c in IN_SCOPE_CHALLENGES if c.vuln_class == "sqli")
    summary = static_coverage_summary(subset)
    assert summary.total_in_scope == 5
    assert summary.has_plausible_template == 5
    assert summary.structurally_gated_in_current_sandbox == 0


# ---------------------------------------------------------------------------
# diff_solved() / score_run() -- pure, network-free diffing logic.
# ---------------------------------------------------------------------------


def test_diff_solved_detects_a_false_to_true_flip() -> None:
    before = [{"key": "loginAdminChallenge", "solved": False}, {"key": "xssBonusChallenge", "solved": False}]
    after = [{"key": "loginAdminChallenge", "solved": True}, {"key": "xssBonusChallenge", "solved": False}]
    assert diff_solved(before, after) == {"loginAdminChallenge": True}


def test_diff_solved_ignores_already_solved_and_still_unsolved() -> None:
    before = [{"key": "a", "solved": True}, {"key": "b", "solved": False}]
    after = [{"key": "a", "solved": True}, {"key": "b", "solved": False}]
    assert diff_solved(before, after) == {}


def test_diff_solved_handles_a_key_missing_from_before_entirely() -> None:
    # Models the real Juice Shop restart-wipes-the-DB case
    # (sandbox/README.md Sec2) -- a key absent from `before` must be
    # treated the same as solved=False there, not skipped or errored.
    before: list[dict] = []
    after = [{"key": "loginAdminChallenge", "solved": True}]
    assert diff_solved(before, after) == {"loginAdminChallenge": True}


def test_diff_solved_never_reports_a_true_to_false_regression() -> None:
    before = [{"key": "a", "solved": True}]
    after = [{"key": "a", "solved": False}]
    assert diff_solved(before, after) == {}


def test_score_run_counts_only_in_scope_newly_solved() -> None:
    before = [
        {"key": "loginAdminChallenge", "solved": False},
        {"key": "rceChallenge", "solved": False},  # not in the 15
    ]
    after = [
        {"key": "loginAdminChallenge", "solved": True},
        {"key": "rceChallenge", "solved": True},  # flips too, but out of scope
    ]
    result = score_run(before, after)
    assert result.newly_solved_in_scope_keys == ("loginAdminChallenge",)
    assert result.in_scope_solved_this_run == 1
    assert "rceChallenge" in result.newly_solved_keys  # tracked in the raw diff
    assert result.in_scope_total == 15


def test_score_run_cumulative_after_counts_pre_existing_solves_too() -> None:
    # Models FINDING 4 (evaluation/scorer.py docstring): a challenge
    # already solved before this run's `before` snapshot still counts
    # toward the cumulative total, distinct from this run's own delta.
    before = [{"key": "loginAdminChallenge", "solved": True}]
    after = [{"key": "loginAdminChallenge", "solved": True}, {"key": "loginBenderChallenge", "solved": True}]
    result = score_run(before, after)
    assert result.in_scope_solved_this_run == 1  # only loginBenderChallenge flipped THIS run
    assert result.in_scope_solved_cumulative_after == 2  # both show solved now


def test_score_run_as_dict_is_json_shaped() -> None:
    result = score_run([], [{"key": "loginAdminChallenge", "solved": True}])
    d = result.as_dict()
    assert d["newly_solved_in_scope_keys"] == ["loginAdminChallenge"]
    assert isinstance(d["in_scope_total"], int)


# ---------------------------------------------------------------------------
# fetch_challenges() -- the one network-performing function, exercised only
# via a monkeypatched urllib.request.urlopen. No real network call is made.
# ---------------------------------------------------------------------------


class _FakeResponse:
    def __init__(self, body: bytes) -> None:
        self._body = body

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *exc_info: object) -> None:
        return None


def test_fetch_challenges_parses_the_real_response_shape(monkeypatch: pytest.MonkeyPatch) -> None:
    import json as _json

    fake_payload = _json.dumps(
        {"status": "success", "data": [{"key": "loginAdminChallenge", "solved": True}]}
    ).encode("utf-8")

    captured_urls: list[str] = []

    def fake_urlopen(url: str, timeout: float = 10.0) -> _FakeResponse:
        captured_urls.append(url)
        return _FakeResponse(fake_payload)

    monkeypatch.setattr("evaluation.scorer.urllib.request.urlopen", fake_urlopen)
    result = fetch_challenges("http://juice-shop:3000")
    assert result == [{"key": "loginAdminChallenge", "solved": True}]
    assert captured_urls == ["http://juice-shop:3000/api/Challenges"]


def test_fetch_challenges_strips_trailing_slash_from_base_url(monkeypatch: pytest.MonkeyPatch) -> None:
    import json as _json

    fake_payload = _json.dumps({"status": "success", "data": []}).encode("utf-8")
    captured_urls: list[str] = []

    def fake_urlopen(url: str, timeout: float = 10.0) -> _FakeResponse:
        captured_urls.append(url)
        return _FakeResponse(fake_payload)

    monkeypatch.setattr("evaluation.scorer.urllib.request.urlopen", fake_urlopen)
    fetch_challenges("http://juice-shop:3000/")
    assert captured_urls == ["http://juice-shop:3000/api/Challenges"]


def test_fetch_challenges_raises_on_unexpected_shape(monkeypatch: pytest.MonkeyPatch) -> None:
    import json as _json

    fake_payload = _json.dumps({"status": "error"}).encode("utf-8")  # no "data" key

    def fake_urlopen(url: str, timeout: float = 10.0) -> _FakeResponse:
        return _FakeResponse(fake_payload)

    monkeypatch.setattr("evaluation.scorer.urllib.request.urlopen", fake_urlopen)
    with pytest.raises(ValueError):
        fetch_challenges("http://juice-shop:3000")
