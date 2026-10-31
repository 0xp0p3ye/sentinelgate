"""Tests for the 4 new Juice-Shop-challenge-mapped SQLi templates added to
agents/payloads/sqli.py while building evaluation/scorer.py (see that
module's docstring for the full write-up: every one of these 4 templates
was LIVE-CONFIRMED against the real, running bkimminich/juice-shop:v20.3.0
container in that same session -- these tests check the template objects'
own structure and ``success_criteria.evaluate`` logic against synthetic
observations, same pattern as agents/payloads/tests/test_payloads.py; they
do not themselves make any network call.

Run (from the repo root): python3 -m pytest agents/payloads/tests/test_juice_shop_challenge_templates.py -v
"""

import pathlib
import sys

_REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

import pytest

from agents.payloads import generate_canary, get_payloads, render_payload
from agents.payloads.sqli import PAYLOADS as SQLI_PAYLOADS

_NEW_TEMPLATE_NAMES = (
    "juiceshop_login_bender_comment_truncation",
    "juiceshop_login_jim_comment_truncation",
    "juiceshop_search_union_users_credentials_tencol",
    "juiceshop_search_union_schema_dump_tencol",
)


def _get(name: str):
    return next(t for t in SQLI_PAYLOADS if t.name == name)


# ---------------------------------------------------------------------------
# Structural: all 4 are present, additive (the pre-existing templates are
# untouched), and registered correctly.
# ---------------------------------------------------------------------------


def test_all_four_new_templates_present_in_sqli_payloads() -> None:
    names = {t.name for t in SQLI_PAYLOADS}
    for name in _NEW_TEMPLATE_NAMES:
        assert name in names, f"{name} missing from agents.payloads.sqli.PAYLOADS"


def test_pre_existing_templates_still_present_untouched() -> None:
    # The two pre-existing Juice Shop UNION templates whose 9-column
    # assumption this session confirmed wrong (see evaluation/scorer.py
    # FINDING 2) were deliberately left in place, not edited -- flagged,
    # not silently fixed. This asserts they still exist exactly as named.
    names = {t.name for t in SQLI_PAYLOADS}
    assert "juiceshop_search_union_canary_sqlite_master" in names
    assert "juiceshop_search_error_based_union_column_mismatch" in names
    assert "juiceshop_login_bypass_boolean_tautology" in names
    assert "juiceshop_login_admin_comment_truncation" in names


def test_new_templates_are_juice_shop_only() -> None:
    for name in _NEW_TEMPLATE_NAMES:
        template = _get(name)
        assert template.applicable_targets == ("juice-shop",)
        assert template.vuln_class == "sqli"


@pytest.mark.parametrize("name", _NEW_TEMPLATE_NAMES)
def test_new_template_renders_with_canary_present(name: str) -> None:
    template = _get(name)
    canary = generate_canary()
    rendered = render_payload(template, canary)
    if rendered.body is not None:
        assert canary in rendered.body
    else:
        assert any(canary in v for v in rendered.query_params.values())


# ---------------------------------------------------------------------------
# juiceshop_login_bender_comment_truncation / juiceshop_login_jim_comment_truncation
# ---------------------------------------------------------------------------


def test_login_bender_template_targets_benders_email() -> None:
    template = _get("juiceshop_login_bender_comment_truncation")
    canary = generate_canary()
    rendered = render_payload(template, canary)
    assert rendered.method == "POST"
    assert rendered.path == "/rest/user/login"
    assert "bender@juice-sh.op'--" in rendered.body
    assert canary in rendered.body


def test_login_jim_template_targets_jims_email() -> None:
    template = _get("juiceshop_login_jim_comment_truncation")
    canary = generate_canary()
    rendered = render_payload(template, canary)
    assert rendered.method == "POST"
    assert rendered.path == "/rest/user/login"
    assert "jim@juice-sh.op'--" in rendered.body
    assert canary in rendered.body


@pytest.mark.parametrize(
    "name",
    ("juiceshop_login_bender_comment_truncation", "juiceshop_login_jim_comment_truncation"),
)
def test_login_bypass_evaluate_real_logic(name: str) -> None:
    template = _get(name)
    hit = {"http_response": {"status_code": 200, "body": '{"authentication":{"token":"x","bid":1}}'}}
    miss = {"http_response": {"status_code": 401, "body": "Invalid email or password."}}
    assert template.success_criteria.evaluate(hit) is True
    assert template.success_criteria.evaluate(miss) is False


# ---------------------------------------------------------------------------
# juiceshop_search_union_users_credentials_tencol
# ---------------------------------------------------------------------------


def test_union_users_credentials_template_shape() -> None:
    template = _get("juiceshop_search_union_users_credentials_tencol")
    canary = generate_canary()
    rendered = render_payload(template, canary)
    assert rendered.method == "GET"
    assert rendered.path == "/rest/products/search"
    q = rendered.query_params["q"]
    # 10-column UNION (corrected count -- see evaluation/scorer.py FINDING 2):
    # canary, email, password, then 7 literal padding values.
    assert q.count(",") == 9
    assert "email,password" in q
    assert "FROM Users" in q
    assert canary in q


def test_union_users_credentials_evaluate_real_logic() -> None:
    template = _get("juiceshop_search_union_users_credentials_tencol")
    canary = generate_canary()
    hit = {
        "canary": canary,
        "http_response": {
            "body": (
                f'[{{"id":"{canary}","name":"admin@juice-sh.op",'
                '"description":"0192023a7bbd73250516f069df18b500"}]'
            )
        },
    }
    miss_wrong_canary = {
        "canary": canary,
        "http_response": {"body": '[{"id":"someone-elses-canary","name":"admin@juice-sh.op"}]'},
    }
    miss_no_admin_email = {
        "canary": canary,
        "http_response": {"body": f'[{{"id":"{canary}","name":"not-a-real-user"}}]'},
    }
    assert template.success_criteria.evaluate(hit) is True
    assert template.success_criteria.evaluate(miss_wrong_canary) is False
    assert template.success_criteria.evaluate(miss_no_admin_email) is False


# ---------------------------------------------------------------------------
# juiceshop_search_union_schema_dump_tencol
# ---------------------------------------------------------------------------


def test_union_schema_dump_template_shape() -> None:
    template = _get("juiceshop_search_union_schema_dump_tencol")
    canary = generate_canary()
    rendered = render_payload(template, canary)
    assert rendered.method == "GET"
    assert rendered.path == "/rest/products/search"
    q = rendered.query_params["q"]
    # 10-column UNION: canary, sql, then 8 literal padding values.
    assert q.count(",") == 9
    assert "FROM sqlite_master" in q
    assert "WHERE sql IS NOT NULL" in q
    assert canary in q


def test_union_schema_dump_evaluate_real_logic() -> None:
    template = _get("juiceshop_search_union_schema_dump_tencol")
    canary = generate_canary()
    hit = {
        "canary": canary,
        "http_response": {
            "body": f'[{{"id":"{canary}","name":"CREATE TABLE \\"Users\\" (...)"}}]'
        },
    }
    miss_wrong_canary = {
        "canary": canary,
        "http_response": {"body": '[{"id":"someone-elses-canary","name":"CREATE TABLE Users (...)"}]'},
    }
    miss_no_create_table = {
        "canary": canary,
        "http_response": {"body": f'[{{"id":"{canary}","name":"Apple Juice (1000ml)"}}]'},
    }
    assert template.success_criteria.evaluate(hit) is True
    assert template.success_criteria.evaluate(miss_wrong_canary) is False
    assert template.success_criteria.evaluate(miss_no_create_table) is False


# ---------------------------------------------------------------------------
# get_payloads()/get_payloads_for_target() still see all 4 through the
# normal public entry point, not just via the module-level PAYLOADS list.
# ---------------------------------------------------------------------------


def test_get_payloads_includes_new_templates() -> None:
    names = {t.name for t in get_payloads("sqli")}
    for name in _NEW_TEMPLATE_NAMES:
        assert name in names
