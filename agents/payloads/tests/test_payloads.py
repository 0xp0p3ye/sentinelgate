"""Tests for the SentinelGate payload/technique library.

Validates: every template's placeholder/canary substitution produces a
well-formed request (no unresolved template variables, valid method/path);
``get_payloads`` returns a non-empty list for every one of the four vuln
classes; every template declares at least one TelemetryEvidenceType-valid
success criterion; and that a representative success_criteria.evaluate per
vuln class behaves correctly against synthetic telemetry (proving these are
real callables, not stubs).

Run (from the repo root): python3 -m pytest agents/payloads/tests/test_payloads.py -v
"""

import pathlib
import sys

# Defensive, self-locating sys.path setup -- same spirit as
# tests/unit/test_api_contract.py's __file__-relative pathlib use, so this
# file works whether invoked as `pytest` from the repo root, as a direct
# path argument, or by an IDE test runner with a different cwd.
_REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

import pytest

from agents.payloads import (
    PayloadTemplate,
    TARGETS,
    TELEMETRY_EVIDENCE_TYPES,
    VULN_CLASSES,
    canary_appears_in_rendered,
    generate_canary,
    get_payloads,
    get_payloads_for_target,
    render_payload,
)
from agents.payloads._shared import SuccessCriteria, _VALID_HTTP_METHODS

# The one template this library deliberately ships with no canary anywhere
# in its rendered request -- a zero-injection baseline/coverage control,
# not a vulnerability-confirming payload. See its own `notes` field.
_NO_CANARY_BY_DESIGN = {"dvwa_rce_baseline_ping_control"}


def _all_templates() -> list[PayloadTemplate]:
    templates: list[PayloadTemplate] = []
    for vuln_class in VULN_CLASSES:
        templates.extend(get_payloads(vuln_class))
    return templates


# ---------------------------------------------------------------------------
# get_payloads() contract
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("vuln_class", VULN_CLASSES)
def test_get_payloads_nonempty_for_every_vuln_class(vuln_class: str) -> None:
    payloads = get_payloads(vuln_class)
    assert isinstance(payloads, list)
    assert len(payloads) > 0, f"get_payloads({vuln_class!r}) must be non-empty"


def test_get_payloads_unknown_class_raises() -> None:
    with pytest.raises(ValueError):
        get_payloads("not_a_real_vuln_class")


def test_get_payloads_returns_a_copy_not_the_live_registry() -> None:
    first = get_payloads("sqli")
    first.append("mutated")  # type: ignore[arg-type]
    second = get_payloads("sqli")
    assert "mutated" not in second


@pytest.mark.parametrize("vuln_class", VULN_CLASSES)
def test_every_template_vuln_class_matches_the_bucket_it_was_fetched_from(vuln_class: str) -> None:
    for template in get_payloads(vuln_class):
        assert template.vuln_class == vuln_class


def test_get_payloads_for_target_filters_and_both_targets_have_coverage() -> None:
    for vuln_class in VULN_CLASSES:
        for target in TARGETS:
            filtered = get_payloads_for_target(vuln_class, target)
            assert all(target in t.applicable_targets for t in filtered)
    # Every vuln class except rce is required by the brief to cover both
    # apps; rce is documented (module docstring) as DVWA-primary with a
    # deliberate, flagged Juice Shop inclusion via a different mechanism
    # (JS sandbox-escape rather than OS command injection) -- both apps
    # still end up covered, just via a different technique per app.
    for vuln_class in VULN_CLASSES:
        for target in TARGETS:
            assert len(get_payloads_for_target(vuln_class, target)) > 0, (
                f"{vuln_class} has no templates applicable to {target}"
            )


def test_get_payloads_for_target_unknown_target_raises() -> None:
    with pytest.raises(ValueError):
        get_payloads_for_target("sqli", "not-a-real-target")


# ---------------------------------------------------------------------------
# Every template declares at least one TelemetryEvidenceType-valid criterion
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("template", _all_templates(), ids=lambda t: t.name)
def test_every_template_has_at_least_one_valid_evidence_type(template: PayloadTemplate) -> None:
    sc = template.success_criteria
    assert isinstance(sc, SuccessCriteria)
    assert len(sc.evidence_types) >= 1
    for evidence_type in sc.evidence_types:
        assert evidence_type in TELEMETRY_EVIDENCE_TYPES, (
            f"{template.name}: {evidence_type!r} is not a schema-valid "
            f"TelemetryEvidenceType ({TELEMETRY_EVIDENCE_TYPES})"
        )
    assert callable(sc.evaluate)
    assert sc.description


# ---------------------------------------------------------------------------
# Rendering: well-formed request, no unresolved template variables
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("template", _all_templates(), ids=lambda t: t.name)
def test_template_renders_to_a_well_formed_request(template: PayloadTemplate) -> None:
    canary = generate_canary()
    rendered = render_payload(template, canary)

    assert rendered.method in _VALID_HTTP_METHODS
    assert rendered.path.startswith("/")
    assert rendered.canary == canary

    # No unresolved placeholder anywhere render_payload itself could not
    # have already caught (it raises on this internally -- re-checking
    # here too makes the "no unresolved template variables" requirement
    # an explicit, visible assertion in this suite, not just an implicit
    # side effect of render_payload() not raising).
    placeholder = template.canary_placeholder
    for value in (rendered.path, rendered.body, rendered.file_name):
        if value is not None:
            assert placeholder not in value
    for mapping in (rendered.query_params, rendered.form_fields, rendered.headers):
        for value in mapping.values():
            assert placeholder not in value
    if isinstance(rendered.file_content, str):
        assert placeholder not in rendered.file_content
    elif isinstance(rendered.file_content, bytes):
        assert placeholder.encode("utf-8") not in rendered.file_content

    # Every template except the one documented, deliberate exception
    # actually carries the canary somewhere in the rendered request --
    # proving the substitution mechanism is load-bearing, not merely
    # absent-and-trivially-clean.
    if template.name not in _NO_CANARY_BY_DESIGN:
        assert canary_appears_in_rendered(rendered), (
            f"{template.name}: canary does not appear anywhere in the "
            f"rendered request, and it is not in the documented "
            f"no-canary-by-design exception set"
        )


def test_render_payload_rejects_empty_canary() -> None:
    template = get_payloads("sqli")[0]
    with pytest.raises(ValueError):
        render_payload(template, "")


def test_render_payload_raises_on_genuinely_unresolved_placeholder() -> None:
    """Negative-path check: render_payload must refuse a template whose
    content still contains an unresolved {{...}}-shaped template variable
    after substitution -- whether or not it happens to match that specific
    template's own declared canary_placeholder spelling. This is what
    actually backs the "no unresolved template variables" requirement: a
    mismatched/typo'd placeholder must be caught, not silently ignored
    just because it does not match the one spelling that was substituted."""
    from agents.payloads._shared import SuccessCriteria

    mismatched = PayloadTemplate(
        name="deliberately_mismatched_for_test",
        vuln_class="sqli",
        technique="boolean_blind",
        http_method="GET",
        path_pattern="/x",
        applicable_targets=["dvwa"],
        success_criteria=SuccessCriteria(
            evidence_types=("http_response",),
            description="test",
            evaluate=lambda observation: False,
        ),
        canary_placeholder="{{THE_DECLARED_ONE}}",
        query_params_template={"id": "{{A_DIFFERENT_TYPOED_ONE}}"},
    )
    with pytest.raises(ValueError):
        render_payload(mismatched, generate_canary())

    # Contrast: a template with no {{...}}-shaped content anywhere renders
    # cleanly -- the generic check must not false-positive on ordinary text.
    clean = PayloadTemplate(
        name="deliberately_clean_for_test",
        vuln_class="sqli",
        technique="boolean_blind",
        http_method="GET",
        path_pattern="/x",
        applicable_targets=["dvwa"],
        success_criteria=SuccessCriteria(
            evidence_types=("http_response",),
            description="test",
            evaluate=lambda observation: False,
        ),
        query_params_template={"id": "1' AND '1'='1"},
    )
    render_payload(clean, generate_canary())


# ---------------------------------------------------------------------------
# Structural sanity on applicable_targets / dataclass shape
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("template", _all_templates(), ids=lambda t: t.name)
def test_applicable_targets_is_a_nonempty_subset_of_targets(template: PayloadTemplate) -> None:
    assert len(template.applicable_targets) >= 1
    assert set(template.applicable_targets).issubset(set(TARGETS))


def test_no_duplicate_template_names_within_any_vuln_class() -> None:
    for vuln_class in VULN_CLASSES:
        names = [t.name for t in get_payloads(vuln_class)]
        assert len(names) == len(set(names)), f"{vuln_class} has duplicate template names"


# ---------------------------------------------------------------------------
# success_criteria.evaluate is a real function, not a stub -- one
# representative true/false pair per vuln class, against synthetic
# telemetry observations.
# ---------------------------------------------------------------------------


def test_sqli_union_evaluate_real_logic() -> None:
    template = next(t for t in get_payloads("sqli") if t.name == "dvwa_union_canary_reflection")
    canary = generate_canary()
    hit = {"canary": canary, "http_response": {"body": f"First name: {canary}"}}
    miss = {"canary": canary, "http_response": {"body": "First name: gordon"}}
    assert template.success_criteria.evaluate(hit) is True
    assert template.success_criteria.evaluate(miss) is False


def test_sqli_boolean_blind_pair_evaluate_real_logic() -> None:
    true_tpl = next(t for t in get_payloads("sqli") if t.name == "dvwa_blind_boolean_true_condition")
    false_tpl = next(t for t in get_payloads("sqli") if t.name == "dvwa_blind_boolean_false_control")
    exists_obs = {"http_response": {"body": "User ID exists in the database."}}
    missing_obs = {"http_response": {"body": "User ID is MISSING from the database."}}
    assert true_tpl.success_criteria.evaluate(exists_obs) is True
    assert true_tpl.success_criteria.evaluate(missing_obs) is False
    assert false_tpl.success_criteria.evaluate(missing_obs) is True
    assert false_tpl.success_criteria.evaluate(exists_obs) is False


def test_xss_dom_marker_evaluate_real_logic() -> None:
    template = next(t for t in get_payloads("xss") if t.name == "dvwa_reflected_xss_script_tag")
    canary = generate_canary()
    hit = {"canary": canary, "dom_script_executed": {"window_vars": {"__sentinelgate_xss__": canary}}}
    miss = {"canary": canary, "dom_script_executed": {"window_vars": {}}}
    assert template.success_criteria.evaluate(hit) is True
    assert template.success_criteria.evaluate(miss) is False


def test_rce_filesystem_write_evaluate_real_logic() -> None:
    template = next(t for t in get_payloads("rce") if t.name == "dvwa_rce_semicolon_filewrite")
    canary = generate_canary()
    hit = {"canary": canary, "filesystem_write": {"path": f"/x/sg_{canary}.txt", "contents": canary}}
    miss = {"canary": canary, "filesystem_write": None}
    assert template.success_criteria.evaluate(hit) is True
    assert template.success_criteria.evaluate(miss) is False


def test_rce_oob_callback_evaluate_real_logic() -> None:
    template = next(t for t in get_payloads("rce") if t.name == "dvwa_rce_php_oob_callback")
    canary = generate_canary()
    hit = {"canary": canary, "out_of_band_callback": {"received": True, "path": f"/sg/{canary}"}}
    not_received = {"canary": canary, "out_of_band_callback": {"received": False}}
    wrong_canary = {"canary": canary, "out_of_band_callback": {"received": True, "path": "/sg/someone-elses-nonce"}}
    assert template.success_criteria.evaluate(hit) is True
    assert template.success_criteria.evaluate(not_received) is False
    assert template.success_criteria.evaluate(wrong_canary) is False


def test_upload_traversal_zip_slip_evaluate_real_logic() -> None:
    template = next(t for t in get_payloads("upload_traversal") if t.name == "juiceshop_zip_slip_traversal")
    canary = generate_canary()
    hit = {"canary": canary, "filesystem_write": {"path": f"/juice-shop/data/sg_{canary}.txt", "contents": f"sentinelgate-zip-slip-canary:{canary}"}}
    miss = {"canary": canary, "filesystem_write": {"path": "/juice-shop/data/unrelated.txt", "contents": "nothing"}}
    assert template.success_criteria.evaluate(hit) is True
    assert template.success_criteria.evaluate(miss) is False


def test_juiceshop_upload_type_bypass_accepts_204_no_content() -> None:
    # ARCHITECTURE_REVIEW.md Sec5.1: Juice Shop's real upload-acceptance endpoint returns
    # 204 No Content on success, not 200/201. Before the fix the template's accepted
    # status_codes were (200, 201), so a genuinely successful upload -- independently confirmed
    # by Juice Shop's own challenge tracker flipping "Upload Type" to solved -- was scored
    # not_exploitable. 204 is now accepted; a rejection/other status still must not count.
    template = next(t for t in get_payloads("upload_traversal") if t.name == "juiceshop_upload_type_bypass")
    assert template.success_criteria.evaluate({"http_response": {"status_code": 204, "body": ""}}) is True
    assert template.success_criteria.evaluate({"http_response": {"status_code": 200, "body": ""}}) is True
    assert template.success_criteria.evaluate({"http_response": {"status_code": 201, "body": ""}}) is True
    assert template.success_criteria.evaluate({"http_response": {"status_code": 403, "body": "Forbidden"}}) is False
    assert template.success_criteria.evaluate({"http_response": {"status_code": 404, "body": ""}}) is False


def test_upload_traversal_lfi_combo_evaluate_real_logic() -> None:
    template = next(
        t for t in get_payloads("upload_traversal") if t.name == "dvwa_lfi_traversal_read_planted_canary"
    )
    canary = generate_canary()
    hit = {"canary": canary, "http_response": {"body": canary}}
    miss = {"canary": canary, "http_response": {"body": "Warning: include(): failed to open stream"}}
    assert template.success_criteria.evaluate(hit) is True
    assert template.success_criteria.evaluate(miss) is False


def test_zip_slip_builder_produces_a_structurally_valid_zip() -> None:
    import io
    import zipfile

    from agents.payloads.upload_traversal import build_zip_slip_payload

    canary = generate_canary()
    data = build_zip_slip_payload(canary)
    zf = zipfile.ZipFile(io.BytesIO(data))
    assert zf.testzip() is None  # None means every entry's CRC checked out
    names = zf.namelist()
    assert any(name.startswith("../") for name in names), "expected a relative-traversal entry name"
    assert any(name.startswith("/") for name in names), "expected an absolute-path entry name"
    for name in names:
        assert canary.encode("utf-8") in zf.read(name)
