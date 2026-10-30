"""Tests for verifier/canary.py.

Run: python3 -m pytest verifier/tests/test_canary.py -v
"""
from __future__ import annotations

from pathlib import Path

import pytest

from verifier import canary as cn


def make_flow_record(**overrides):
    record = {
        "flow_id": "flow-1",
        "status_code": 200,
        "error": None,
        "policy_decision": {"allowed": True, "reason": "ok"},
        "response_headers": {"Content-Type": "text/html"},
        "response_body_ref": None,
        "timestamp_start": 1000.0,
        "timestamp_end": 1000.2,
    }
    record.update(overrides)
    return record


# ---------------------------------------------------------------------------
# http_response_observation
# ---------------------------------------------------------------------------


def test_http_response_observation_null_body_ref_means_genuinely_empty_body():
    record = make_flow_record(response_body_ref=None)

    result = cn.http_response_observation(record)

    assert result.checked is True
    assert result.value == {
        "status_code": 200, "body": "", "headers": {"Content-Type": "text/html"},
        "elapsed_ms": pytest.approx(200.0),
    }


def test_http_response_observation_computes_elapsed_ms_for_time_based_blind():
    record = make_flow_record(timestamp_start=100.0, timestamp_end=105.1)  # 5.1s -- DVWA SLEEP(5)

    result = cn.http_response_observation(record)

    assert result.value["elapsed_ms"] == pytest.approx(5100.0)


def test_http_response_observation_reads_body_from_flows_root(tmp_path: Path):
    (tmp_path / "bodies").mkdir()
    (tmp_path / "bodies" / "flow-1-resp.bin").write_text("exists in the database")
    record = make_flow_record(response_body_ref="bodies/flow-1-resp.bin")

    result = cn.http_response_observation(record, flows_root=tmp_path)

    assert result.checked is True
    assert result.value["body"] == "exists in the database"


def test_http_response_observation_unavailable_when_not_delivered():
    record = make_flow_record(status_code=None, error="connection refused", policy_decision={"allowed": True})

    result = cn.http_response_observation(record)

    assert result.checked is False
    assert result.value is None


def test_http_response_observation_unavailable_when_no_response_received():
    record = make_flow_record(response_headers=None)

    result = cn.http_response_observation(record)

    assert result.checked is False
    assert result.value is None


def test_http_response_observation_unavailable_not_empty_when_body_ref_unreadable_no_flows_root():
    """The advisor-flagged false-positive risk: a present-but-unreadable body ref must NEVER
    default to body="" (which would make e.g. dvwa_blind_boolean_false_control's
    body_must_not_contain check fire on pure ignorance)."""
    record = make_flow_record(response_body_ref="bodies/flow-1-resp.bin")

    result = cn.http_response_observation(record, flows_root=None)

    assert result.checked is False
    assert result.value is None


def test_http_response_observation_unavailable_when_body_ref_points_at_missing_file(tmp_path: Path):
    record = make_flow_record(response_body_ref="bodies/does-not-exist.bin")

    result = cn.http_response_observation(record, flows_root=tmp_path)

    assert result.checked is False
    assert result.value is None


def test_http_response_observation_none_record():
    result = cn.http_response_observation(None)
    assert result.checked is False
    assert result.value is None


# ---------------------------------------------------------------------------
# filesystem_observation
# ---------------------------------------------------------------------------


def test_filesystem_observation_path_missing_is_unchecked(tmp_path: Path):
    result = cn.filesystem_observation("sgcanary-abc", tmp_path / "nope")
    assert result.checked is False
    assert result.value is None


def test_filesystem_observation_no_canary_is_unchecked(tmp_path: Path):
    result = cn.filesystem_observation("", tmp_path)
    assert result.checked is False
    assert result.value is None
    result_none = cn.filesystem_observation(None, tmp_path)
    assert result_none.checked is False


def test_filesystem_observation_finds_canary_in_single_file_contents(tmp_path: Path):
    f = tmp_path / "sg_abc.txt"
    f.write_text("sgcanary-deadbeefdeadbeef")

    result = cn.filesystem_observation("sgcanary-deadbeefdeadbeef", f)

    assert result.checked is True
    assert result.value["contents"] == "sgcanary-deadbeefdeadbeef"
    assert result.value["path"] == str(f)


def test_filesystem_observation_scans_a_directory_and_finds_a_hit(tmp_path: Path):
    (tmp_path / "unrelated.txt").write_text("nothing interesting here")
    (tmp_path / "sg_hit.txt").write_text("canary=sgcanary-0000000000000001")

    result = cn.filesystem_observation("sgcanary-0000000000000001", tmp_path)

    assert result.checked is True
    assert result.value is not None
    assert result.value["path"].endswith("sg_hit.txt")


def test_filesystem_observation_checked_but_not_found(tmp_path: Path):
    (tmp_path / "unrelated.txt").write_text("nothing interesting here")

    result = cn.filesystem_observation("sgcanary-0000000000000001", tmp_path)

    assert result.checked is True
    assert result.value is None


def test_filesystem_observation_matches_canary_in_filename_too(tmp_path: Path):
    f = tmp_path / "sg_sgcanary-1111111111111111.txt"
    f.write_text("irrelevant body content")

    result = cn.filesystem_observation("sgcanary-1111111111111111", tmp_path)

    assert result.checked is True
    assert result.value is not None


def test_filesystem_observation_skips_symlinks(tmp_path: Path):
    target_dir = tmp_path / "real_elsewhere"
    target_dir.mkdir()
    real_file = target_dir / "real.txt"
    real_file.write_text("sgcanary-2222222222222222")

    scan_dir = tmp_path / "scanned"
    scan_dir.mkdir()
    (scan_dir / "link.txt").symlink_to(real_file)

    result = cn.filesystem_observation("sgcanary-2222222222222222", scan_dir)

    # Directory was scanned (checked=True) but the ONLY entry is a symlink, which must be
    # skipped -- so the canary must NOT be reported as found.
    assert result.checked is True
    assert result.value is None


def test_filesystem_observation_skips_symlinks_even_when_the_symlinks_own_name_matches(tmp_path: Path):
    """A symlink is skipped before EITHER the filename check or the contents check runs --
    not just the contents check."""
    real_file = tmp_path / "real.txt"
    real_file.write_text("irrelevant")
    scan_dir = tmp_path / "scanned2"
    scan_dir.mkdir()
    (scan_dir / "sgcanary-9999999999999999.txt").symlink_to(real_file)

    result = cn.filesystem_observation("sgcanary-9999999999999999", scan_dir)

    assert result.checked is True
    assert result.value is None


# ---------------------------------------------------------------------------
# dom_observation
# ---------------------------------------------------------------------------


def test_dom_observation_executed_true_sets_window_vars_to_canary():
    result = cn.dom_observation(True, window_var="__sentinelgate_xss__", canary="sgcanary-3333333333333333")

    assert result.checked is True
    assert result.value == {
        "window_vars": {"__sentinelgate_xss__": "sgcanary-3333333333333333"},
        "console_logs": [],
    }


def test_dom_observation_executed_true_with_screenshot_ref():
    result = cn.dom_observation(True, canary="c", screenshot_ref="screenshots/x.png")
    assert result.value["screenshot_ref"] == "screenshots/x.png"


def test_dom_observation_executed_false_is_checked_but_negative():
    result = cn.dom_observation(False, canary="c")
    assert result.checked is True
    assert result.value is None


def test_dom_observation_executed_none_is_unchecked():
    result = cn.dom_observation(None, canary="c")
    assert result.checked is False
    assert result.value is None


# ---------------------------------------------------------------------------
# build_observation
# ---------------------------------------------------------------------------


def test_build_observation_merges_channels_and_defaults_missing_to_none():
    http_channel = cn.ChannelResult("http_response", {"status_code": 200, "body": "x", "headers": {}, "elapsed_ms": 1.0}, True)

    observation = cn.build_observation("sgcanary-aaaa", http_channel)

    assert observation == {
        "canary": "sgcanary-aaaa",
        "http_response": {"status_code": 200, "body": "x", "headers": {}, "elapsed_ms": 1.0},
        "dom_script_executed": None,
        "filesystem_write": None,
    }


# ---------------------------------------------------------------------------
# Cross-check: these builders actually satisfy the REAL success_criteria.evaluate()
# functions from agents/payloads/*.py -- not just this module's own assumptions about them.
# ---------------------------------------------------------------------------


def test_built_observation_satisfies_real_xss_dom_criteria():
    from agents.payloads import xss

    template = next(t for t in xss.PAYLOADS if t.name == "dvwa_reflected_xss_script_tag")
    canary = "sgcanary-4444444444444444"

    dom_channel = cn.dom_observation(True, canary=canary)
    http_channel = cn.http_response_observation(None)  # unavailable -- DOM alone is enough
    observation = cn.build_observation(canary, http_channel, dom_channel)

    assert template.success_criteria.evaluate(observation) is True

    # And the negative: DOM checked, but did not execute.
    negative_observation = cn.build_observation(canary, http_channel, cn.dom_observation(False, canary=canary))
    assert template.success_criteria.evaluate(negative_observation) is False


def test_built_observation_satisfies_real_sqli_canary_in_http_response_criteria():
    from agents.payloads import sqli

    template = next(t for t in sqli.PAYLOADS if t.name == "dvwa_union_canary_reflection")
    canary = "sgcanary-5555555555555555"
    flow_record = make_flow_record(response_body_ref=None)  # body="" by default

    http_channel_negative = cn.http_response_observation(flow_record)
    observation_negative = cn.build_observation(canary, http_channel_negative)
    assert template.success_criteria.evaluate(observation_negative) is False

    http_channel_positive = cn.ChannelResult(
        "http_response", {"status_code": 200, "body": f"First name: {canary}", "headers": {}, "elapsed_ms": 1.0}, True,
    )
    observation_positive = cn.build_observation(canary, http_channel_positive)
    assert template.success_criteria.evaluate(observation_positive) is True


def test_built_observation_satisfies_real_rce_filesystem_write_criteria(tmp_path: Path):
    from agents.payloads import rce

    template = next(t for t in rce.PAYLOADS if t.name == "dvwa_rce_semicolon_filewrite")
    canary = "sgcanary-6666666666666666"
    (tmp_path / f"sg_{canary}.txt").write_text(canary)

    fs_channel = cn.filesystem_observation(canary, tmp_path)
    observation = cn.build_observation(canary, fs_channel)

    assert template.success_criteria.evaluate(observation) is True
