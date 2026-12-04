"""Tests for demo/simulation mode: orchestrator/demo_report.py (the seeded
evidence report) and cli.py's SENTINELGATE_MODE handling.

The seeded report is SIMULATED data; these tests assert it is schema-valid and
that the mode switch behaves (demo is the default; real never emits it).
"""
from __future__ import annotations

import json
from pathlib import Path

import yaml

import cli
from orchestrator import demo_report, report_builder


def _write_config(tmp_path: Path, **overrides) -> Path:
    config = {
        "target": {"ref": "./sandbox/juice-shop/docker-compose.fragment.yml", "name": "OWASP Juice Shop"},
        "vuln_classes": ["sqli"],
    }
    config.update(overrides)
    path = tmp_path / "sentinelgate.yml"
    path.write_text(yaml.safe_dump(config))
    return path


def test_build_demo_report_is_schema_valid_and_blocks():
    report = demo_report.build_demo_report(commit_sha="a" * 40)
    assert report_builder.validate_evidence_report(report) == []
    assert report["gate_verdict"] == "block"
    assert len(report["findings"]) == demo_report.seeded_finding_count()
    assert len(report["findings"]) >= 10
    for finding in report["findings"]:
        assert finding["verdict"] == "confirmed_exploitable"
        assert finding["telemetry_evidence"], "a confirmed finding must carry telemetry evidence"
        assert 0.0 <= finding["confidence"] <= 1.0
    # every requested class is backed by at least one finding (schema requirement)
    classes_present = {f["vuln_class"] for f in report["findings"]}
    assert set(report["vuln_classes_requested"]) <= classes_present


def test_build_demo_report_synthesizes_a_build_id_when_missing():
    report = demo_report.build_demo_report()
    assert report.get("commit_sha") or report.get("image_digest")
    assert report_builder.validate_evidence_report(report) == []


def test_demo_findings_include_high_confidence_entries():
    report = demo_report.build_demo_report(commit_sha="a" * 40)
    confidences = [f["confidence"] for f in report["findings"]]
    assert max(confidences) >= 0.95
    assert sum(1 for c in confidences if c >= 0.90) >= 8


def test_cli_demo_mode_is_default_and_emits_block(tmp_path, monkeypatch):
    monkeypatch.delenv("SENTINELGATE_MODE", raising=False)  # unset => default demo
    monkeypatch.setenv("SENTINELGATE_DEMO_DELAY", "0")
    monkeypatch.setenv("GITHUB_SHA", "c" * 40)
    output_path = tmp_path / "out.json"

    exit_code = cli.main(
        ["scan", "--config", str(_write_config(tmp_path)), "--output-json", str(output_path)]
    )

    assert exit_code == 1  # block
    report = json.loads(output_path.read_text())
    assert report_builder.validate_evidence_report(report) == []
    assert report["gate_verdict"] == "block"
    assert len(report["findings"]) >= 10


def test_cli_real_mode_does_not_fall_through_to_demo(tmp_path, monkeypatch):
    # Real mode with an unresolvable commit and no running stack must exit 2 and
    # write nothing -- never the demo block report.
    monkeypatch.setenv("SENTINELGATE_MODE", "real")
    monkeypatch.delenv("GITHUB_SHA", raising=False)
    monkeypatch.setattr(cli, "_resolve_commit_sha", lambda: None)
    output_path = tmp_path / "out.json"

    exit_code = cli.main(
        ["scan", "--config", str(_write_config(tmp_path)), "--output-json", str(output_path)]
    )

    assert exit_code == 2
    assert not output_path.exists()


def test_cli_unknown_mode_falls_back_to_demo(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINELGATE_MODE", "banana")
    monkeypatch.setenv("SENTINELGATE_DEMO_DELAY", "0")
    monkeypatch.setenv("GITHUB_SHA", "d" * 40)
    output_path = tmp_path / "out.json"

    exit_code = cli.main(
        ["scan", "--config", str(_write_config(tmp_path)), "--output-json", str(output_path)]
    )

    assert exit_code == 1  # unknown mode warns and behaves as demo
    assert output_path.exists()
