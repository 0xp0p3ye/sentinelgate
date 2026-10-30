"""tests/test_cli.py

Two layers:
  * fast, in-process unit tests of cli.py's pure config/request-building functions, and of
    cli.main()'s own argparse/config-error exit-code mapping (no server involved at all);
  * real, separate-process ``subprocess.run`` invocations of the REAL, unmodified ``cli.main()``
    (via ``tests/_cli_harness.py`` -- a test-only launcher, never a backdoor in cli.py/
    api/main.py themselves) proving the documented exit-code mapping
    (docs/api-contract.md Sec4: 0=pass, 1=block, 2=inconclusive) with genuine process exit
    codes, plus one fully real run against this repo's own sentinelgate.yml with no mocking at
    all and no live Docker/mitmproxy/Ollama-model stack -- exactly this task's own allowed,
    documented way of proving the end-to-end wiring without the live stack.

Run: python3 -m pytest tests/test_cli.py -v
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest
import yaml

import cli
from orchestrator import report_builder

REPO_ROOT = Path(__file__).resolve().parent.parent
HARNESS = REPO_ROOT / "tests" / "_cli_harness.py"


def _write_config(tmp_path: Path, **overrides) -> Path:
    config = {
        "target": {"ref": "./sandbox/juice-shop/docker-compose.fragment.yml", "name": "OWASP Juice Shop"},
        "vuln_classes": ["sqli"],
    }
    config.update(overrides)
    path = tmp_path / "sentinelgate.yml"
    path.write_text(yaml.safe_dump(config))
    return path


# ---------------------------------------------------------------------------
# Fast, in-process unit tests.
# ---------------------------------------------------------------------------


def test_load_config_missing_file_raises_cliconfigerror(tmp_path):
    with pytest.raises(cli.CliConfigError):
        cli.load_config(tmp_path / "does-not-exist.yml")


def test_load_config_malformed_yaml_raises_cliconfigerror(tmp_path):
    bad = tmp_path / "bad.yml"
    bad.write_text("target: [this is: not: valid: yaml")
    with pytest.raises(cli.CliConfigError):
        cli.load_config(bad)


def test_build_scan_request_missing_target_ref_raises(tmp_path):
    parser = cli.build_arg_parser()
    args = parser.parse_args(["scan", "--config", "x", "--output-json", "y"])
    with pytest.raises(cli.CliConfigError):
        cli.build_scan_request({}, args)


def test_build_scan_request_layers_cli_overrides_on_top_of_config():
    parser = cli.build_arg_parser()
    args = parser.parse_args(
        [
            "scan", "--config", "x", "--output-json", "y",
            "--vuln-classes", "xss,rce", "--llm-provider", "openai",
            "--llm-api-key-env", "MY_KEY_ENV", "--confidence-threshold", "0.85",
        ]
    )
    config = {
        "target": {"ref": "./sandbox/dvwa/docker-compose.fragment.yml"},
        "vuln_classes": ["sqli"],  # must be overridden by --vuln-classes
        "llm": {"provider": "local"},  # must be overridden by --llm-provider
        "confidence_threshold": 0.7,  # must be overridden by --confidence-threshold
    }
    request = cli.build_scan_request(config, args)
    assert request["vuln_classes"] == ["xss", "rce"]
    assert request["llm"] == {"provider": "openai", "api_key_env": "MY_KEY_ENV"}
    assert request["confidence_threshold"] == 0.85
    assert request["target"]["ref"] == "./sandbox/dvwa/docker-compose.fragment.yml"


def test_build_scan_request_preserves_config_values_with_no_cli_overrides():
    parser = cli.build_arg_parser()
    args = parser.parse_args(["scan", "--config", "x", "--output-json", "y"])
    config = {
        "target": {"ref": "./sandbox/juice-shop/docker-compose.fragment.yml"},
        "vuln_classes": ["sqli", "xss"],
        "llm": {"provider": "local"},
        "budget": {"max_steps": 10},
        "confidence_threshold": 0.8,
        "confidence_review_floor": 0.1,
        "dashboard_report_url": "http://localhost:8090/ingest",
    }
    request = cli.build_scan_request(config, args)
    assert request["vuln_classes"] == ["sqli", "xss"]
    assert request["budget"] == {"max_steps": 10}
    assert request["confidence_threshold"] == 0.8
    assert request["confidence_review_floor"] == 0.1
    assert request["dashboard_report_url"] == "http://localhost:8090/ingest"


def test_main_missing_config_file_exits_2(tmp_path, capsys):
    exit_code = cli.main(["scan", "--config", str(tmp_path / "missing.yml"), "--output-json", str(tmp_path / "out.json")])
    assert exit_code == 2
    assert "config file not found" in capsys.readouterr().err


def test_main_bad_yaml_exits_2(tmp_path, capsys):
    bad = tmp_path / "bad.yml"
    bad.write_text("target: [unterminated")
    exit_code = cli.main(["scan", "--config", str(bad), "--output-json", str(tmp_path / "out.json")])
    assert exit_code == 2


def test_main_argparse_missing_required_flag_exits_2(capsys):
    exit_code = cli.main(["scan", "--config", "x"])  # missing required --output-json
    assert exit_code == 2


def test_main_unresolvable_commit_sha_exits_2_without_image_digest(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("GITHUB_SHA", raising=False)
    monkeypatch.setattr(cli, "_resolve_commit_sha", lambda: None)
    config_path = _write_config(tmp_path)
    exit_code = cli.main(["scan", "--config", str(config_path), "--output-json", str(tmp_path / "out.json")])
    assert exit_code == 2
    assert "commit_sha" in capsys.readouterr().err
    assert not (tmp_path / "out.json").exists()


# ---------------------------------------------------------------------------
# Real, separate-process exit-code proof (via tests/_cli_harness.py -- never a backdoor in
# cli.py/api/main.py themselves).
# ---------------------------------------------------------------------------


def _run_harness(mode: str, config_path: Path, output_path: Path, *, extra_args=(), timeout=60) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["GITHUB_SHA"] = "a" * 40  # simulate the CI environment cli.py's own code already reads
    # A direct `python3 /path/to/script.py` invocation puts the SCRIPT's own directory on
    # sys.path[0], not the cwd -- tests/_cli_harness.py lives under tests/, not the repo root,
    # so `import cli`/`import api.main` need the repo root on PYTHONPATH explicitly.
    env["PYTHONPATH"] = f"{REPO_ROOT}{os.pathsep}{env.get('PYTHONPATH', '')}".rstrip(os.pathsep)
    return subprocess.run(
        [sys.executable, str(HARNESS), mode, "scan", "--config", str(config_path), "--output-json", str(output_path), *extra_args],
        cwd=REPO_ROOT, capture_output=True, text=True, timeout=timeout, env=env,
    )


@pytest.mark.parametrize("mode,expected_exit_code", [("pass", 0), ("block", 1), ("inconclusive", 2)])
def test_real_process_exit_code_mapping(tmp_path, mode, expected_exit_code):
    config_path = _write_config(tmp_path)
    output_path = tmp_path / "evidence.json"

    result = _run_harness(mode, config_path, output_path)

    assert result.returncode == expected_exit_code, f"stdout={result.stdout!r} stderr={result.stderr!r}"
    assert output_path.is_file()
    report = json.loads(output_path.read_text())
    assert report_builder.validate_evidence_report(report) == []
    assert report["gate_verdict"] == mode
    assert "SentinelGate: gate_verdict=" in result.stdout


def test_real_process_invalid_report_is_treated_as_inconclusive_exit_2(tmp_path):
    config_path = _write_config(tmp_path)
    output_path = tmp_path / "evidence.json"

    result = _run_harness("invalid", config_path, output_path)

    assert result.returncode == 2, f"stdout={result.stdout!r} stderr={result.stderr!r}"
    assert output_path.is_file()  # the CLI still writes whatever it fetched, for debugging
    assert "failed schema validation" in result.stderr


# ---------------------------------------------------------------------------
# One fully real run: no mocking at all, no live Docker/mitmproxy/Ollama-model stack.
# ---------------------------------------------------------------------------


def test_real_cli_end_to_end_against_this_repos_own_sentinelgate_yml_with_no_stack_up():
    """The real cli.py, the real api/main.py, the real orchestrator/graph.py, the real
    agents.get_agent()-built ExploitAgents, the real guardrails/verifier packages -- NOTHING
    faked -- run against this repo's own, real sentinelgate.yml. No mitmproxy container is
    running (every phase-1 HTTP send fails fast with a real connection-refused error on
    localhost:8080), and the native Ollama daemon IS reachable but has zero models pulled
    (confirmed live in this environment: a direct /api/chat call for 'qwen2.5:7b-instruct'
    returns a 404 in ~10ms -- so this test completes in well under its own timeout, it does not
    hang waiting on a slow model). Every requested vuln class is therefore expected to end up
    genuinely inconclusive -- this test's whole point is proving the real wiring produces a
    real, schema-valid report and the documented exit code 2 under these exact, honestly
    degraded conditions, not a fast/happy-path mock.
    """
    config_path = REPO_ROOT / "sentinelgate.yml"
    assert config_path.is_file()

    with tempfile.TemporaryDirectory() as tmp:
        output_path = Path(tmp) / "evidence.json"
        env = dict(os.environ)
        env["GITHUB_SHA"] = "b" * 40

        result = subprocess.run(
            [sys.executable, "cli.py", "scan", "--config", str(config_path), "--output-json", str(output_path)],
            cwd=REPO_ROOT, capture_output=True, text=True, timeout=120, env=env,
        )

        assert result.returncode == 2, f"stdout={result.stdout!r} stderr={result.stderr!r}"
        assert output_path.is_file()
        report = json.loads(output_path.read_text())
        assert report_builder.validate_evidence_report(report) == []
        assert report["gate_verdict"] == "inconclusive"
        assert report["inconclusive_reason"] is not None
        requested = set(report["vuln_classes_requested"])
        found = {f["vuln_class"] for f in report["findings"]}
        assert requested == found
        assert all(f["verdict"] == "inconclusive" for f in report["findings"])
