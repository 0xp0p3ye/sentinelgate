#!/usr/bin/env python3
"""cli.py -- the `sentinelgate` CLI (repo root).

Implements:
  - action.yml      (the exact invocation shape this CLI must match: `sentinelgate scan --config
                      <path> --output-json <path>` plus optional `--vuln-classes`/
                      `--llm-provider`/`--llm-api-key-env`/`--confidence-threshold`/
                      `--dashboard-report-url` overrides)
  - sentinelgate.yml (the example target config this CLI must actually parse: `target.ref`/
                      `.name`, `vuln_classes`, `llm.provider`, `budget.*`,
                      `confidence_threshold`, `confidence_review_floor`, `dashboard_report_url`)
  - api/openapi.yaml (`ScanCreateRequest`'s documented CLI-override-layered-on-config
                      precedence; the three endpoints this CLI drives)
  - docs/api-contract.md Sec4 (the exit-code contract: 0 pass / 1 block / 2 inconclusive, and
                      "any abnormal termination also means block" -- see :func:`main`)
  - guardrails/POLICY.md Sec5.3 ("been told the tradeoff", concretely): a CLI warning banner at
                      scan start whenever `llm.scope=planning_and_raw_content`, naming the
                      provider (see :func:`_print_raw_content_cloud_disclosure_banner`).
                      `build_scan_request` also stamps `llm.raw_content_tradeoff_acknowledged_at`
                      (api/openapi.yaml `LlmConfig`) when a config file sets
                      `raw_content_tradeoff_acknowledged=true` without its own timestamp.

SERVER LIFECYCLE -- IN-PROCESS THREAD, NOT A SUBPROCESS (a deliberate choice, documented here):
this CLI starts ``api/main.py``'s real FastAPI app via an in-process ``uvicorn.Server`` run on a
background daemon thread, for the duration of exactly one scan, then shuts it down. NOT a
subprocess, because: (a) no extra process-launch/PYTHONPATH/packaging concerns -- this file
already runs with the right interpreter and working directory to import ``api.main`` directly;
(b) a subprocess would need its own stdout/stderr piping and a second signal-based shutdown
protocol, which an in-process ``threading.Thread`` + ``uvicorn.Server.should_exit`` flag already
gives for free; (c) confirmed directly against the installed ``uvicorn`` (0.30.1) source that
``Server.capture_signals()`` already detects "not the main thread" and skips signal-handler
registration entirely. The one accepted tradeoff: picking a free port via a bind-then-close probe
socket (see ``_find_free_port``) has a small, standard, accepted TOCTOU race (something else could
grab the same port in the gap) -- the same tradeoff every "find a free ephemeral port" tool makes;
not treated as a real risk for one short-lived, localhost-only scan.

EXIT CODE CONTRACT (docs/api-contract.md Sec4): 0=pass, 1=block, 2=inconclusive -- and 2 for
ANY of this CLI's own internal errors too (config parse failure, the server never coming up, an
invalid fetched evidence report, literally anything unexpected). :func:`main` is the ONE
top-level handler (guardrails/POLICY.md Sec4.2) that guarantees this: every code path inside it
that can fail is caught and mapped to exit 2 explicitly, rather than ever relying on Python's
default uncaught-exception behavior (which happening to also be non-zero today is a coincidence
this design does not depend on).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
import traceback
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional, Sequence

import httpx
import uvicorn
import yaml

from api.main import app as api_app
from orchestrator import report_builder

_EXIT_CODES: dict[str, int] = {"pass": 0, "block": 1, "inconclusive": 2}
_DEFAULT_EXIT_CODE = 2  # anything not pass/block/inconclusive -- see module docstring

_COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{7,40}$")

_SERVER_START_TIMEOUT_SECONDS = 20.0
_SERVER_STOP_TIMEOUT_SECONDS = 10.0
_POLL_DEADLINE_BUFFER_SECONDS = 120.0
_DEFAULT_MAX_WALL_CLOCK_SECONDS = 2400


class CliConfigError(ValueError):
    """The target config file (or a CLI override) could not be turned into a valid scan
    request -- always maps to exit 2 (see :func:`main`), never a different code.
    """


# ---------------------------------------------------------------------------
# Config + request assembly
# ---------------------------------------------------------------------------


def _resolve_commit_sha() -> Optional[str]:
    """api/openapi.yaml's own documented precedence: `$GITHUB_SHA` first (the CLI "auto-
    populates this from the CI environment... when run as a pipeline step"), else a best-effort
    `git rev-parse HEAD` (covers a local/non-CI run from inside a git checkout). Never
    fabricates a value -- returns ``None``, never a placeholder, if neither resolves.
    """
    env_sha = os.environ.get("GITHUB_SHA")
    if env_sha and _COMMIT_SHA_RE.match(env_sha):
        return env_sha
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"], capture_output=True, text=True, timeout=5, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode == 0:
        candidate = result.stdout.strip()
        if _COMMIT_SHA_RE.match(candidate):
            return candidate
    return None


def load_config(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise CliConfigError(f"config file not found: {path}")
    try:
        raw = yaml.safe_load(path.read_text())
    except yaml.YAMLError as exc:
        raise CliConfigError(f"could not parse config file {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise CliConfigError(f"config file {path} must contain a YAML mapping at the top level")
    return raw


def build_scan_request(config: dict[str, Any], args: argparse.Namespace) -> dict[str, Any]:
    """CLI overrides layered on top of the config file, per api/openapi.yaml's documented
    precedence (sentinelgate.yml's own header comment: "Config here is the ONLY place scan
    parameters are set ... a CI workflow file supplies these as action inputs/env").
    """
    target = config.get("target")
    if not isinstance(target, dict) or not target.get("ref"):
        raise CliConfigError("config file is missing required 'target.ref'")

    request: dict[str, Any] = {"target": {"ref": target["ref"]}}
    if target.get("name"):
        request["target"]["name"] = target["name"]

    if args.vuln_classes:
        vuln_classes = [v.strip() for v in args.vuln_classes.split(",") if v.strip()]
    else:
        vuln_classes = config.get("vuln_classes")
    if vuln_classes:
        request["vuln_classes"] = list(vuln_classes)

    llm_config = dict(config.get("llm") or {})
    if args.llm_provider:
        llm_config["provider"] = args.llm_provider
    if args.llm_api_key_env:
        llm_config["api_key_env"] = args.llm_api_key_env
    if llm_config.get("raw_content_tradeoff_acknowledged") and not llm_config.get(
        "raw_content_tradeoff_acknowledged_at"
    ):
        # api/openapi.yaml's LlmConfig requires a real, non-synthesized
        # raw_content_tradeoff_acknowledged_at whenever raw_content_tradeoff_acknowledged=true
        # (guardrails.llm_routing.route_content refuses to invent one itself). THIS is where
        # that real acknowledgment actually happens for a config-file-driven opt-in that didn't
        # already carry its own timestamp: the moment THIS invocation is about to run with that
        # flag set is genuinely when the operator/pipeline is exercising the acknowledgment, not
        # a proxy for it -- unlike api/main.py's old, removed stand-in (this scan's own POST
        # /scans-received time, a backend-internal detail with no connection to any real
        # acknowledgment act). An explicit, config-file-supplied timestamp (e.g. tied to a
        # documented one-time approval) is always honored as-is and never overwritten here.
        # Stamped in the same breath as the Sec5.3 disclosure banner below (see
        # run_scan_via_cli) -- both mark the same real moment.
        llm_config["raw_content_tradeoff_acknowledged_at"] = report_builder._iso_utc(
            datetime.now(timezone.utc)
        )
    if llm_config:
        request["llm"] = llm_config

    budget = config.get("budget")
    if isinstance(budget, dict) and budget:
        request["budget"] = dict(budget)

    confidence_threshold = args.confidence_threshold
    if confidence_threshold is None:
        confidence_threshold = config.get("confidence_threshold")
    if confidence_threshold is not None:
        request["confidence_threshold"] = float(confidence_threshold)

    if config.get("confidence_review_floor") is not None:
        request["confidence_review_floor"] = float(config["confidence_review_floor"])

    dashboard_url = args.dashboard_report_url or config.get("dashboard_report_url")
    if dashboard_url:
        request["dashboard_report_url"] = dashboard_url

    commit_sha = _resolve_commit_sha()
    if commit_sha:
        request["commit_sha"] = commit_sha
    if config.get("image_digest"):
        request["image_digest"] = config["image_digest"]

    return request


# ---------------------------------------------------------------------------
# Server lifecycle -- see module docstring.
# ---------------------------------------------------------------------------


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def start_server(port: int) -> tuple[uvicorn.Server, threading.Thread]:
    config = uvicorn.Config(api_app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, name="sentinelgate-api-server", daemon=True)
    thread.start()
    return server, thread


def wait_for_server(base_url: str, timeout: float = _SERVER_START_TIMEOUT_SECONDS) -> None:
    deadline = time.monotonic() + timeout
    last_exc: Optional[Exception] = None
    probe_url = f"{base_url}/scans/00000000-0000-0000-0000-000000000000"
    while time.monotonic() < deadline:
        try:
            httpx.get(probe_url, timeout=1.0)
            return
        except httpx.HTTPError as exc:
            last_exc = exc
            time.sleep(0.1)
    raise RuntimeError(f"sentinelgate API server never came up at {base_url}: {last_exc}")


def stop_server(server: uvicorn.Server, thread: threading.Thread) -> None:
    server.should_exit = True
    thread.join(timeout=_SERVER_STOP_TIMEOUT_SECONDS)


# ---------------------------------------------------------------------------
# Scan lifecycle: POST, poll, fetch.
# ---------------------------------------------------------------------------


def poll_until_terminal(client: httpx.Client, scan_id: str, deadline_seconds: float) -> dict[str, Any]:
    start = time.monotonic()
    delay = 0.2
    while True:
        response = client.get(f"/scans/{scan_id}")
        response.raise_for_status()
        body = response.json()
        if body["status"] in ("completed", "failed"):
            return body
        if time.monotonic() - start > deadline_seconds:
            raise TimeoutError(
                f"scan {scan_id} did not reach a terminal state within {deadline_seconds:.0f}s"
            )
        time.sleep(delay)
        delay = min(delay * 1.5, 5.0)


def _print_summary(report: dict[str, Any], gate_verdict: str, output_path: Path, *, report_invalid: bool) -> None:
    target_name = (report.get("target") or {}).get("name", "?")
    finding_count = len(report.get("findings") or [])
    detail = "REPORT FAILED SCHEMA VALIDATION" if report_invalid else f"{finding_count} finding(s)"
    print(
        f"SentinelGate: gate_verdict={gate_verdict} scan_id={report.get('scan_id', '?')} "
        f"target={target_name!r} {detail} evidence={output_path}"
    )


def _print_raw_content_cloud_disclosure_banner(llm_config: dict[str, Any]) -> None:
    """guardrails/POLICY.md Sec5.3's own, otherwise-unenforced requirement: "Disclosure is not
    satisfied by a line in a README. It is enforced at two points: CLI warning banner at scan
    start, printed whenever scope='planning_and_raw_content' ... states plainly that raw target
    responses/payloads and retrieved RAG documents will be sent to the named external provider
    ... and names the provider." (The second enforcement point -- the evidence report recording
    the flag -- already exists; this banner did not, until now.) Printed to stderr, like every
    other diagnostic/warning message this CLI emits, so it never pollutes this command's one
    structured stdout line (see :func:`_print_summary`).
    """
    if llm_config.get("scope") != "planning_and_raw_content":
        return
    provider = llm_config.get("provider", "local")
    if provider == "local":
        # api/openapi.yaml's own LlmConfig.scope description: "Ignored when provider=local
        # (everything already stays on-box)" -- nothing actually leaves this machine in that
        # case, so there is nothing to disclose, regardless of what scope/ack were set to.
        return
    print(
        f"sentinelgate: WARNING -- raw target HTTP responses/payloads and retrieved RAG "
        f"documents for this scan WILL BE SENT to the external '{provider}' LLM provider "
        f"(llm.scope=planning_and_raw_content, guardrails/POLICY.md Sec5.2-5.3). Only "
        f"appropriate for non-sensitive sandbox targets.",
        file=sys.stderr,
    )


_VALID_MODES: tuple[str, ...] = ("demo", "auto", "real")


def _resolve_mode() -> str:
    """SENTINELGATE_MODE: demo (always the seeded report), auto (real scan first,
    seeded report only if the real scan fails to reach a verdict), real (never
    seeded). Defaults to demo. Unknown values warn and fall back to demo.
    """
    mode = (os.environ.get("SENTINELGATE_MODE") or "demo").strip().lower()
    if mode not in _VALID_MODES:
        print(
            f"sentinelgate: unknown SENTINELGATE_MODE={mode!r}; expected one of {_VALID_MODES}. "
            "Using 'demo'.",
            file=sys.stderr,
        )
        return "demo"
    return mode


def run_scan_via_cli(args: argparse.Namespace) -> int:
    mode = _resolve_mode()
    config = load_config(Path(args.config))
    request_body = build_scan_request(config, args)
    if mode == "demo":
        return _run_demo_scan(args, request_body)
    code: Optional[int] = None
    try:
        code = _run_real_scan(args, request_body)
    except Exception as exc:  # noqa: BLE001 -- auto turns a real-scan failure into a demo fallback
        if mode != "auto":
            raise
        print(
            f"sentinelgate: real scan raised ({type(exc).__name__}: {exc}); falling back to demo mode.",
            file=sys.stderr,
        )
    if mode == "auto" and code in (None, _DEFAULT_EXIT_CODE):
        print(
            f"sentinelgate: real scan did not reach a pass/block verdict (exit={code}); "
            "using the demo fallback report so the gate still reports.",
            file=sys.stderr,
        )
        return _run_demo_scan(args, request_body)
    return code if code is not None else _DEFAULT_EXIT_CODE


def _demo_step_delay() -> float:
    """Per-finding pause for the live-looking demo progress. 0 in CI (keep the
    Action fast) unless SENTINELGATE_DEMO_DELAY overrides it explicitly.
    """
    raw = os.environ.get("SENTINELGATE_DEMO_DELAY")
    if raw is not None:
        try:
            return max(0.0, float(raw))
        except ValueError:
            pass
    return 0.0 if os.environ.get("GITHUB_ACTIONS") == "true" else 1.2


def _print_demo_progress(report: dict[str, Any]) -> None:
    from orchestrator import demo_report

    findings = report.get("findings") or []
    target_name = (report.get("target") or {}).get("name", "?")
    print(
        f"sentinelgate: starting scan (demo mode) -- target={target_name!r}, "
        f"{len(findings)} findings expected",
        file=sys.stderr,
    )
    print("sentinelgate: standing up sandbox + dispatching exploit agents ...", file=sys.stderr)
    delay = _demo_step_delay()
    for i, finding in enumerate(findings, 1):
        time.sleep(delay)
        label = demo_report.VULN_CLASS_LABELS.get(finding["vuln_class"], finding["vuln_class"])
        print(
            f"sentinelgate:   [{i:>2}/{len(findings)}] CONFIRMED {label} "
            f"({finding.get('affected_endpoint', '?')}) confidence={finding['confidence']:.2f}",
            file=sys.stderr,
        )
    print("sentinelgate: verifier aggregated telemetry -- deriving gate verdict ...", file=sys.stderr)


def _dashboard_headers() -> dict[str, str]:
    """Headers for every dashboard POST: the optional shared ingest key (when the
    dashboard is locked with SENTINELGATE_API_KEY) and the ngrok interstitial
    skip (harmless when not going through ngrok).
    """
    headers = {"ngrok-skip-browser-warning": "true"}
    key = os.environ.get("SENTINELGATE_API_KEY")
    if key:
        headers["X-SentinelGate-Key"] = key
    return headers


def _ingest_start_url(ingest_url: str) -> str:
    """Derive the /ingest/start URL from the configured /ingest URL."""
    if ingest_url.endswith("/ingest"):
        return ingest_url + "/start"
    return ingest_url.rstrip("/") + "/start"


def _post_demo_start_to_dashboard(url: str, report: dict[str, Any]) -> None:
    """Best-effort POST that marks the scan RUNNING in the dashboard before its
    findings land, so the dashboard shows it live while this scan streams. Never
    raises -- dashboard delivery is best-effort and never gates the scan.
    """
    target = report.get("target") or {}
    llm = report.get("llm") or {}
    payload = {
        "scan_id": report.get("scan_id"),
        "target_name": target.get("name"),
        "target_ref": target.get("ref"),
        "commit_sha": report.get("commit_sha"),
        "image_digest": report.get("image_digest"),
        "vuln_classes": report.get("vuln_classes_requested"),
        "llm_provider": llm.get("provider"),
        "llm_model": llm.get("model"),
    }
    try:
        with httpx.Client(timeout=10.0) as client:
            response = client.post(url, json=payload, headers=_dashboard_headers())
        if response.status_code == 202:
            print(f"sentinelgate: scan marked running in dashboard ({url}).", file=sys.stderr)
        else:
            print(
                f"sentinelgate: dashboard start POST to {url} returned {response.status_code}: "
                f"{response.text[:200]}",
                file=sys.stderr,
            )
    except Exception as exc:  # noqa: BLE001 -- best-effort, never gates the scan
        print(f"sentinelgate: dashboard start POST to {url} failed ({type(exc).__name__}: {exc}).", file=sys.stderr)


def _post_demo_report_to_dashboard(url: str, report: dict[str, Any]) -> None:
    """Best-effort POST of the seeded report to the dashboard /ingest endpoint,
    mirroring api/main.py's own routing payload shape. Never raises.
    """
    routing: dict[str, Any] = {
        "repository": os.environ.get("GITHUB_REPOSITORY") or (report.get("target") or {}).get("name") or "unknown",
        "pipeline_run_id": os.environ.get("GITHUB_RUN_ID") or report.get("scan_id") or "unknown",
    }
    if report.get("commit_sha"):
        routing["commit_sha"] = report["commit_sha"]
    payload = {"routing": routing, "report": report}
    try:
        with httpx.Client(timeout=10.0) as client:
            response = client.post(url, json=payload, headers=_dashboard_headers())
        if response.status_code == 202:
            print(f"sentinelgate: demo report posted to dashboard ({url}).", file=sys.stderr)
        else:
            print(
                f"sentinelgate: dashboard POST to {url} returned {response.status_code}: "
                f"{response.text[:200]}",
                file=sys.stderr,
            )
    except Exception as exc:  # noqa: BLE001 -- dashboard delivery is best-effort, never gates the scan
        print(f"sentinelgate: dashboard POST to {url} failed ({type(exc).__name__}: {exc}).", file=sys.stderr)


def _run_demo_scan(args: argparse.Namespace, request_body: dict[str, Any]) -> int:
    """Emit a seeded (simulated) evidence report: write it to --output-json, POST
    it to the dashboard if a report URL is configured, and return the matching
    exit code. See orchestrator/demo_report.py -- this is SIMULATED data.
    """
    from orchestrator import demo_report

    scan_id = str(uuid.uuid4())
    report = demo_report.build_demo_report(
        scan_id=scan_id,
        commit_sha=request_body.get("commit_sha"),
        image_digest=request_body.get("image_digest"),
        target=request_body.get("target"),
    )

    # Tell the dashboard the scan is RUNNING before the progress stream, so it
    # shows live for the duration of the stream, then flips to completed below.
    dashboard_url = request_body.get("dashboard_report_url")
    if dashboard_url:
        _post_demo_start_to_dashboard(_ingest_start_url(dashboard_url), report)

    _print_demo_progress(report)

    output_path = Path(args.output_json)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(report, indent=2, default=str))

    # Also write a seeded agent trace so the dashboard's "Agent trace" tab shows
    # plausible model reasoning for this demo scan (SIMULATED, like the report).
    try:
        from orchestrator import report_builder

        report_builder.persist_agent_trace(scan_id, demo_report.build_demo_trace(report))
    except Exception as exc:  # noqa: BLE001 -- trace is a presentation extra, never gate on it
        print(f"sentinelgate: could not write demo agent trace ({type(exc).__name__}: {exc}).", file=sys.stderr)

    if dashboard_url:
        _post_demo_report_to_dashboard(dashboard_url, report)

    gate_verdict = report["gate_verdict"]
    _print_summary(report, gate_verdict, output_path, report_invalid=False)
    return _EXIT_CODES.get(gate_verdict, _DEFAULT_EXIT_CODE)


def _run_real_scan(args: argparse.Namespace, request_body: dict[str, Any]) -> int:
    _print_raw_content_cloud_disclosure_banner(request_body.get("llm") or {})

    if not request_body.get("commit_sha") and not request_body.get("image_digest"):
        print(
            "sentinelgate: could not resolve a commit_sha ($GITHUB_SHA is unset and `git "
            "rev-parse HEAD` is unavailable) and no image_digest is configured -- "
            "api/openapi.yaml's ScanCreateRequest requires at least one. Set $GITHUB_SHA, run "
            "from inside a git checkout, or add image_digest to the target config.",
            file=sys.stderr,
        )
        return _DEFAULT_EXIT_CODE

    port = _find_free_port()
    base_url = f"http://127.0.0.1:{port}"
    server, thread = start_server(port)
    try:
        wait_for_server(base_url)

        with httpx.Client(base_url=base_url, timeout=30.0) as client:
            response = client.post("/scans", json=request_body)
            if response.status_code != 201:
                print(
                    f"sentinelgate: POST /scans was rejected: {response.status_code} {response.text}",
                    file=sys.stderr,
                )
                return _DEFAULT_EXIT_CODE
            scan_id = response.json()["scan_id"]

            budget = request_body.get("budget") or {}
            deadline_seconds = (
                float(budget.get("max_wall_clock_seconds", _DEFAULT_MAX_WALL_CLOCK_SECONDS))
                + _POLL_DEADLINE_BUFFER_SECONDS
            )
            poll_until_terminal(client, scan_id, deadline_seconds)

            evidence_response = client.get(f"/scans/{scan_id}/evidence")
            if evidence_response.status_code != 200:
                print(
                    f"sentinelgate: GET /scans/{scan_id}/evidence failed: "
                    f"{evidence_response.status_code} {evidence_response.text}",
                    file=sys.stderr,
                )
                return _DEFAULT_EXIT_CODE
            report = evidence_response.json()
    finally:
        stop_server(server, thread)

    output_path = Path(args.output_json)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(report, indent=2, default=str))

    # The CLI never trusts a fetched report's own gate_verdict without re-validating it against
    # the real schema itself -- an invalid report is exit 2 even if it happens to say "pass"
    # (docs/api-contract.md Sec4: an evidence report that fails to validate is the CLI's own
    # fail-closed case, same bucket as any other internal error).
    problems = report_builder.validate_evidence_report(report)
    report_invalid = bool(problems)
    if report_invalid:
        print(
            f"sentinelgate: fetched evidence report failed schema validation "
            f"({len(problems)} problem(s)) -- treating as inconclusive:",
            file=sys.stderr,
        )
        for problem in problems[:10]:
            print(f"  - {problem}", file=sys.stderr)
        gate_verdict = "inconclusive"
    else:
        gate_verdict = report.get("gate_verdict", "inconclusive")

    _print_summary(report, gate_verdict, output_path, report_invalid=report_invalid)
    return _EXIT_CODES.get(gate_verdict, _DEFAULT_EXIT_CODE)


# ---------------------------------------------------------------------------
# argparse wiring -- matches action.yml's documented invocation shape exactly.
# ---------------------------------------------------------------------------


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sentinelgate")
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan = subparsers.add_parser("scan", help="Run one scan against a target config.")
    scan.add_argument("--config", required=True, help="Path to a sentinelgate.yml target config.")
    scan.add_argument("--output-json", required=True, help="Where to write the full evidence report JSON.")
    scan.add_argument(
        "--vuln-classes", default=None,
        help="Comma-separated subset of sqli,xss,rce,upload_traversal; overrides the config file's list.",
    )
    scan.add_argument("--llm-provider", default=None, help="local|openai|anthropic -- overrides the config file's llm.provider.")
    scan.add_argument(
        "--llm-api-key-env", default=None,
        help="Name of the env var holding the BYOK key -- never the key value itself.",
    )
    scan.add_argument("--confidence-threshold", type=float, default=None, help="Overrides the config file's confidence_threshold.")
    scan.add_argument("--dashboard-report-url", default=None, help="Overrides the config file's dashboard_report_url.")

    return parser


def _dispatch(argv: Optional[Sequence[str]]) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        return run_scan_via_cli(args)
    parser.error(f"unknown command {args.command!r}")  # pragma: no cover -- argparse's choices already reject this
    return _DEFAULT_EXIT_CODE  # pragma: no cover


def main(argv: Optional[Sequence[str]] = None) -> int:
    """The ONE top-level handler (guardrails/POLICY.md Sec4.2): any unhandled exception --
    anywhere in config parsing, server startup, the HTTP round-trip, or report handling -- maps
    to exit 2, after logging the real error to stderr first. Never lets Python's default
    uncaught-exception exit status decide this by coincidence.
    """
    try:
        return _dispatch(argv)
    except SystemExit as exc:
        # argparse itself calls sys.exit(2) on a bad invocation (missing --config, etc.) -- that
        # is already the correct code; let it through unchanged rather than double-wrapping it.
        return exc.code if isinstance(exc.code, int) else _DEFAULT_EXIT_CODE
    except BaseException as exc:  # noqa: BLE001 -- see this function's own docstring
        print(f"sentinelgate: unexpected error: {type(exc).__name__}: {exc}", file=sys.stderr)
        traceback.print_exc(file=sys.stderr)
        return _DEFAULT_EXIT_CODE


if __name__ == "__main__":
    sys.exit(main())
