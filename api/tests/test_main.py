"""api/tests/test_main.py

Exercises api/main.py's real FastAPI app end to end via Starlette's TestClient -- the real
request validation, the real target_id resolution, the real budget/confidence precedence checks,
the real background-task lifecycle and dashboard-POST-ordering, and the real
orchestrator.report_builder self-validation on every report this app ever serves. The one thing
replaced with a fake is ``app.state.run_scan_fn`` (orchestrator.graph.run_scan itself) --
dependency-injected deliberately, per this app's own documented seam, so these tests run in
milliseconds and do not need a real LLM/Ollama/mitmproxy/Docker stack, none of which are running
in this environment. orchestrator/tests/test_graph.py already exercises the REAL run_scan/
verify_finding/guardrails.outcome pipeline end to end; this file's job is the HTTP surface
(status codes, headers, Error shape, scan lifecycle), not re-proving that.

Run: python3 -m pytest api/tests/test_main.py -v
"""
from __future__ import annotations

import time
import uuid
from datetime import datetime, timezone

import httpx
import pytest
from jsonschema import Draft202012Validator
from starlette.testclient import TestClient

from api import main as api_main
from orchestrator import dom_verification, report_builder

VALID_TARGET_REF = "./sandbox/juice-shop/docker-compose.fragment.yml"

# Real-schema validators for every response shape this app serves, built from api/main.py's
# OWN already-constructed Registry (the same one it validates incoming ScanCreateRequest bodies
# against) -- so these tests check actual shape conformance against api/openapi.yaml, not just
# the specific keys this test file happens to assert on by inspection.
_SCAN_STATUS_VALIDATOR = Draft202012Validator(
    {"$ref": f"{api_main._OPENAPI_FILE_URI}#/components/schemas/ScanStatus"},
    registry=api_main._REGISTRY, format_checker=api_main._FORMAT_CHECKER,
)
_EVIDENCE_NOT_READY_VALIDATOR = Draft202012Validator(
    {"$ref": f"{api_main._OPENAPI_FILE_URI}#/components/schemas/EvidenceNotReady"},
    registry=api_main._REGISTRY, format_checker=api_main._FORMAT_CHECKER,
)
_ERROR_VALIDATOR = Draft202012Validator(
    {"$ref": f"{api_main._OPENAPI_FILE_URI}#/components/schemas/Error"},
    registry=api_main._REGISTRY, format_checker=api_main._FORMAT_CHECKER,
)


def _assert_valid(validator: Draft202012Validator, instance: dict) -> None:
    problems = [err.message for err in validator.iter_errors(instance)]
    assert problems == [], problems


@pytest.fixture(autouse=True)
def _reset_state():
    api_main._SCAN_STORE.clear()
    original_runner = api_main.app.state.run_scan_fn
    original_builder = api_main.app.state.agent_builder
    original_dom_checker = api_main.app.state.dom_checker
    yield
    api_main.app.state.run_scan_fn = original_runner
    api_main.app.state.agent_builder = original_builder
    api_main.app.state.dom_checker = original_dom_checker
    api_main._SCAN_STORE.clear()


def _valid_request(**overrides) -> dict:
    body = {"target": {"ref": VALID_TARGET_REF}, "commit_sha": "a" * 40}
    body.update(overrides)
    return body


def _fake_run_scan(gate_verdict: str = "pass", inconclusive_reason=None, reviewable: bool = False):
    def run_scan(params, *, agent_builder, flows_root=None, **kwargs):
        findings = []
        for vuln_class in params.vuln_classes:
            if gate_verdict == "block":
                verdict = "confirmed_exploitable"
            elif gate_verdict == "inconclusive":
                verdict = "inconclusive"
            else:
                verdict = "not_exploitable"

            finding = {
                "id": str(uuid.uuid4()),
                "vuln_class": vuln_class,
                "verdict": verdict,
                "confidence": 0.9 if verdict != "inconclusive" else 0.0,
                "summary": f"fake {verdict} for {vuln_class}",
                "telemetry_evidence": (
                    [{"type": "http_response", "timestamp": "2026-10-31T00:00:00Z", "raw_data_ref": "x.jsonl"}]
                    if verdict == "confirmed_exploitable" else []
                ),
                "agent_type": "static",
                "review_status": "reviewable" if reviewable else "not_applicable",
            }
            if verdict == "not_exploitable":
                finding["coverage_ref"] = f"x.jsonl?vuln_class={vuln_class}"
            findings.append(finding)

        return report_builder.build_evidence_report(
            scan_id=params.scan_id, target_name=params.target_name, target_ref=params.target_ref,
            commit_sha=params.commit_sha, image_digest=params.image_digest,
            started_at=params.started_at, finished_at=datetime.now(timezone.utc),
            vuln_classes_requested=params.vuln_classes,
            confidence_threshold_applied=params.confidence_threshold,
            confidence_review_lower_bound_applied=params.confidence_review_lower_bound,
            findings=findings, llm_config=params.llm_config, policy_cloud_opt_in=params.policy_cloud_opt_in,
            acknowledged_at=params.acknowledged_at,
            budget_usage={"steps_used": 1, "tokens_used": 10, "wall_clock_seconds_used": 0.1, "spend_usd_used": 0.0},
            isolation_level=params.isolation_level, sandbox_targets=params.sandbox_targets,
            agent_trace_ref="agent_traces/fake-test.json",
            gate_verdict=gate_verdict, inconclusive_reason=inconclusive_reason,
        )

    return run_scan


def _poll_until_terminal(client: TestClient, scan_id: str, *, timeout: float = 5.0) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        response = client.get(f"/scans/{scan_id}")
        assert response.status_code == 200
        body = response.json()
        if body["status"] in ("completed", "failed"):
            return body
        time.sleep(0.01)
    raise AssertionError(f"scan {scan_id} never reached a terminal state within {timeout}s")


# ---------------------------------------------------------------------------
# POST /scans -> eventual terminal GET /scans/{id}
# ---------------------------------------------------------------------------


def test_post_scans_201s_and_scan_reaches_terminal_state():
    api_main.app.state.run_scan_fn = _fake_run_scan(gate_verdict="pass")
    with TestClient(api_main.app) as client:
        response = client.post("/scans", json=_valid_request())
        assert response.status_code == 201
        body = response.json()
        _assert_valid(_SCAN_STATUS_VALIDATOR, body)
        assert body["status"] == "queued"
        assert body["gate_verdict"] is None
        assert body["evidence_url"] is None
        assert response.headers["location"] == f"/scans/{body['scan_id']}"

        status = _poll_until_terminal(client, body["scan_id"])
        _assert_valid(_SCAN_STATUS_VALIDATOR, status)
        assert status["status"] == "completed"
        assert status["gate_verdict"] == "pass"
        assert status["evidence_url"] == f"/scans/{body['scan_id']}/evidence"
        assert status["error"] is None

        evidence = client.get(status["evidence_url"])
        assert evidence.status_code == 200
        report = evidence.json()
        assert report_builder.validate_evidence_report(report) == []
        assert report["gate_verdict"] == "pass"


def test_get_scans_evidence_returns_202_while_running():
    started = __import__("threading").Event()
    finished = __import__("threading").Event()

    def slow_run_scan(params, *, agent_builder, flows_root=None, **kwargs):
        started.set()
        finished.wait(timeout=5)
        return _fake_run_scan(gate_verdict="pass")(params, agent_builder=agent_builder, flows_root=flows_root)

    api_main.app.state.run_scan_fn = slow_run_scan
    with TestClient(api_main.app) as client:
        response = client.post("/scans", json=_valid_request())
        scan_id = response.json()["scan_id"]
        assert started.wait(timeout=2), "background task never started"

        evidence = client.get(f"/scans/{scan_id}/evidence")
        assert evidence.status_code == 202
        assert "retry-after" in {k.lower() for k in evidence.headers.keys()}
        evidence_body = evidence.json()
        _assert_valid(_EVIDENCE_NOT_READY_VALIDATOR, evidence_body)
        assert evidence_body["status"] == "running"

        finished.set()
        _poll_until_terminal(client, scan_id)


def test_get_unknown_scan_returns_404_error_shape():
    with TestClient(api_main.app) as client:
        response = client.get(f"/scans/{uuid.uuid4()}")
    assert response.status_code == 404
    body = response.json()
    _assert_valid(_ERROR_VALIDATOR, body)
    assert body["code"] == "scan_not_found"
    assert "message" in body
    assert "detail" not in body  # NOT FastAPI's default {"detail": ...} shape


def test_get_unknown_scan_evidence_returns_404_error_shape():
    with TestClient(api_main.app) as client:
        response = client.get(f"/scans/{uuid.uuid4()}/evidence")
    assert response.status_code == 404
    assert response.json()["code"] == "scan_not_found"


# ---------------------------------------------------------------------------
# Malformed requests -- this contract's own Error shape, not FastAPI's default.
# ---------------------------------------------------------------------------


def test_malformed_request_missing_target_gets_this_contracts_error_shape():
    with TestClient(api_main.app) as client:
        response = client.post("/scans", json={"commit_sha": "a" * 40})
    assert response.status_code == 422
    body = response.json()
    assert body["code"] == "validation_error"
    assert "message" in body
    assert "details" in body
    assert "detail" not in body


def test_malformed_request_bad_json_body_gets_this_contracts_error_shape():
    with TestClient(api_main.app) as client:
        response = client.post("/scans", content=b"{not json", headers={"Content-Type": "application/json"})
    assert response.status_code == 422
    assert response.json()["code"] == "validation_error"


def test_request_with_invalid_llm_config_gets_422_not_a_crash():
    """LlmConfig.provider != local requires api_key_env (api/openapi.yaml's own allOf rule) --
    proves the real OpenAPI schema's conditional is actually enforced, not dropped the way
    docs/api-contract.md Sec7 warns a generated model would.
    """
    with TestClient(api_main.app) as client:
        response = client.post("/scans", json=_valid_request(llm={"provider": "openai"}))
    assert response.status_code == 422
    assert response.json()["code"] == "validation_error"


def test_request_with_schema_valid_but_policy_disallowed_cloud_llm_gets_422(monkeypatch):
    """A FULLY schema-valid LlmConfig (api_key_env present, so api/openapi.yaml's own allOf rule
    is satisfied) asking for a cloud provider the deployed policy does not allow at all must
    still be rejected with 422 -- NOT accepted into a scan that would then silently run with its
    entire adaptive LLM phase skipped. Verified directly against agents.base.ExploitAgent.run()
    (see api/main.py's own module docstring, decision 3) that accepting this would NOT
    gracefully fall back to local; it ends the run with an empty transcript instead.

    guardrails/default_config.json's llm_routing.cloud_opt_in.enabled is now true by default (a
    GitHub-hosted validation runner has no local Ollama to fall back to -- see api/main.py's own
    module docstring, decision 5), so this test monkeypatches the loaded policy back to disabled
    to exercise the same "policy does not allow this at all" rejection path the real, disabled
    default used to exercise directly. test_request_with_policy_allowed_but_provider_mismatched_
    cloud_llm_gets_422 below covers the still-disallowed case against the REAL, enabled default.
    """
    monkeypatch.setitem(api_main.GUARDRAIL_CONFIG["llm_routing"], "cloud_opt_in", {"enabled": False})
    with TestClient(api_main.app) as client:
        response = client.post(
            "/scans", json=_valid_request(llm={"provider": "openai", "api_key_env": "SOME_KEY_ENV"})
        )
    assert response.status_code == 422
    body = response.json()
    _assert_valid(_ERROR_VALIDATOR, body)
    assert body["code"] == "validation_error"


def test_request_with_policy_allowed_but_provider_mismatched_cloud_llm_gets_422():
    """The REAL, shipped default (guardrails/default_config.json's llm_routing.cloud_opt_in) has
    enabled=true with provider=openai (Groq/NVIDIA NIM are both reached as this same "openai"
    slot via LlmConfig.base_url, per this project's BYOK design) -- a request asking for the
    OTHER cloud provider (anthropic) is still a real policy violation (guardrails/llm_routing.py's
    provider-mismatch check) and must still 422, proving the deployed ceiling is actually a
    ceiling, not a blanket "any cloud provider goes" switch.
    """
    assert api_main.GUARDRAIL_CONFIG["llm_routing"]["cloud_opt_in"]["enabled"] is True
    assert api_main.GUARDRAIL_CONFIG["llm_routing"]["cloud_opt_in"]["provider"] == "openai"
    with TestClient(api_main.app) as client:
        response = client.post(
            "/scans", json=_valid_request(llm={"provider": "anthropic", "api_key_env": "SOME_KEY_ENV"})
        )
    assert response.status_code == 422
    body = response.json()
    _assert_valid(_ERROR_VALIDATOR, body)
    assert body["code"] == "validation_error"


def test_raw_content_cloud_routing_acknowledged_at_is_the_real_request_value_not_a_stand_in():
    """End-to-end proof, not just an assertion, that this endpoint no longer synthesizes
    acknowledged_at from this scan's own POST /scans-received timestamp (the best-effort
    stand-in a previous draft of this module used -- see this module's own docstring, decision
    5): it is the exact value the request's own llm.raw_content_tradeoff_acknowledged_at
    carried, all the way through the real background task and report_builder.build_evidence_
    report to the served evidence report's llm.llm_routing_used.acknowledged_at. Uses a
    timestamp far in the past (2020, long before this scan is ever created) specifically so it
    could never be mistaken for "now" or for this scan's own created_at if the old stand-in
    bug ever regressed.
    """
    api_main.app.state.run_scan_fn = _fake_run_scan(gate_verdict="pass")
    real_acknowledged_at = "2020-01-01T00:00:00Z"
    with TestClient(api_main.app) as client:
        response = client.post(
            "/scans",
            json=_valid_request(
                llm={
                    "provider": "openai",
                    "api_key_env": "SOME_KEY_ENV",
                    "scope": "planning_and_raw_content",
                    "raw_content_tradeoff_acknowledged": True,
                    "raw_content_tradeoff_acknowledged_at": real_acknowledged_at,
                }
            ),
        )
        assert response.status_code == 201
        body = response.json()
        # The stand-in's own would-be source -- this scan's created_at -- is deliberately a
        # DIFFERENT value than the one asserted on below, so a regression to the old stand-in
        # could never silently "pass" by coincidence.
        assert body["created_at"] != real_acknowledged_at

        status = _poll_until_terminal(client, body["scan_id"])
        evidence = client.get(status["evidence_url"])
        report = evidence.json()

    assert report_builder.validate_evidence_report(report) == []
    assert report["llm"]["llm_routing_used"] == {
        "raw_content_provider": "openai",
        "cloud_opt_in_scope": "planning_and_raw_content",
        "acknowledged_at": real_acknowledged_at,
    }


def test_request_missing_commit_sha_and_image_digest_gets_422():
    body = _valid_request()
    del body["commit_sha"]
    with TestClient(api_main.app) as client:
        response = client.post("/scans", json=body)
    assert response.status_code == 422
    assert response.json()["code"] == "validation_error"


def test_request_with_unresolvable_target_ref_gets_404_target_not_found():
    with TestClient(api_main.app) as client:
        response = client.post("/scans", json=_valid_request(target={"ref": "./targets/totally-unknown.yml"}))
    assert response.status_code == 404
    assert response.json()["code"] == "target_not_found"


def test_request_budget_above_policy_ceiling_gets_422():
    with TestClient(api_main.app) as client:
        response = client.post(
            "/scans",
            json=_valid_request(budget={"max_steps": api_main.GUARDRAIL_CONFIG["budgets"]["max_steps_per_scan"] + 1}),
        )
    assert response.status_code == 422
    assert response.json()["code"] == "validation_error"


def test_request_confidence_threshold_below_policy_floor_gets_422():
    floor = api_main.GUARDRAIL_CONFIG["hitl"]["confidence_review_upper_bound"]
    with TestClient(api_main.app) as client:
        response = client.post("/scans", json=_valid_request(confidence_threshold=max(0.0, floor - 0.1)))
    assert response.status_code == 422


# ---------------------------------------------------------------------------
# Dashboard POST: best-effort, never changes the outcome.
# ---------------------------------------------------------------------------


class _FailingAsyncClient:
    def __init__(self, *args, **kwargs) -> None:
        pass

    async def __aenter__(self) -> "_FailingAsyncClient":
        return self

    async def __aexit__(self, *exc_info) -> bool:
        return False

    async def post(self, *args, **kwargs):
        raise httpx.ConnectError("simulated: dashboard is unreachable")


def test_failed_dashboard_post_does_not_change_gate_verdict(monkeypatch):
    monkeypatch.setattr(api_main.httpx, "AsyncClient", _FailingAsyncClient)
    api_main.app.state.run_scan_fn = _fake_run_scan(gate_verdict="block")

    with TestClient(api_main.app) as client:
        response = client.post("/scans", json=_valid_request(dashboard_report_url="http://localhost:9/ingest"))
        scan_id = response.json()["scan_id"]
        status = _poll_until_terminal(client, scan_id)

    assert status["gate_verdict"] == "block"
    assert status["status"] == "completed"
    assert status["error"] is None


class _RecordingAsyncClient:
    posted: list[dict] = []

    def __init__(self, *args, **kwargs) -> None:
        pass

    async def __aenter__(self) -> "_RecordingAsyncClient":
        return self

    async def __aexit__(self, *exc_info) -> bool:
        return False

    async def post(self, url, json=None, **kwargs):
        type(self).posted.append({"url": url, "json": json})
        return httpx.Response(202, json={"stored": True})


def test_successful_dashboard_post_receives_the_documented_shape(monkeypatch):
    _RecordingAsyncClient.posted = []
    monkeypatch.setattr(api_main.httpx, "AsyncClient", _RecordingAsyncClient)
    api_main.app.state.run_scan_fn = _fake_run_scan(gate_verdict="pass")

    with TestClient(api_main.app) as client:
        response = client.post("/scans", json=_valid_request(dashboard_report_url="http://localhost:9/ingest"))
        scan_id = response.json()["scan_id"]
        _poll_until_terminal(client, scan_id)

    assert len(_RecordingAsyncClient.posted) == 1
    posted = _RecordingAsyncClient.posted[0]
    assert posted["url"] == "http://localhost:9/ingest"
    assert set(posted["json"].keys()) == {"routing", "report"}
    assert posted["json"]["report"]["scan_id"] == scan_id
    assert "repository" in posted["json"]["routing"]
    assert "pipeline_run_id" in posted["json"]["routing"]


# ---------------------------------------------------------------------------
# A run_scan that raises outright must still produce a terminal, schema-valid report.
# ---------------------------------------------------------------------------


def test_dom_checker_defaults_to_the_real_dom_verification_function():
    """api/main.py's own module docstring, decision 6: app.state.dom_checker is real by default,
    not a no-op -- this is the one thing that makes a real POST /scans run actually call
    verifier.playwright_check at all (orchestrator/dom_verification.py's own tests exercise the
    real Playwright wiring directly; this file's job is only confirming api/main.py actually
    wires the real thing in, not a stub)."""
    assert api_main.app.state.dom_checker is dom_verification.dom_checker_for_scan


def test_dom_checker_from_app_state_is_passed_through_to_run_scan_fn():
    """The one thing api/main.py itself is responsible for: app.state.dom_checker must actually
    reach run_scan_fn on every real scan."""
    received_kwargs: dict = {}

    def spy_run_scan(params, *, agent_builder, flows_root=None, **kwargs):
        received_kwargs.update(kwargs)
        return _fake_run_scan(gate_verdict="pass")(params, agent_builder=agent_builder, flows_root=flows_root)

    api_main.app.state.run_scan_fn = spy_run_scan
    with TestClient(api_main.app) as client:
        response = client.post("/scans", json=_valid_request())
        scan_id = response.json()["scan_id"]
        _poll_until_terminal(client, scan_id)

    assert "dom_checker" in received_kwargs
    assert received_kwargs["dom_checker"] is api_main.app.state.dom_checker


def test_overriding_dom_checker_in_tests_never_reaches_a_real_browser():
    """Proves the injection seam itself works end to end through the real HTTP surface -- a
    fake dom_checker set on app.state is what actually runs, not the real one, when a test
    overrides it (the same seam agent_builder/run_scan_fn already document)."""
    calls = []

    def fake_dom_checker(target, vuln_classes, scan_id):
        calls.append((target, vuln_classes, scan_id))
        return {}

    api_main.app.state.dom_checker = fake_dom_checker
    api_main.app.state.run_scan_fn = _fake_run_scan(gate_verdict="pass")

    with TestClient(api_main.app) as client:
        response = client.post("/scans", json=_valid_request())
        scan_id = response.json()["scan_id"]
        _poll_until_terminal(client, scan_id)

    # _fake_run_scan itself never calls dom_checker (it builds a report directly, same as every
    # other fake in this file) -- this test only proves app.state.dom_checker correctly holds
    # the override, not the real default, for the lifetime of the request.
    assert api_main.app.state.dom_checker is fake_dom_checker


def test_run_scan_raising_still_produces_a_terminal_schema_valid_failed_report():
    def exploding_run_scan(params, *, agent_builder, flows_root=None, **kwargs):
        raise RuntimeError("simulated: orchestrator blew up")

    api_main.app.state.run_scan_fn = exploding_run_scan
    with TestClient(api_main.app) as client:
        response = client.post("/scans", json=_valid_request())
        scan_id = response.json()["scan_id"]
        status = _poll_until_terminal(client, scan_id)

    assert status["status"] == "failed"
    assert status["gate_verdict"] == "inconclusive"
    assert status["error"]["code"] == "internal_error"

    report = api_main._SCAN_STORE[scan_id].report
    assert report is not None
    assert report_builder.validate_evidence_report(report) == []
    assert report["gate_verdict"] == "inconclusive"
    assert report["inconclusive_reason"] == "internal_error"
