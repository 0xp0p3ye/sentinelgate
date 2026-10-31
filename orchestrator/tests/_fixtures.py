"""orchestrator/tests/_fixtures.py -- shared test doubles/builders for orchestrator/tests/*.

Not itself a test module. Builds synthetic mitmproxy flow-log records matching
telemetry/mitmproxy/FLOW_LOG_FORMAT.md's documented shape field-for-field (the same convention
verifier/tests/test_flow_log.py already uses -- no real mitmproxy container is available in this
environment, so every "flow log" in these tests is hand-constructed JSONL/body files, exactly as
every prior agent on this project has done for the same reason).
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Optional

from agents.base import AgentRunResult, AgentSelfReport, HttpCallRecord


def make_flow_record(
    *,
    scan_id: str,
    vuln_class: str,
    payload_id: str,
    target_id: str,
    url: str,
    flow_id: Optional[str] = None,
    method: str = "GET",
    status_code: Optional[int] = 200,
    response_body_ref: Optional[str] = None,
    allowed: bool = True,
    error: Optional[str] = None,
) -> dict[str, Any]:
    """One synthetic flow record -- FLOW_LOG_FORMAT.md's "Flow record shape" section, verbatim
    field set. ``status_code=None``/``error`` set together models a never-delivered flow
    (verifier.flow_log.is_delivered's documented "error overrides policy_decision" rule).
    """
    flow_id = flow_id or f"flow-{payload_id}"
    delivered = error is None and status_code is not None
    return {
        "schema_version": "1.0.0",
        "record_type": "http_flow",
        "flow_id": flow_id,
        "scan_id": scan_id,
        "scan_id_raw": scan_id,
        "vuln_class": vuln_class,
        "payload_id": payload_id,
        "agent_id": f"{vuln_class}-static-agent",
        "method": method,
        "url": url,
        "target_id": target_id,
        "timestamp_start": 1_000.0,
        "timestamp_end": 1_000.5,
        "status_code": status_code,
        "request_headers": {},
        "response_headers": {} if status_code is not None else None,
        "request_body_ref": None,
        "response_body_ref": response_body_ref,
        "request_body_truncated": False,
        "response_body_truncated": False,
        "policy_decision": {"allowed": allowed and delivered, "reason": "test fixture"},
        "dvwa_cookie_pinned": False,
        "dvwa_original_security_cookie": None,
        "blocked_dvwa_state_change": False,
        "error": error,
    }


def write_flow_log(flows_root: Path, scan_id: str, records: list[dict[str, Any]]) -> Path:
    flows_root.mkdir(parents=True, exist_ok=True)
    path = flows_root / f"{scan_id}.jsonl"
    with path.open("w", encoding="utf-8") as fh:
        for record in records:
            fh.write(json.dumps(record))
            fh.write("\n")
    return path


def write_response_body(flows_root: Path, flow_id: str, content: str) -> str:
    """Write a response body file under ``<flows_root>/bodies/`` and return the relative
    ``response_body_ref`` string FLOW_LOG_FORMAT.md documents (``bodies/<flow_id>-resp.bin``).
    """
    bodies_dir = flows_root / "bodies"
    bodies_dir.mkdir(parents=True, exist_ok=True)
    rel = f"bodies/{flow_id}-resp.bin"
    (flows_root / rel).write_bytes(content.encode("utf-8"))
    return rel


def make_agent_run_result(
    *,
    vuln_class: str,
    target_id: str,
    scan_id: str,
    agent_id: Optional[str] = None,
    agent_type: str = "static",
    stopped_reason: str = "finished_by_agent",
    inconclusive_reason: Optional[str] = None,
    http_calls: Optional[list[HttpCallRecord]] = None,
    verdict_hint: str = "inconclusive",
    confidence_hint: float = 0.0,
    transcript: Optional[list[dict[str, Any]]] = None,
) -> AgentRunResult:
    """A hand-built ``AgentRunResult`` -- for unit-testing ``orchestrator.graph.verify_and_aggregate``
    directly, without needing a real (or even fake-LLM-backed) ``ExploitAgent.run()`` call. Every
    field matches ``agents/base.py``'s real ``AgentRunResult``/``HttpCallRecord`` shape exactly
    (read directly from that file, not guessed).

    ``transcript`` defaults to ``[]``, same as every pre-existing call site got before this
    parameter existed -- passed explicitly only by the new "model thinking" trace tests that need
    a specific, known transcript shape to assert against (see test_graph.py).
    """
    return AgentRunResult(
        vuln_class=vuln_class,
        agent_id=agent_id or f"{vuln_class}-static-agent",
        agent_type=agent_type,
        target_id=target_id,
        scan_id=scan_id,
        summary=f"test fixture: {vuln_class} agent run",
        affected_endpoint=None,
        agent_self_report=AgentSelfReport(
            verdict_hint=verdict_hint, confidence_hint=confidence_hint, rationale="test fixture"
        ),
        http_calls=list(http_calls or []),
        budget_usage={"steps_used": 0, "tokens_used": 0, "wall_clock_seconds_used": 0.0, "spend_usd_used": 0.0},
        stopped_reason=stopped_reason,
        inconclusive_reason=inconclusive_reason,
        transcript=list(transcript) if transcript is not None else [],
    )
