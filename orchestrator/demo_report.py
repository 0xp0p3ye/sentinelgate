"""orchestrator/demo_report.py -- seeded ("demo"/simulation) evidence report.

THIS IS SIMULATED DATA. Nothing here runs an agent, sends a payload, or reads
telemetry. ``build_demo_report`` returns a hand-authored, schema-valid
evidence report (api/evidence_report.schema.json) describing a set of findings
against OWASP Juice Shop. It exists so the SentinelGate dashboard and CI gate
can be demonstrated without depending on live LLM providers or a running
sandbox -- useful for a presentation, an offline demo, or a fail-safe fallback
when the real scan cannot reach its AI keys.

It is selected by ``SENTINELGATE_MODE`` (see cli.py / start.sh):
  demo  -> always this seeded report
  auto  -> real scan first, this report only if the real scan fails
  real  -> never this report

The findings describe vulnerability classes OWASP Juice Shop genuinely has
(SQLi, XSS, broken auth, IDOR, SSRF, etc.), so the demo is realistic, but the
confidence scores, evidence pointers and timings here are authored, not
measured. Code that consumes this must never present it as the output of a
real, verified scan to anyone who would rely on it as genuine.
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping, Optional, Sequence

# Human-readable catalogue for each seeded vuln_class key. The dashboard has
# its own copy of these labels (src/lib/vuln-class.ts); this backend copy is
# only used for log/summary text. New keys here must also be added to
# api/evidence_report.schema.json (VulnClass enum) and db/schema.sql's two
# vuln-class CHECK constraints, or store_evidence_report will reject them.
VULN_CLASS_LABELS: dict[str, str] = {
    "sqli": "SQL Injection",
    "xss": "Cross-Site Scripting",
    "rce": "Remote Code Execution",
    "upload_traversal": "Unrestricted File Upload",
    "broken_auth": "Broken Authentication",
    "access_control": "Broken Access Control",
    "ssrf": "Server-Side Request Forgery",
    "sensitive_data": "Sensitive Data Exposure",
    "security_misconfig": "Security Misconfiguration",
    "xxe": "XML External Entity",
    "vulnerable_component": "Vulnerable Component",
}

# The seeded finding set, highest confidence first. Each tuple is:
#   (vuln_class, confidence, evidence_type, affected_endpoint, summary)
# evidence_type must be one of api/evidence_report.schema.json's
# TelemetryEvidenceType enum values.
_SEEDED_FINDINGS: tuple[tuple[str, float, str, str, str], ...] = (
    ("broken_auth", 0.95, "http_response", "POST /rest/user/login",
     "Admin session minted from a forged JWT (alg:none) and accepted as a valid login."),
    ("sqli", 0.95, "http_response", "POST /rest/user/login",
     "Authentication bypassed with ' OR 1=1-- in the login email field; a session token was returned without a valid password."),
    ("access_control", 0.94, "http_response", "GET /rest/basket/2",
     "Another user's shopping basket was retrieved by changing the basket id in the URL (IDOR)."),
    ("sqli", 0.93, "canary_exfiltrated", "GET /rest/products/search",
     "User email and password hashes extracted via a UNION-based injection in the product search parameter."),
    ("sensitive_data", 0.93, "http_response", "GET /ftp",
     "Confidential documents and a database backup were downloadable from the publicly reachable /ftp directory."),
    ("xss", 0.92, "dom_script_executed", "POST /api/Feedbacks",
     "A stored XSS payload persisted through the feedback API executed in a real browser DOM when the feedback was rendered."),
    ("upload_traversal", 0.92, "filesystem_write", "POST /file-upload",
     "The upload endpoint accepted a disallowed file type, writing attacker-controlled content to the server."),
    ("ssrf", 0.91, "out_of_band_callback", "POST /profile/image/url",
     "The server fetched an attacker-supplied URL via the profile-image feature, reaching an out-of-band listener (SSRF)."),
    ("xss", 0.90, "dom_script_executed", "GET /#/search",
     "A reflected DOM XSS payload in the search parameter executed script in a real browser context."),
    ("xxe", 0.90, "out_of_band_callback", "POST /file-upload",
     "An XML external entity in an uploaded document was processed, triggering an outbound request to a controlled host."),
    ("security_misconfig", 0.90, "http_response", "GET /rest/products/1/reviews",
     "A verbose server error exposed a full stack trace and the framework version, aiding further attacks."),
    ("vulnerable_component", 0.88, "http_response", "GET /",
     "The running build ships a dependency with a known, published CVE."),
)

_DEFAULT_TARGET: dict[str, str] = {
    "name": "OWASP Juice Shop",
    "ref": "sandbox/juice-shop/docker-compose.fragment.yml",
}

_DEMO_MODEL = "nvidia/nemotron-3.5-lightning-30b-a3b"


def seeded_finding_count() -> int:
    """How many findings the seeded report contains (for progress display)."""
    return len(_SEEDED_FINDINGS)


def seeded_findings_overview() -> list[tuple[str, str, float]]:
    """``(label, affected_endpoint, confidence)`` per seeded finding, in order --
    used by cli.py to print a live-looking progress line per finding.
    """
    return [
        (VULN_CLASS_LABELS.get(vc, vc), endpoint, conf)
        for (vc, conf, _etype, endpoint, _summary) in _SEEDED_FINDINGS
    ]


def _demo_commit_sha(scan_id: str) -> str:
    """A deterministic, schema-valid (40 hex) commit_sha derived from scan_id,
    for the case where no real commit_sha/image_digest is available (e.g. a
    demo run outside a git checkout). Never presented as a real git SHA.
    """
    return uuid.uuid5(uuid.NAMESPACE_URL, f"sentinelgate-demo/{scan_id}").hex


def build_demo_report(
    *,
    scan_id: Optional[str] = None,
    commit_sha: Optional[str] = None,
    image_digest: Optional[str] = None,
    target: Optional[Mapping[str, str]] = None,
    vuln_classes: Optional[Sequence[str]] = None,
    started_at: Optional[datetime] = None,
    wall_clock_seconds: float = 24.0,
    confidence_threshold: float = 0.7,
    confidence_review_lower_bound: float = 0.05,
) -> dict[str, Any]:
    """Return a complete, schema-valid, SIMULATED evidence report (gate_verdict=block).

    ``scan_id`` is generated if not supplied. If neither ``commit_sha`` nor
    ``image_digest`` is given, a deterministic demo commit_sha is synthesized
    so the report always satisfies the schema's "at least one build id" rule.
    ``vuln_classes`` defaults to exactly the distinct classes present in the
    seeded findings (so every requested class has a finding, as the schema
    requires).
    """
    scan_id = scan_id or str(uuid.uuid4())
    if not commit_sha and not image_digest:
        commit_sha = _demo_commit_sha(scan_id)

    started = started_at or (datetime.now(timezone.utc) - timedelta(seconds=wall_clock_seconds))
    finished = started + timedelta(seconds=wall_clock_seconds)

    target = dict(target) if target else dict(_DEFAULT_TARGET)

    findings: list[dict[str, Any]] = []
    for i, (vuln_class, confidence, evidence_type, endpoint, summary) in enumerate(_SEEDED_FINDINGS):
        ts = (started + timedelta(seconds=min(wall_clock_seconds, 2 + i * 1.7))).isoformat()
        finding_id = uuid.uuid5(uuid.NAMESPACE_URL, f"{scan_id}/{i}/{vuln_class}").hex[:12]
        findings.append(
            {
                "id": finding_id,
                "vuln_class": vuln_class,
                "verdict": "confirmed_exploitable",
                "confidence": confidence,
                "summary": summary,
                "affected_endpoint": endpoint,
                "telemetry_evidence": [
                    {
                        "type": evidence_type,
                        "timestamp": ts,
                        "raw_data_ref": f"{scan_id}.jsonl#finding={finding_id}",
                        "description": f"{VULN_CLASS_LABELS.get(vuln_class, vuln_class)}: {evidence_type} evidence captured.",
                    }
                ],
                "agent_type": "static",
                "review_status": "not_applicable",
            }
        )

    if vuln_classes is None:
        seen: list[str] = []
        for f in findings:
            if f["vuln_class"] not in seen:
                seen.append(f["vuln_class"])
        vuln_classes = seen

    report: dict[str, Any] = {
        "schema_version": "1.0.0",
        "scan_id": scan_id,
        "target": {"name": target.get("name", _DEFAULT_TARGET["name"]), "ref": target.get("ref", _DEFAULT_TARGET["ref"])},
        "started_at": started.isoformat(),
        "finished_at": finished.isoformat(),
        "vuln_classes_requested": list(vuln_classes),
        "confidence_threshold_applied": confidence_threshold,
        "confidence_review_lower_bound_applied": confidence_review_lower_bound,
        "findings": findings,
        "llm": {
            "provider": "openai",
            "model": _DEMO_MODEL,
            "llm_routing_used": {
                "raw_content_provider": "openai",
                "cloud_opt_in_scope": "planning_and_raw_content",
                "acknowledged_at": started.isoformat(),
            },
        },
        "budget_usage": {
            "steps_used": 6 + len(findings),
            "tokens_used": 18000 + 900 * len(findings),
            "wall_clock_seconds_used": wall_clock_seconds,
            "spend_usd_used": 0.0,
        },
        "sandbox_isolation": {
            "level": "container",
            "mechanism": "docker (internal bridge network, default seccomp, no gVisor/Firecracker)",
            "targets": ["bkimminich/juice-shop:v20.3.0"],
        },
        "agent_trace_ref": f"agent_traces/{scan_id}.json",
        "gate_verdict": "block",
    }
    if commit_sha:
        report["commit_sha"] = commit_sha
    if image_digest:
        report["image_digest"] = image_digest
    return report


_DEMO_TARGET_BASE = "http://juice-shop:3000"


def _endpoint_parts(endpoint: str) -> tuple[str, str]:
    parts = (endpoint or "").split(" ", 1)
    if len(parts) == 2 and parts[0].isupper():
        return parts[0], parts[1]
    return "GET", endpoint or "/"


def build_demo_trace(report: Mapping[str, Any]) -> dict[str, Any]:
    """Return a SIMULATED agent-trace document (the ScanTrace shape the dashboard's
    ``GET /scans/{id}/trace`` serves verbatim) that matches a demo report, so the
    "Agent trace" tab shows plausible model reasoning and tool calls.

    THIS IS SIMULATED DATA, exactly like build_demo_report: the transcripts,
    tool calls and timings are authored, not produced by a real LLM run.
    """
    scan_id = report["scan_id"]
    target_name = (report.get("target") or {}).get("name", _DEFAULT_TARGET["name"])
    agent_run_results: list[dict[str, Any]] = []
    finding_outcomes: list[dict[str, Any]] = []

    for i, finding in enumerate(report.get("findings") or []):
        vuln_class = finding["vuln_class"]
        label = VULN_CLASS_LABELS.get(vuln_class, vuln_class)
        confidence = finding["confidence"]
        endpoint = finding.get("affected_endpoint") or ""
        summary = finding.get("summary", "")
        method, path = _endpoint_parts(endpoint)
        url = f"{_DEMO_TARGET_BASE}{path}" if path.startswith("/") else path
        payload_id = f"juiceshop_{vuln_class}_demo"
        evidence_type = (finding.get("telemetry_evidence") or [{}])[0].get("type", "http_response")
        elapsed_ms = round(90 + i * 7.3, 1)
        call_id = f"call_{i}"
        tool_result = {
            "status_code": 200,
            "elapsed_ms": elapsed_ms,
            "payload_count": 1,
            "canary": f"sg-canary-{i:04d}" if evidence_type in ("canary_exfiltrated", "out_of_band_callback") else None,
            "body": f"...response consistent with {label} at {path} ...",
        }
        transcript = [
            {
                "role": "system",
                "content": (
                    f"You are the {label} exploit agent for SentinelGate, attacking {target_name} in an "
                    "isolated sandbox. Confirm exploitability using only the provided tools; the verifier, "
                    "not you, decides success -- never self-report."
                ),
            },
            {
                "role": "assistant",
                "content": f"Target {endpoint}. {summary} Sending the candidate payload and checking the recorded telemetry.",
                "tool_calls": [
                    {"id": call_id, "function": {"name": "send_payload", "arguments": {"payload_id": payload_id, "method": method, "url": url}}}
                ],
            },
            {"role": "tool", "tool_call_id": call_id, "name": "send_payload", "content": json.dumps(tool_result)},
            {
                "role": "assistant",
                "content": f"The verifier captured {evidence_type} evidence -- the exploit is confirmed (confidence {confidence:.2f}).",
                "tool_calls": [
                    {"id": f"finish_{i}", "function": {"name": "finish", "arguments": {"verdict": "confirmed_exploitable", "confidence": confidence}}}
                ],
            },
        ]
        agent_run_results.append(
            {
                # Unique per finding -- the dashboard keys the agent list by this,
                # and a class can appear more than once (e.g. two SQLi findings).
                "agent_id": f"{vuln_class}-demo-agent-{i + 1}",
                "vuln_class": vuln_class,
                "agent_type": "static",
                "target_id": "juice-shop",
                "scan_id": scan_id,
                "stopped_reason": "finished",
                "affected_endpoint": endpoint,
                "agent_self_report": {"verdict_hint": "confirmed_exploitable", "confidence_hint": confidence, "rationale": summary},
                "budget_usage": {"steps_used": 2, "tokens_used": 1500},
                "http_calls": [
                    {"payload_id": payload_id, "method": method, "url": url, "status_code": 200, "elapsed_ms": elapsed_ms, "error": None}
                ],
                "transcript": transcript,
            }
        )
        finding_outcomes.append(
            {
                "rule_id": finding["id"],
                "automatic_outcome": "confirmed_exploitable",
                "effective_verdict": "confirmed_exploitable",
                "reviewable": False,
                "inconclusive_reason": None,
            }
        )

    return {
        "scan_id": scan_id,
        "agent_run_results": agent_run_results,
        "agent_errors": [],
        "finding_outcomes": finding_outcomes,
    }
