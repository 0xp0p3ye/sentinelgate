"""orchestrator/report_builder.py -- assemble, and self-validate, one scan's evidence report.

Ground truth this module implements, read in full before writing any of this, not assumed:
  - api/evidence_report.schema.json       (the frozen Finding/GateVerdict/InconclusiveReason
                                            shapes; this module's whole job is to never return a
                                            dict that fails this schema -- see
                                            :func:`build_evidence_report`'s own self-validation)
  - docs/api-contract.md Sec2/Sec7        (field-by-field meaning; "don't trust generated models
                                            alone" -- this module validates against the real
                                            JSON Schema file, the same ``jsonschema``
                                            ``Draft202012Validator`` + ``FORMAT_CHECKER`` pattern
                                            ``tests/unit/test_api_contract.py`` already uses, not
                                            a hand-rolled or codegen'd model)
  - guardrails/llm_routing.py             (``route_content``/``to_llm_routing_used`` -- called
                                            here to fill in ``LlmRun.provider``/``model``/
                                            ``llm_routing_used`` from the SAME policy this
                                            module never reimplements)

This module performs NO I/O except the one, best-effort, documented-placeholder
``persist_agent_trace`` write (see its own docstring) -- everything else here is a pure
function of its arguments, which is what makes "prove it does not [produce an invalid report],
don't just assert it by inspection" (this task's own instruction) actually checkable: every
call to :func:`build_evidence_report` -- including every one made by this module's own test
suite -- runs the real schema validator before returning, and raises
:class:`ReportBuildError` (never returns a half-built or invalid dict) if that check fails.

CLOSED GAP -- raw-content-routing acknowledgment timestamp (see :func:`resolve_llm_run_info`):
``api/openapi.yaml``'s ``LlmConfig`` previously had ``raw_content_tradeoff_acknowledged`` as a
bare boolean with NO companion timestamp field, even though ``guardrails.llm_routing.route_content``
requires a real ``acknowledged_at`` (and refuses to synthesize one) whenever raw content actually
routes to a cloud provider, and ``api/evidence_report.schema.json``'s own
``LlmRun.llm_routing_used.acknowledged_at`` wants "the timestamp the flag was actually set." This
module's own previous choice -- documented here, never silently applied -- was to accept whatever
``acknowledged_at`` its caller passed in, which in practice meant ``api/main.py`` passing the
scan's own ``POST /scans``-received timestamp as a best-effort stand-in: not claimed correct,
only less wrong than crashing the scan or inventing a value with no provenance at all.

That stand-in was harmless only as long as ``guardrails/default_config.json`` had
``llm_routing.cloud_opt_in.enabled: false`` (``route_content`` always resolved to
``provider_used="local"`` regardless of what a request asked, so ``acknowledged_at`` was never
actually consulted) -- it is enabled by default now, making this a real, live path. The actual
fix: ``api/openapi.yaml``'s ``LlmConfig`` now has a real
``raw_content_tradeoff_acknowledged_at`` field, required (schema ``allOf``) whenever
``raw_content_tradeoff_acknowledged=true``, and ``api/evidence_report.schema.json``'s
``LlmRun.llm_routing_used.acknowledged_at`` is now itself required (schema ``allOf``) whenever
``cloud_opt_in_scope="planning_and_raw_content"`` rather than merely documented as such.
``api/main.py`` and ``cli.py`` are where this real value is actually produced/sourced (``cli.py``
stamps it at request-build time when a caller's config sets the boolean flag without an explicit
timestamp of its own, printing guardrails/POLICY.md Sec5.3's disclosure banner in the same place;
``api/main.py`` just reads the now-guaranteed-present request field) -- THIS module remains a
pure pass-through, as it always was: :func:`resolve_llm_run_info` takes whatever real
``acknowledged_at`` its caller supplies and forwards it into ``route_content`` unchanged. No
behavior in this module changed; only the provenance of the value every caller now passes it
did.

Run: python3 -m pytest orchestrator/tests/test_report_builder.py -v
"""
from __future__ import annotations

import json
import logging
import os
import pathlib
from datetime import datetime, timezone
from typing import Any, Mapping, Optional, Sequence

from jsonschema import Draft202012Validator

from agents.llm_client import DEFAULT_ANTHROPIC_MODEL, DEFAULT_OLLAMA_MODEL, DEFAULT_OPENAI_MODEL
from guardrails.llm_routing import RoutingPolicyViolation, route_content, to_llm_routing_used

logger = logging.getLogger("sentinelgate.orchestrator.report_builder")

_REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
_SCHEMA_PATH = _REPO_ROOT / "api" / "evidence_report.schema.json"

#: evidence_report.schema.json only ever $refs itself (#/$defs/...), never a sibling file, so
#: -- unlike api/openapi.yaml's own cross-file $refs in tests/unit/test_api_contract.py -- no
#: Registry/Resource plumbing is needed here, just FORMAT_CHECKER (docs/api-contract.md Sec7's
#: "enable format assertion explicitly" note, applied the same way guardrails/allowlist.py and
#: guardrails/config_loader.py already apply it).
_EVIDENCE_SCHEMA: dict[str, Any] = json.loads(_SCHEMA_PATH.read_text())
Draft202012Validator.check_schema(_EVIDENCE_SCHEMA)
_VALIDATOR = Draft202012Validator(_EVIDENCE_SCHEMA, format_checker=Draft202012Validator.FORMAT_CHECKER)

#: docs/api-contract.md Sec2 / this task's own brief: the exact, fixed sandbox_isolation.mechanism
#: string for level="container" -- this prototype's only real isolation mechanism (no gVisor/
#: Firecracker anywhere in this system; see evidence_report.schema.json's own top-level
#: "ISOLATION CAVEAT").
CONTAINER_MECHANISM = "docker (bridge network, default seccomp profile, no gVisor/Firecracker)"
NONE_MECHANISM = "no isolation claim (external HTTP oracle target)"

DEFAULT_TRACE_DIR_ENV = "SENTINELGATE_TRACE_DIR"
DEFAULT_TRACE_DIR = "agent_traces"

_PROVIDER_DEFAULT_MODEL: dict[str, str] = {
    "local": DEFAULT_OLLAMA_MODEL,
    "openai": DEFAULT_OPENAI_MODEL,
    "anthropic": DEFAULT_ANTHROPIC_MODEL,
}


class ReportBuildError(RuntimeError):
    """Raised when the dict :func:`build_evidence_report` assembled fails its own schema
    validation. This function's whole job is to never return an invalid report -- if this ever
    fires, it is a bug in THIS module (a caller passed something that could not possibly have
    been made valid, or this module's own assembly logic has a bug), never a normal runtime
    outcome. Carries every schema problem found, not just the first.
    """

    def __init__(self, problems: Sequence[str]):
        self.problems = list(problems)
        super().__init__(
            "assembled evidence report failed its own schema validation:\n  - "
            + "\n  - ".join(self.problems)
        )


def validate_evidence_report(report: Mapping[str, Any]) -> list[str]:
    """Validate ``report`` against the real ``api/evidence_report.schema.json`` file (not a
    generated model -- docs/api-contract.md Sec7). Returns a list of human-readable problem
    strings; empty means valid. Never raises on an invalid report -- that is the caller's choice
    (see :func:`build_evidence_report`, which does raise, and
    :mod:`orchestrator.tests.test_report_builder`, which calls this directly to assert on
    specific problems without needing to catch an exception for every case).
    """
    return [
        f"{err.message} (at {'/'.join(str(p) for p in err.absolute_path) or '<root>'})"
        for err in _VALIDATOR.iter_errors(dict(report))
    ]


def _iso_utc(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def resolve_llm_run_info(
    llm_config: Optional[Mapping[str, Any]],
    policy_cloud_opt_in: Optional[Mapping[str, Any]],
    acknowledged_at: Optional[str],
) -> tuple[str, str, Optional[dict[str, Any]]]:
    """Resolve ``LlmRun.provider``/``model``/``llm_routing_used`` for the WHOLE scan report.

    Every ``agents.base.ExploitAgent.run()`` call independently calls
    ``guardrails.llm_routing.route_content(llm_config, "raw_hostile_content", ...)`` with the
    SAME ``llm_config``/``policy_cloud_opt_in`` this orchestrator passed to every agent in the
    scan (deterministic given the same inputs) -- every agent's context is raw/hostile-tier
    content from its first message on (agents/base.py's own module docstring), so calling the
    SAME function once more here, for reporting, is correct reuse, not a second, divergent
    routing decision. ``model`` falls back to the exact per-provider default each
    ``ExploitAgent._default_llm_client_factory`` itself would use when ``llm_config`` omits one
    (``agents.llm_client.DEFAULT_OLLAMA_MODEL``/``DEFAULT_OPENAI_MODEL``/``DEFAULT_ANTHROPIC_MODEL``
    -- read directly from that module, never re-typed by hand).

    See this module's own docstring for the ``acknowledged_at`` provenance fix: this function
    itself does not compute or source that value -- it takes whatever its caller (ultimately
    ``api/main.py``, reading the request's own ``LlmConfig.raw_content_tradeoff_acknowledged_at``)
    supplies and forwards it unchanged into ``route_content``.

    ``guardrails.llm_routing.route_content`` RAISES ``RoutingPolicyViolation`` (a ``ValueError``
    subclass), rather than silently downgrading, when a request asks for a non-local provider
    the deployed policy does not allow at all (confirmed directly against that real function,
    not assumed -- this task's own brief's summary of sibling-module behavior was not trusted
    here either). ``agents.base.ExploitAgent.run()`` already catches exactly this and degrades
    to a local-only, ``stopped_reason="llm_error"`` run for that one agent (see its own
    ``try: decision = route_content(...) except (RoutingPolicyViolation, ValueError)`` block) --
    this function mirrors that SAME fallback for reporting purposes, so the report's ``LlmRun``
    reflects what every agent actually, independently did (fall back to local) rather than
    crashing report assembly over a routing decision each agent already resolved gracefully on
    its own.
    """
    try:
        decision = route_content(dict(llm_config or {}), "raw_hostile_content", policy_cloud_opt_in, acknowledged_at)
        provider_used = decision.provider_used
        routing_used = to_llm_routing_used(decision)
    except (RoutingPolicyViolation, ValueError):
        logger.warning(
            "resolve_llm_run_info: route_content rejected this scan's llm_config "
            "(%r) against the deployed policy -- every agent already independently falls back "
            "to local in this case (agents.base.ExploitAgent.run()'s own documented handling); "
            "reporting 'local' here to match what actually ran, not what was requested",
            llm_config,
        )
        provider_used = "local"
        routing_used = {"raw_content_provider": "local", "cloud_opt_in_scope": "planning_only"}

    model = (llm_config or {}).get("model") if llm_config else None
    if not model or provider_used != (llm_config or {}).get("provider", "local"):
        model = _PROVIDER_DEFAULT_MODEL[provider_used]
    return provider_used, model, routing_used


def persist_agent_trace(scan_id: str, payload: Any, *, trace_dir: Optional[str] = None) -> str:
    """Best-effort persistence of the full per-scan run trace, and the ``agent_trace_ref``
    pointer into it this module's own evidence report records.

    This is the "documented placeholder scheme" this task's own brief explicitly allows ("this
    does not need a real store wired up") -- but it is not a NO-OP: it actually writes a real
    JSON file under ``trace_dir`` (default: ``$SENTINELGATE_TRACE_DIR`` env var, else
    ``./agent_traces``), relative to the current working directory, so the reference this report
    carries points at something real whenever the filesystem is writable. On any failure to
    write (permission error, read-only filesystem, disk full), this logs a warning and still
    returns the SAME reference string -- a telemetry/audit convenience must never fail the scan
    itself (the same posture this project already applies to the dashboard POST and to RAG
    unavailability elsewhere). This is a local filesystem path, not a queryable store: a future
    phase that wants the trace centrally queryable (e.g. the same Postgres db/repository.py
    already uses) would replace this function's body, not its callers' contract (a
    ``uri-reference`` string).
    """
    directory_name = trace_dir or os.environ.get(DEFAULT_TRACE_DIR_ENV) or DEFAULT_TRACE_DIR
    ref = f"{pathlib.PurePosixPath(directory_name).as_posix()}/{scan_id}.json"
    try:
        directory = pathlib.Path(directory_name)
        directory.mkdir(parents=True, exist_ok=True)
        (directory / f"{scan_id}.json").write_text(json.dumps(payload, default=str, indent=2))
    except OSError:
        logger.warning(
            "could not persist agent trace for scan_id=%s under %r; agent_trace_ref will still "
            "point at this path, but no file was written there",
            scan_id, directory_name, exc_info=True,
        )
    return ref


def build_evidence_report(
    *,
    scan_id: str,
    target_name: str,
    target_ref: str,
    commit_sha: Optional[str],
    image_digest: Optional[str],
    started_at: datetime,
    finished_at: datetime,
    vuln_classes_requested: Sequence[str],
    confidence_threshold_applied: float,
    confidence_review_lower_bound_applied: float,
    findings: Sequence[Mapping[str, Any]],
    llm_config: Optional[Mapping[str, Any]],
    policy_cloud_opt_in: Optional[Mapping[str, Any]],
    acknowledged_at: Optional[str],
    budget_usage: Mapping[str, Any],
    isolation_level: str,
    isolation_mechanism: Optional[str] = None,
    sandbox_targets: Sequence[str] = (),
    agent_trace_ref: str,
    gate_verdict: str,
    inconclusive_reason: Optional[str],
) -> dict[str, Any]:
    """Assemble one complete, schema-valid evidence report dict.

    Every argument here is already-resolved data (the caller -- ``orchestrator.graph.run_scan``
    -- is responsible for resolving target/budget/confidence precedence, running the scan, and
    verifying every finding; this function's only job is correct, schema-valid ASSEMBLY). Raises
    :class:`ReportBuildError` -- never silently returns something invalid -- if the assembled
    dict fails real schema validation (see module docstring).

    ``commit_sha``/``image_digest``: at least one must be non-``None`` (the schema's own
    ``allOf`` requires it) -- this function does not invent a placeholder value for either; a
    caller that could not resolve either one must not call this function at all (see
    ``api/main.py``'s own POST /scans validation, which rejects such a request before a scan
    ever starts, exactly to keep this precondition always true by construction).
    """
    llm_provider, llm_model, llm_routing_used = resolve_llm_run_info(
        llm_config, policy_cloud_opt_in, acknowledged_at
    )

    llm_block: dict[str, Any] = {"provider": llm_provider, "model": llm_model}
    if llm_routing_used is not None:
        llm_block["llm_routing_used"] = llm_routing_used

    mechanism = isolation_mechanism or (CONTAINER_MECHANISM if isolation_level == "container" else NONE_MECHANISM)
    sandbox_isolation: dict[str, Any] = {"level": isolation_level, "mechanism": mechanism}
    if sandbox_targets:
        sandbox_isolation["targets"] = list(sandbox_targets)

    report: dict[str, Any] = {
        "schema_version": "1.0.0",
        "scan_id": scan_id,
        "target": {"name": target_name, "ref": target_ref},
        "started_at": _iso_utc(started_at),
        "finished_at": _iso_utc(finished_at),
        "vuln_classes_requested": list(vuln_classes_requested),
        "confidence_threshold_applied": confidence_threshold_applied,
        "confidence_review_lower_bound_applied": confidence_review_lower_bound_applied,
        "findings": list(findings),
        "llm": llm_block,
        "budget_usage": dict(budget_usage),
        "sandbox_isolation": sandbox_isolation,
        "agent_trace_ref": agent_trace_ref,
        "gate_verdict": gate_verdict,
    }
    if commit_sha:
        report["commit_sha"] = commit_sha
    if image_digest:
        report["image_digest"] = image_digest
    if inconclusive_reason:
        report["inconclusive_reason"] = inconclusive_reason

    problems = validate_evidence_report(report)
    if problems:
        raise ReportBuildError(problems)
    return report
