"""orchestrator/graph.py -- the LangGraph wiring that turns one scan request into a real run.

Ground truth this module implements, read in full before writing any of this, not assumed:
  - agents/base.py             (``make_langgraph_node``'s real signature/return shape --
                                 ``{"findings": [...], "agent_run_results": [...]}``, where
                                 ``"findings"`` is the AGENT's own non-authoritative self-report
                                 subset, never a real ``Finding`` -- see "WHY findings IS NOT
                                 REUSED" below)
  - guardrails/outcome.py      (``evaluate_finding``/``aggregate_scan_verdict`` -- their real
                                 return types, and the real, confirmed ``INCONCLUSIVE_REASON_PRIORITY``
                                 gap this module has to fail closed around -- see
                                 ``_safe_aggregate``)
  - guardrails/budgets.py      (``BudgetTracker`` -- shared, scan-aggregate, NOT internally
                                 locked -- see ``ThreadSafeBudgetTracker``)
  - guardrails/allowlist.py    (``resolve_target``/``AllowlistDecision`` -- the network-layer
                                 allowlist re-check this module's own ``resolve_target`` node
                                 performs, as defense in depth; see ``api/main.py`` for the
                                 SEPARATE, synchronous ref->target_id resolution a request's
                                 ``POST /scans`` call needs BEFORE this graph ever runs)
  - verifier/verify.py         (``verify_finding``'s real signature/return shape --
                                 ``FindingVerification``, not an ``AggregateResult``; its
                                 documented "AGENT-FAILURE PRECEDENCE" design, which this module's
                                 own budget/telemetry overrides below are a DELIBERATE, narrower
                                 extension of, not a duplicate of)
  - docs/api-contract.md Sec3/Sec3a, guardrails/POLICY.md Sec2.4/Sec2.5/Sec4.2

THE TWO FAIL-OPEN GAPS THIS MODULE CLOSES, AT THE ORCHESTRATION LAYER (neither is a verifier bug
-- both are POLICY.md rules that only make sense once a WHOLE scan's budget/telemetry state is
visible, which ``verifier.verify.verify_finding`` -- deliberately scoped to one finding at a
time -- cannot see):

  1. **A budget breach that happens AFTER a class's phase-1 coverage already fully completed.**
     ``verify_finding`` only treats ``AgentRunResult.stopped_reason == "budget_exhausted"`` as
     meaningful when coverage is NOT proven (its own documented, correct-for-ITS-job design,
     narrowed specifically because this environment's ``stopped_reason="llm_error"`` fires on
     EVERY run here and must not be treated the same way -- see its module docstring's "AGENT-
     FAILURE PRECEDENCE"). If phase 1 finished cleanly and phase 2 then hit the budget ceiling,
     ``verify_finding`` legitimately scores a real ``not_exploitable`` from real, fully-checked
     phase-1 telemetry -- which can land as high as R4/PASS. guardrails/POLICY.md Sec2.4 is
     unconditional: "[a budget breach] ... recorded as inconclusive (not 'not exploitable', not
     'pass')" -- with no carve-out for "unless phase 1 already finished." See
     ``_override_budget_exhausted``. A ``confirmed_exploitable`` finding is never touched by
     this override (R1-R3 block regardless of budget status; a real, telemetry-confirmed exploit
     is never downgraded for running out of budget afterward).
  2. **No telemetry collector was reachable AT ALL for this scan.** ``verify_finding`` given an
     empty ``flow_records`` list correctly derives R8 (``coverage_not_proven``) -- a real,
     meaningful, SPECIFIC statement ("the collector ran, this class's coverage specifically
     wasn't proven"). This project's mitmproxy flow log lives in a Docker named volume with no
     documented host bind-mount path, and Docker is not running in this task's environment at
     all -- so "the collector itself could not even be consulted" is a materially different,
     STRONGER statement, matching ``api/evidence_report.schema.json``'s own
     ``InconclusiveReason.telemetry_failure`` wording exactly. See ``_load_flow_records``'s
     ``telemetry_reachable`` return value and ``_override_telemetry_unreachable``. Distinguished
     from "the collector ran, wrote files for other scans, but genuinely has nothing for THIS
     scan_id" (``flows_root`` exists as a directory, just no ``<scan_id>.jsonl`` in it) -- that
     case is left as ``verify_finding``'s own, correctly-derived R8, uncorrected.

WHY "findings" (the state key ``make_langgraph_node`` itself writes) IS NOT REUSED: each agent
node's returned dict already uses the key ``"findings"`` for
``AgentRunResult.to_finding_dict()`` -- which includes ``agent_self_report`` and is MISSING
every Verifier-owned field (``verdict``/``confidence``/``telemetry_evidence``/...). Putting a
real, schema-shaped ``Finding`` under that same name would both collide with
``additionalProperties: false`` (a real Finding has no ``agent_self_report`` field) and risk
exactly the Sec0 mistake this whole project is built to prevent (treating agent self-report as
authoritative). This module's own, independently-verified findings live under
``"final_findings"``; ``"findings"`` is kept in the graph state purely because
``make_langgraph_node`` needs an ``operator.add``-reducer slot to write into without raising a
LangGraph "multiple nodes updated the same key" error, and is otherwise ignored.

PARALLELISM: ``build_scan_graph`` fans the ``resolve_target`` node out to every requested vuln
class's own node via a single conditional edge that returns the LIST of node names to run next
(LangGraph's own documented multi-target conditional-edge convention, not a hand-rolled
``asyncio.gather``) -- ``.invoke()`` on the compiled graph (synchronous; every real
``ExploitAgent.run()`` call is itself synchronous, I/O-bound) runs same-superstep-ready nodes
concurrently via LangGraph's own internal thread pool. ``orchestrator/tests/test_graph.py``
proves this empirically with a ``threading.Barrier``, not just by inspection of this comment.

DOM-EVIDENCE WIRING (``dom_checker``, added so a real scan actually calls
``verifier.playwright_check`` -- see ``orchestrator/dom_verification.py`` for the real
implementation): every requested vuln-class node has its own edge straight to
``verify_and_aggregate`` -- the SAME fan-in join already described above -- so that node is
already, today, the one point in this graph guaranteed to run only once EVERY requested class's
own ``ExploitAgent.run()`` call (phase 1 AND phase 2 both) has fully finished. ``_run_dom_checker``
is called from inside ``_verify_and_aggregate_node``, at exactly that join, rather than via a new
graph node/edge of its own -- no topology change needed. ``state["dom_checker"]`` is ``None`` by
default (every hand-built ``initial_state`` dict in ``orchestrator/tests/test_graph.py``'s own
end-to-end LangGraph tests, and every call to :func:`run_scan` that does not pass
``dom_checker=``, never sets this key at all) -- so this is a strict, additive no-op unless a
caller opts in, preserving every pre-existing test's own documented "no real Playwright/network
involved" guarantee exactly; ``api/main.py`` is the one real caller that opts in by default (see
that module's own docstring).

Run: python3 -m pytest orchestrator/tests/test_graph.py -v
"""
from __future__ import annotations

import logging
import threading
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated, Any, Callable, Mapping, Optional, Sequence, TypedDict, Union

import operator

from langgraph.graph import StateGraph

from agents.base import AgentRunResult, TargetConfig, make_langgraph_node
from guardrails import allowlist
from guardrails import outcome as O
from guardrails.budgets import BudgetTracker
from verifier import flow_log
from verifier.playwright_check import PlaywrightCheckResult
from verifier.verify import verify_finding

from orchestrator import report_builder

logger = logging.getLogger("sentinelgate.orchestrator.graph")

#: Anything exposing a ``.run(**kwargs) -> AgentRunResult`` method matching
#: ``agents.base.ExploitAgent.run()``'s own keyword-argument contract -- deliberately duck-typed
#: (not pinned to ``ExploitAgent`` itself), the same posture ``agents.base.make_langgraph_node``
#: already takes and this module's own tests rely on (a fake, budget-breaking agent for the
#: budget-breach-mid-scan scenario is not, and does not need to be, a real ``ExploitAgent``).
AgentLike = Any

_SANDBOX_FAILURE = "sandbox_failure"
_INTERNAL_ERROR = "internal_error"
_TELEMETRY_FAILURE = "telemetry_failure"
_BUDGET_EXHAUSTED = "budget_exhausted"


class ScanGraphState(TypedDict, total=False):
    target: TargetConfig
    budget_tracker: Any
    scan_id: str
    llm_config: Optional[dict[str, Any]]
    policy_cloud_opt_in: Optional[dict[str, Any]]
    acknowledged_at: Optional[str]
    cloud_pricing_usd_per_million: Optional[float]
    allowlist_entries: list[Any]
    vuln_classes: list[str]
    confidence_threshold: float
    confidence_review_lower_bound: float
    flows_root: Optional[str]
    filesystem_roots: Sequence[str]
    dom_results_by_class: Mapping[str, Mapping[str, PlaywrightCheckResult]]
    # Real, injectable DOM-evidence computation -- see _run_dom_checker/orchestrator/
    # dom_verification.py and this module's own "DOM-EVIDENCE WIRING" docstring section. None
    # (the default -- never set by any pre-existing test's own hand-built initial_state, or by
    # run_scan() unless a caller passes dom_checker=) means "no real DOM check performed here" --
    # a strict, additive no-op, never a silent behavior change to anything that predates it.
    dom_checker: Optional[Callable[[TargetConfig, Sequence[str], str], Mapping[str, Mapping[str, Any]]]]
    # Written by make_langgraph_node's own node shape -- see module docstring's "WHY findings
    # ... IS NOT REUSED". Never read back as authoritative by anything in this module.
    findings: Annotated[list[dict[str, Any]], operator.add]
    agent_run_results: Annotated[list[AgentRunResult], operator.add]
    # {"vuln_class": ..., "error": "<repr>"} -- recorded by _agent_node's own exception guard,
    # never raised by make_langgraph_node itself (which does not catch anything).
    agent_errors: Annotated[list[dict[str, str]], operator.add]
    allowlist_decision: Optional[Any]
    final_findings: list[dict[str, Any]]
    finding_outcomes: list[O.FindingOutcome]
    finding_verifications: list[Any]
    gate_verdict: Optional[str]
    inconclusive_reason: Optional[str]


# ---------------------------------------------------------------------------
# Thread-safety wrapper (see module docstring -- guardrails/budgets.py has no locking of its
# own; this orchestrator deliberately runs agents concurrently).
# ---------------------------------------------------------------------------


class ThreadSafeBudgetTracker:
    """Serializes every call into one real :class:`guardrails.budgets.BudgetTracker` behind a
    single lock.

    Wraps, never modifies, the real (already-built, already-tested) ``BudgetTracker`` --
    confirmed directly against that file that it has no ``threading`` import and no locking of
    its own. Every public method it exposes is duck-type-compatible with what
    ``agents.base.ExploitAgent.run()`` actually calls (``start_scan``/``start_agent``/
    ``record_step``/``check_wallclock``/``is_breached``/``breach``/``usage`` -- confirmed by
    reading ``agents/base.py`` in full: it never does an ``isinstance(budget_tracker,
    BudgetTracker)`` check, only ever calls these methods), so this is a safe drop-in
    replacement for the state's ``budget_tracker`` value.

    NOT exercised under real thread contention with assertions on exact intermediate counts
    (CPython's GIL already makes a single dict/int mutation atomic enough that the unprotected
    version rarely visibly corrupts state in a short test run) -- this is a correctness fix for
    the general case (two agent threads concurrently incrementing the same shared scan-aggregate
    counters), not a response to an observed failure in this environment specifically. Flagged
    as such, not claimed load-tested.
    """

    def __init__(self, inner: BudgetTracker) -> None:
        self._inner = inner
        self._lock = threading.Lock()

    def start_scan(self) -> None:
        with self._lock:
            self._inner.start_scan()

    def start_agent(self, agent_id: str) -> None:
        with self._lock:
            self._inner.start_agent(agent_id)

    def record_step(
        self, agent_id: str, tokens: int = 0, spend_usd: float = 0.0, is_retry: bool = False
    ) -> None:
        with self._lock:
            self._inner.record_step(agent_id, tokens=tokens, spend_usd=spend_usd, is_retry=is_retry)

    def check_wallclock(self, agent_id: Optional[str] = None) -> None:
        with self._lock:
            self._inner.check_wallclock(agent_id)

    def is_breached(self, agent_id: Optional[str] = None) -> bool:
        with self._lock:
            return self._inner.is_breached(agent_id)

    def breach(self, agent_id: Optional[str] = None) -> Any:
        with self._lock:
            return self._inner.breach(agent_id)

    def usage(self) -> dict[str, Any]:
        with self._lock:
            return self._inner.usage()


# ---------------------------------------------------------------------------
# Per-class agent node: make_langgraph_node, wrapped so one agent's bug can never lose every
# sibling class's results (POLICY.md Sec4's fail-safe default applies to THIS scan's other
# classes too, not only to the whole-scan case -- see _synthesize_finding's "never ran" path).
# ---------------------------------------------------------------------------


def _agent_node(agent: AgentLike, vuln_class: str, agent_id: str) -> Callable[[Mapping[str, Any]], dict[str, Any]]:
    inner_node = make_langgraph_node(agent, agent_id=agent_id)

    def node(state: Mapping[str, Any]) -> dict[str, Any]:
        try:
            return inner_node(state)
        except Exception as exc:  # noqa: BLE001 -- a buggy/raising agent must never crash the whole scan
            logger.exception(
                "agent node vuln_class=%s agent_id=%s raised; recording an internal_error for "
                "this class only, every other requested class still completes normally",
                vuln_class, agent_id,
            )
            return {"agent_errors": [{"vuln_class": vuln_class, "error": f"{type(exc).__name__}: {exc}"}]}

    return node


def _resolve_target_node(state: Mapping[str, Any]) -> dict[str, Any]:
    """Defense-in-depth re-check (guardrails/POLICY.md Sec3.1): the API layer has already
    resolved the request's ``target.ref`` to a concrete ``target_id`` before this graph is ever
    invoked (see ``api/main.py``) -- this node re-validates that SAME ``target_id`` against the
    allowlist independently, inside the graph, so a config change or a programming error between
    those two points still fails closed rather than silently spawning agents against a
    not-actually-allowed target.
    """
    target: TargetConfig = state["target"]
    entries = state.get("allowlist_entries") or []
    decision = allowlist.resolve_target(target.target_id, entries)
    if not decision.allowed:
        logger.error(
            "resolve_target node: target_id=%r is not allowed (%s) -- aborting before any agent "
            "runs (POLICY.md Sec3.1)", target.target_id, decision.reason,
        )
    return {"allowlist_decision": decision}


def _route_after_resolve(state: Mapping[str, Any]) -> list[str]:
    decision = state.get("allowlist_decision")
    if decision is None or not getattr(decision, "allowed", False):
        return ["verify_and_aggregate"]
    return list(state["vuln_classes"])


# ---------------------------------------------------------------------------
# Flow-log loading -- see module docstring, fail-open gap (2).
# ---------------------------------------------------------------------------


def _load_flow_records(
    flows_root: Optional[Union[str, Path]], scan_id: str
) -> tuple[list[dict[str, Any]], bool]:
    """Returns ``(records, telemetry_collector_reachable)``.

    ``telemetry_collector_reachable=False`` whenever ``flows_root`` is unset, or set but not an
    existing directory -- "we have no way to even ask this scan's telemetry collector anything."
    ``True`` (with an empty ``records`` list) when ``flows_root`` IS a real directory but this
    specific ``<scan_id>.jsonl`` does not exist in it -- "the collector is reachable, it simply
    has nothing for this scan" (a real, meaningful R8/``coverage_not_proven`` case, left to
    ``verifier.verify.verify_finding`` to derive on its own, never overridden by this module --
    see ``_override_telemetry_unreachable``, which is deliberately NOT applied in this branch).
    """
    if not flows_root:
        return [], False
    root = Path(flows_root)
    if not root.is_dir():
        return [], False
    path = root / f"{scan_id}.jsonl"
    try:
        return flow_log.load_flow_log(path), True
    except FileNotFoundError:
        return [], True


def _canaries_from_http_calls(agent_result: AgentRunResult) -> dict[str, str]:
    """Best-effort, NARROW recovery of a phase-1 payload's canary straight from the agent's OWN
    ``HttpCallRecord.url`` values -- path-embedded canaries only (e.g. an LFI/path-traversal
    template). Does NOT recover a query-string/form/body-embedded canary -- the majority case.

    ``agents.base.AgentRunResult`` never retains a canary field anywhere (confirmed directly
    against ``agents/base.py``: ``HttpCallRecord`` has no ``canary`` attribute at all) --
    ``verifier/flow_log.py``'s own module docstring names this the "CANARY-PROVENANCE GAP" and
    provides ``extract_canary()`` as the documented recovery path, intended primarily for
    regex-searching a REAL mitmproxy flow record (which captures the actual bytes that crossed
    the wire, including the full query string/body). This function reuses that exact function
    (never reimplemented) against a synthetic ``{"url": ...}`` pseudo-record built from each
    real HTTP call this agent itself made -- BUT ``agents.base.ExploitAgent._send_payload_template``
    sets ``HttpCallRecord.url = target.base_url + rendered.path`` BEFORE httpx appends any
    ``params=``/form/body content (confirmed directly against that real function, not assumed):
    for a query-param-based template (most of them -- e.g.
    ``agents.payloads.sqli.juiceshop_search_union_canary_sqlite_master``'s canary lives in
    ``query_params_template``, never in ``path_pattern``), this recovers NOTHING, because the
    canary was never in the recorded ``url`` string to begin with. It only ever finds something
    for a template whose canary is embedded directly in the URL PATH itself (e.g. an LFI/path-
    traversal template reading ``/../../{{SG_CANARY}}``). This is therefore a narrow, genuinely
    useful-but-limited second recovery path, not the general-purpose one this function's own
    first-draft docstring overclaimed (caught by this task's own advisor review, not by a test --
    see this task's final response) -- ``verify_finding``'s own ``canaries_by_payload_id``
    parameter treats whatever this returns as an override, falling back to searching the real
    flow log itself (via ``extract_canary`` against the REAL flow record, which DOES capture the
    full query string) for any ``payload_id`` not covered here, so correctness never depends on
    this function finding anything.
    """
    recovered: dict[str, str] = {}
    for call in agent_result.http_calls:
        if call.payload_id in recovered:
            continue
        canary = flow_log.extract_canary({"url": call.url})
        if canary:
            recovered[call.payload_id] = canary
    return recovered


# ---------------------------------------------------------------------------
# Finding synthesis / overrides -- see module docstring's two numbered fail-open gaps.
# ---------------------------------------------------------------------------


def _synthesize_finding(
    vuln_class: str, reason: str, *, agent_type: str = "static"
) -> tuple[dict[str, Any], O.FindingOutcome]:
    """A class this scan could not evaluate at all (never ran, or its node raised) -- R9.

    api/evidence_report.schema.json structurally requires at least one Finding per entry in
    ``vuln_classes_requested``, even on total failure (see that field's own description) -- this
    is what supplies it.
    """
    finding = {
        "id": str(uuid.uuid4()),
        "vuln_class": vuln_class,
        "verdict": "inconclusive",
        "confidence": 0.0,
        "summary": f"{vuln_class}: no usable result for this class (reason={reason}).",
        "telemetry_evidence": [],
        "agent_type": agent_type,
        "review_status": "not_applicable",
    }
    outcome = O.FindingOutcome(
        rule_id="R9",
        automatic_outcome="inconclusive",
        reviewable=False,
        inconclusive_reason=reason,
        effective_verdict="inconclusive",
    )
    return finding, outcome


def _override_budget_exhausted(
    finding: dict[str, Any], outcome: O.FindingOutcome, agent_result: AgentRunResult
) -> tuple[dict[str, Any], O.FindingOutcome]:
    """Close fail-open gap (1) -- see module docstring. Never touches an already-``confirmed_
    exploitable`` finding (R1-R3 block regardless of budget status)."""
    if finding["verdict"] == "confirmed_exploitable":
        return finding, outcome
    vuln_class = finding["vuln_class"]
    overridden, new_outcome = _synthesize_finding(vuln_class, _BUDGET_EXHAUSTED, agent_type=finding["agent_type"])
    overridden["id"] = finding["id"]
    overridden["summary"] = (
        f"{vuln_class}: agent stopped due to budget exhaustion (guardrails/POLICY.md Sec2.4) "
        f"before a trustworthy verdict could be reached; this agent's own stopped_reason was "
        f"{agent_result.stopped_reason!r}. A would-be verdict={finding['verdict']!r} "
        f"confidence={finding['confidence']!r}, scored from whatever telemetry WAS collected "
        f"before the breach, was discarded rather than trusted -- a budget breach is never "
        f"scored as a clean result, per policy, regardless of how clean the partial evidence "
        f"looked."
    )
    return overridden, new_outcome


def _override_telemetry_unreachable(
    finding: dict[str, Any], outcome: O.FindingOutcome
) -> tuple[dict[str, Any], O.FindingOutcome]:
    """Close fail-open gap (2) -- see module docstring. Never touches an already-``confirmed_
    exploitable`` finding (a confirmed exploit does not depend on collector reachability)."""
    if finding["verdict"] == "confirmed_exploitable":
        return finding, outcome
    vuln_class = finding["vuln_class"]
    overridden, new_outcome = _synthesize_finding(vuln_class, _TELEMETRY_FAILURE, agent_type=finding["agent_type"])
    overridden["id"] = finding["id"]
    overridden["summary"] = (
        f"{vuln_class}: no telemetry collector was reachable for this scan at all (flows_root "
        f"not configured, or not found on disk) -- a would-be verdict={finding['verdict']!r} "
        f"confidence={finding['confidence']!r}, scored with zero real coverage/evidence signal, "
        f"was discarded rather than trusted."
    )
    return overridden, new_outcome


def _safe_aggregate(outcomes: Sequence[O.FindingOutcome]) -> tuple[str, Optional[str]]:
    """guardrails.outcome.aggregate_scan_verdict used to raise ``ValueError`` -- instead of
    returning cleanly -- when every INCONCLUSIVE outcome's reason was exactly
    ``"confidence_below_review_floor"`` (R7), because ``INCONCLUSIVE_REASON_PRIORITY`` omitted
    that value. Fixed at the source in guardrails/outcome.py (2026-10-31); the branch below is
    now unreachable for that specific case but is kept as this module's guardrails/POLICY.md
    Sec4.2 top-level handler for ``aggregate_scan_verdict`` generally -- still fails closed with
    a schema-valid ``internal_error`` reason for anything else unexpected from that call
    (defensive; every other raise path in ``aggregate_scan_verdict`` is documented as
    unreachable given this module's own one-outcome-per-requested-class invariant).
    """
    try:
        return O.aggregate_scan_verdict(list(outcomes))
    except ValueError as exc:
        reasons = {fo.inconclusive_reason for fo in outcomes if fo.automatic_outcome == "inconclusive"}
        if reasons and reasons <= {"confidence_below_review_floor"}:
            logger.error(
                "aggregate_scan_verdict hit the documented guardrails.outcome."
                "INCONCLUSIVE_REASON_PRIORITY/R7 gap (%s) -- failing closed with "
                "inconclusive_reason=confidence_below_review_floor", exc,
            )
            return "inconclusive", "confidence_below_review_floor"
        logger.exception("aggregate_scan_verdict raised unexpectedly -- failing closed as internal_error")
        return "inconclusive", _INTERNAL_ERROR


# ---------------------------------------------------------------------------
# The verify+aggregate step -- a plain function (directly unit-testable without any LangGraph
# involvement at all) plus a thin node adapter around it.
# ---------------------------------------------------------------------------


def verify_and_aggregate(
    *,
    vuln_classes: Sequence[str],
    agent_run_results: Sequence[AgentRunResult],
    agent_errors: Sequence[Mapping[str, str]],
    allowlist_decision: Optional[Any],
    confidence_threshold: float,
    confidence_review_lower_bound: float,
    scan_id: str,
    flows_root: Optional[Union[str, Path]] = None,
    filesystem_roots: Sequence[Union[str, Path]] = (),
    dom_results_by_class: Optional[Mapping[str, Mapping[str, PlaywrightCheckResult]]] = None,
) -> dict[str, Any]:
    """For every requested vuln class, produce exactly one real ``Finding`` (via
    ``verifier.verify.verify_finding``, or a synthesized R9 -- see ``_synthesize_finding`` --
    for a class with no usable ``AgentRunResult`` at all), apply this module's two documented
    fail-open overrides, then call ``guardrails.outcome.aggregate_scan_verdict`` (via
    ``_safe_aggregate``) for the scan-level verdict.
    """
    dom_results_by_class = dom_results_by_class or {}
    results_by_class = {r.vuln_class: r for r in agent_run_results}
    errors_by_class = {e["vuln_class"]: e.get("error", "") for e in agent_errors}
    flow_records, telemetry_reachable = _load_flow_records(flows_root, scan_id)
    target_not_allowed = allowlist_decision is not None and not getattr(allowlist_decision, "allowed", False)

    findings: list[dict[str, Any]] = []
    outcomes: list[O.FindingOutcome] = []
    verifications: list[Any] = []

    for vuln_class in vuln_classes:
        agent_result = results_by_class.get(vuln_class)

        if agent_result is None:
            reason = _SANDBOX_FAILURE if target_not_allowed else _INTERNAL_ERROR
            finding, outcome = _synthesize_finding(vuln_class, reason)
            if vuln_class in errors_by_class:
                finding["summary"] = (
                    f"{vuln_class}: agent node raised before producing a result "
                    f"({errors_by_class[vuln_class]})."
                )
            findings.append(finding)
            outcomes.append(outcome)
            continue

        try:
            fv = verify_finding(
                agent_result,
                flow_records=flow_records,
                confidence_threshold=confidence_threshold,
                confidence_review_lower_bound=confidence_review_lower_bound,
                finding_id=str(uuid.uuid4()),
                flows_root=flows_root,
                filesystem_roots=filesystem_roots,
                dom_results=dom_results_by_class.get(vuln_class),
                canaries_by_payload_id=_canaries_from_http_calls(agent_result),
            )
            finding = fv.finding
            outcome = O.FindingOutcome(
                rule_id=fv.rule_id,
                automatic_outcome=fv.automatic_outcome,
                reviewable=fv.reviewable,
                inconclusive_reason=fv.inconclusive_reason,
                effective_verdict=finding["verdict"],
            )
            verifications.append(fv)
        except Exception:  # noqa: BLE001 -- a Verifier bug must never crash the whole scan
            logger.exception("verify_finding raised for vuln_class=%s -- failing this class closed", vuln_class)
            finding, outcome = _synthesize_finding(vuln_class, _INTERNAL_ERROR, agent_type=agent_result.agent_type)

        if agent_result.stopped_reason == "budget_exhausted":
            finding, outcome = _override_budget_exhausted(finding, outcome, agent_result)
        elif not telemetry_reachable:
            finding, outcome = _override_telemetry_unreachable(finding, outcome)

        findings.append(finding)
        outcomes.append(outcome)

    gate_verdict, inconclusive_reason = _safe_aggregate(outcomes)

    return {
        "final_findings": findings,
        "finding_outcomes": outcomes,
        "finding_verifications": verifications,
        "gate_verdict": gate_verdict,
        "inconclusive_reason": inconclusive_reason,
    }


def _run_dom_checker(state: Mapping[str, Any]) -> Mapping[str, Mapping[str, Any]]:
    """Real, injectable DOM-evidence computation -- see module docstring's "DOM-EVIDENCE
    WIRING" and ``orchestrator/dom_verification.py``.

    ``state["dom_checker"]`` is ``None`` by default, which makes this a pure, zero-cost pass-
    through of whatever ``state["dom_results_by_class"]`` already holds (``{}`` unless a test
    injected something directly) -- this is the path every pre-existing test in
    ``orchestrator/tests/test_graph.py`` takes, completely unaffected by this function's
    existence. A statically test-injected ``state["dom_results_by_class"]`` entry for a given
    vuln_class always wins over whatever a real ``dom_checker`` would have computed for that
    SAME class -- a test that explicitly supplies one is asserting something specific about it
    and must never have it silently overwritten by a real browser call it never asked for.
    """
    static_results = dict(state.get("dom_results_by_class") or {})
    dom_checker = state.get("dom_checker")
    if dom_checker is None:
        return static_results
    try:
        computed = dict(dom_checker(state["target"], state["vuln_classes"], state["scan_id"]) or {})
    except Exception:  # noqa: BLE001 -- a dom_checker bug must never crash the whole scan
        logger.exception("dom_checker raised -- continuing this scan with no real DOM evidence")
        computed = {}
    return {**computed, **static_results}


def _verify_and_aggregate_node(state: Mapping[str, Any]) -> dict[str, Any]:
    return verify_and_aggregate(
        vuln_classes=state["vuln_classes"],
        agent_run_results=state.get("agent_run_results", []),
        agent_errors=state.get("agent_errors", []),
        allowlist_decision=state.get("allowlist_decision"),
        confidence_threshold=state["confidence_threshold"],
        confidence_review_lower_bound=state["confidence_review_lower_bound"],
        scan_id=state["scan_id"],
        flows_root=state.get("flows_root"),
        filesystem_roots=state.get("filesystem_roots") or (),
        dom_results_by_class=_run_dom_checker(state),
    )


# ---------------------------------------------------------------------------
# Graph construction
# ---------------------------------------------------------------------------


def build_scan_graph(agents_by_class: Mapping[str, AgentLike], vuln_classes: Sequence[str]):
    """Build and compile the per-scan ``StateGraph``: ``resolve_target`` fans out (via a single
    conditional edge returning the list of requested vuln-class node names -- LangGraph's own
    documented multi-target convention) to one node per requested class, each of which joins back
    into ``verify_and_aggregate``.

    Deliberately compiled with NO checkpointer (the default): this state holds objects that are
    not meaningfully checkpoint-serializable for this use case (``BudgetTracker``/
    ``ThreadSafeBudgetTracker`` holds a real ``threading.Lock``; ``TargetConfig``/
    ``AgentRunResult`` are plain dataclasses but this graph is invoked once, synchronously, for
    the lifetime of one scan -- there is nothing to resume from a checkpoint for).
    """
    graph = StateGraph(ScanGraphState)
    graph.add_node("resolve_target", _resolve_target_node)
    graph.add_node("verify_and_aggregate", _verify_and_aggregate_node)
    for vuln_class in vuln_classes:
        agent = agents_by_class[vuln_class]
        graph.add_node(vuln_class, _agent_node(agent, vuln_class, f"{vuln_class}-static-agent"))
        graph.add_edge(vuln_class, "verify_and_aggregate")
    graph.set_entry_point("resolve_target")
    graph.add_conditional_edges("resolve_target", _route_after_resolve)
    graph.set_finish_point("verify_and_aggregate")
    return graph.compile()


# ---------------------------------------------------------------------------
# The one entry point api/main.py's background task calls: resolve, run, verify, aggregate,
# assemble -- end to end, for one scan.
# ---------------------------------------------------------------------------


@dataclass
class ScanRequestParams:
    """Everything one scan needs that is NOT already-built-elsewhere config/policy state --
    i.e. the resolved, request-specific facts ``api/main.py`` has already worked out (target
    resolution, budget/confidence precedence) before calling :func:`run_scan`.
    """

    scan_id: str
    target: TargetConfig
    target_name: str
    target_ref: str
    allowlist_entries: list[Any]
    isolation_level: str
    sandbox_targets: list[str]
    commit_sha: Optional[str]
    image_digest: Optional[str]
    vuln_classes: list[str]
    llm_config: Optional[dict[str, Any]]
    policy_cloud_opt_in: Optional[dict[str, Any]]
    acknowledged_at: Optional[str]
    confidence_threshold: float
    confidence_review_lower_bound: float
    budget_policy: dict[str, Any]
    budget_override: Optional[dict[str, Any]]
    started_at: datetime


def run_scan(
    params: ScanRequestParams,
    *,
    agent_builder: Callable[[str], AgentLike],
    flows_root: Optional[str] = None,
    filesystem_roots: Sequence[str] = (),
    dom_results_by_class: Optional[Mapping[str, Mapping[str, PlaywrightCheckResult]]] = None,
    dom_checker: Optional[Callable[[TargetConfig, Sequence[str], str], Mapping[str, Mapping[str, Any]]]] = None,
    trace_dir: Optional[str] = None,
    clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
) -> dict[str, Any]:
    """Run one whole scan end to end and return the complete, schema-valid evidence report dict.

    ``agent_builder`` is called once per entry in ``params.vuln_classes`` (production callers
    pass ``agents.get_agent``; tests inject fakes/pre-built agents directly) -- this is the one
    dependency-injection seam this function needs, matching ``agents.get_agent``'s own documented
    contract ("one call per vuln class, once per scan's agent roster").

    ``dom_checker``, if given, is called exactly once, at the graph's own ``verify_and_aggregate``
    fan-in join (see module docstring's "DOM-EVIDENCE WIRING") -- ``(target, vuln_classes,
    scan_id) -> {vuln_class: {payload_id: PlaywrightCheckResult}}``, merged into whatever
    ``dom_results_by_class`` was ALSO given directly (a static value for a given vuln_class
    always wins over the computed one for that same class). ``None`` (the default) means no
    real DOM check runs at all -- ``api/main.py`` is the one real caller that passes
    ``orchestrator.dom_verification.dom_checker_for_scan`` by default; every test in this
    project that does not pass this parameter is completely unaffected by its existence.

    POLICY.md Sec4.2's top-level exception handler: ANY unhandled exception from building the
    graph or invoking it (a real bug, not an expected runtime outcome -- every expected failure
    mode inside the graph already degrades to a synthesized R9 finding instead of raising) is
    caught here and turned into an all-classes ``internal_error`` inconclusive report, never an
    unhandled exception escaping this function. This is the backstop; ``_agent_node`` and
    ``verify_and_aggregate``'s own try/excepts are meant to make this rarely the path actually
    taken.
    """
    tracker = ThreadSafeBudgetTracker(BudgetTracker(params.budget_policy, params.budget_override))
    tracker.start_scan()

    initial_state: dict[str, Any] = {
        "target": params.target,
        "budget_tracker": tracker,
        "scan_id": params.scan_id,
        "llm_config": params.llm_config,
        "policy_cloud_opt_in": params.policy_cloud_opt_in,
        "acknowledged_at": params.acknowledged_at,
        "allowlist_entries": params.allowlist_entries,
        "vuln_classes": list(params.vuln_classes),
        "confidence_threshold": params.confidence_threshold,
        "confidence_review_lower_bound": params.confidence_review_lower_bound,
        "flows_root": flows_root,
        "filesystem_roots": list(filesystem_roots),
        "dom_results_by_class": dom_results_by_class or {},
        "dom_checker": dom_checker,
        "findings": [],
        "agent_run_results": [],
        "agent_errors": [],
    }

    try:
        agents_by_class = {vc: agent_builder(vc) for vc in params.vuln_classes}
        compiled = build_scan_graph(agents_by_class, params.vuln_classes)
        final_state = compiled.invoke(initial_state)
        final_findings = final_state["final_findings"]
        gate_verdict = final_state["gate_verdict"]
        inconclusive_reason = final_state["inconclusive_reason"]
        trace_payload: Any = {
            "scan_id": params.scan_id,
            "agent_run_results": [_agent_run_result_to_dict(r) for r in final_state.get("agent_run_results", [])],
            "agent_errors": list(final_state.get("agent_errors", [])),
            "finding_outcomes": [
                {
                    "rule_id": fo.rule_id,
                    "automatic_outcome": fo.automatic_outcome,
                    "reviewable": fo.reviewable,
                    "inconclusive_reason": fo.inconclusive_reason,
                    "effective_verdict": fo.effective_verdict,
                }
                for fo in final_state.get("finding_outcomes", [])
            ],
        }
    except Exception as exc:  # noqa: BLE001 -- POLICY.md Sec4.2: this is the top-level, must-never-leak handler
        logger.exception("scan %s: graph construction/invocation raised -- failing the whole scan closed", params.scan_id)
        return build_internal_error_report(
            params, reason=_INTERNAL_ERROR,
            detail=f"graph construction/invocation raised: {type(exc).__name__}: {exc}",
            budget_usage=tracker.usage(), trace_dir=trace_dir, clock=clock,
        )

    finished_at = clock()
    agent_trace_ref = report_builder.persist_agent_trace(params.scan_id, trace_payload, trace_dir=trace_dir)

    return report_builder.build_evidence_report(
        scan_id=params.scan_id,
        target_name=params.target_name,
        target_ref=params.target_ref,
        commit_sha=params.commit_sha,
        image_digest=params.image_digest,
        started_at=params.started_at,
        finished_at=finished_at,
        vuln_classes_requested=params.vuln_classes,
        confidence_threshold_applied=params.confidence_threshold,
        confidence_review_lower_bound_applied=params.confidence_review_lower_bound,
        findings=final_findings,
        llm_config=params.llm_config,
        policy_cloud_opt_in=params.policy_cloud_opt_in,
        acknowledged_at=params.acknowledged_at,
        budget_usage={**tracker.usage(), "wall_clock_seconds_used": (finished_at - params.started_at).total_seconds()},
        isolation_level=params.isolation_level,
        sandbox_targets=params.sandbox_targets,
        agent_trace_ref=agent_trace_ref,
        gate_verdict=gate_verdict,
        inconclusive_reason=inconclusive_reason,
    )


def build_internal_error_report(
    params: ScanRequestParams,
    *,
    reason: str = _INTERNAL_ERROR,
    detail: Optional[str] = None,
    budget_usage: Optional[Mapping[str, Any]] = None,
    trace_dir: Optional[str] = None,
    clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
) -> dict[str, Any]:
    """Build a complete, schema-valid, all-requested-classes-inconclusive evidence report
    directly from ``params`` alone, bypassing the graph entirely.

    Used by :func:`run_scan`'s own POLICY.md Sec4.2 top-level handler, and deliberately exposed
    here (not a private, underscore-prefixed helper) so a CALLER's own outer handler (e.g.
    ``api/main.py``'s background task, for the vanishingly-rare case where something even
    ``run_scan`` itself could not catch still occurs -- a second, independent safety net, not a
    sign this one is expected to be needed) can produce an equally real, schema-valid report
    instead of merely setting ``status=failed`` with no evidence to point ``evidence_url`` at.
    """
    findings: list[dict[str, Any]] = []
    outcomes: list[O.FindingOutcome] = []
    for vuln_class in params.vuln_classes:
        finding, outcome = _synthesize_finding(vuln_class, reason)
        findings.append(finding)
        outcomes.append(outcome)
    gate_verdict, inconclusive_reason = _safe_aggregate(outcomes)

    now = clock()
    started_at = params.started_at or now
    trace_payload = {"scan_id": params.scan_id, "error": detail or reason}
    agent_trace_ref = report_builder.persist_agent_trace(params.scan_id, trace_payload, trace_dir=trace_dir)

    return report_builder.build_evidence_report(
        scan_id=params.scan_id,
        target_name=params.target_name,
        target_ref=params.target_ref,
        commit_sha=params.commit_sha,
        image_digest=params.image_digest,
        started_at=started_at,
        finished_at=now,
        vuln_classes_requested=params.vuln_classes,
        confidence_threshold_applied=params.confidence_threshold,
        confidence_review_lower_bound_applied=params.confidence_review_lower_bound,
        findings=findings,
        llm_config=params.llm_config,
        policy_cloud_opt_in=params.policy_cloud_opt_in,
        acknowledged_at=params.acknowledged_at,
        budget_usage=dict(budget_usage) if budget_usage is not None else {
            "steps_used": 0, "tokens_used": 0,
            "wall_clock_seconds_used": (now - started_at).total_seconds(), "spend_usd_used": 0.0,
        },
        isolation_level=params.isolation_level,
        sandbox_targets=params.sandbox_targets,
        agent_trace_ref=agent_trace_ref,
        gate_verdict=gate_verdict,
        inconclusive_reason=inconclusive_reason,
    )


def _agent_run_result_to_dict(result: AgentRunResult) -> dict[str, Any]:
    """Best-effort, trace-only serialization of one ``AgentRunResult`` (used solely for
    :func:`orchestrator.report_builder.persist_agent_trace`'s payload -- never part of the
    schema-bound evidence report itself). Deliberately hand-rolled rather than
    ``dataclasses.asdict`` so a future ``AgentRunResult`` field that is not itself trivially
    serializable (e.g. anything callable) cannot break trace persistence.

    ``transcript`` ("model thinking" visibility -- a later task's own brief): ``agents.base.
    ExploitAgent.run()`` already builds ``AgentRunResult.transcript`` as the real phase-2
    tool-calling message history (system prompt, RAG/baseline observations, every assistant
    message INCLUDING its ``tool_calls``, every ``role="tool"`` result, every re-prompt nudge) --
    that field already existed before this task; the actual gap closed HERE is that this
    function, the one boundary between an in-memory ``AgentRunResult`` and the persisted
    ``agent_traces/<scan_id>.json`` file, was silently dropping it. Nothing in ``agents/base.py``
    was changed to do this -- see that module's own docstring/this task's final write-up for why
    that heavily-tested, security-sensitive module did not need to be touched at all.

    Safe to persist verbatim, not merely convenient: every transcript entry is the EXACT dict
    object ``agents.base.ExploitAgent.run()`` also appended to the real ``messages`` list it sent
    to the LLM (same list, same references -- confirmed by reading that loop), so any untrusted
    content inside it (an HTTP response body, a RAG chunk) already went through
    ``guardrails.prompt_injection.wrap_observation`` BEFORE it ever reached either list --
    persisting ``transcript`` cannot bypass or duplicate-unwrap that wrapping, because there is
    no unwrapped form anywhere in this object to begin with; it only ever holds what the model
    itself was actually shown. ``getattr(..., "transcript", None) or []`` defends only against a
    hypothetical non-``AgentRunResult`` ``AgentLike`` result stand-in that predates this field
    (every real caller/test fixture already supplies it -- see ``orchestrator/tests/_fixtures.py``
    ``make_agent_run_result``), never because a real run can omit it.
    """
    return {
        "vuln_class": result.vuln_class,
        "agent_id": result.agent_id,
        "agent_type": result.agent_type,
        "target_id": result.target_id,
        "scan_id": result.scan_id,
        "summary": result.summary,
        "affected_endpoint": result.affected_endpoint,
        "agent_self_report": {
            "verdict_hint": result.agent_self_report.verdict_hint,
            "confidence_hint": result.agent_self_report.confidence_hint,
            "rationale": result.agent_self_report.rationale,
        },
        "http_calls": [
            {
                "payload_id": c.payload_id, "method": c.method, "url": c.url,
                "status_code": c.status_code, "elapsed_ms": c.elapsed_ms, "error": c.error,
            }
            for c in result.http_calls
        ],
        "budget_usage": result.budget_usage,
        "stopped_reason": result.stopped_reason,
        "inconclusive_reason": result.inconclusive_reason,
        "transcript": list(getattr(result, "transcript", None) or []),
    }
