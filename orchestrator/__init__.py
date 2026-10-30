"""orchestrator -- turns every already-built SentinelGate component into one actual scan.

This package is the integration layer: it does not reimplement anything already decided
elsewhere (guardrails/outcome.py's R1-R9 table, guardrails/budgets.py's circuit breaker,
verifier/verify.py's telemetry-backed Finding construction) -- it wires them together, in the
order guardrails/POLICY.md describes, and is the one place that has to reconcile what happens
when those already-tested modules' documented behavior does not quite line up (a budget breach
that happens after full coverage already completed; an aggregate call that hits a documented gap
in guardrails/outcome.py's own reason-priority table; a telemetry collector that was never
reachable at all in this environment). See ``graph.py`` and ``report_builder.py``'s own module
docstrings for exactly where, and why.

Modules:
  - ``graph``          -- the LangGraph ``StateGraph`` wiring one scan: resolve target -> fan out
                           to the requested vuln classes' agents (run concurrently) -> verify each
                           agent's result into a real ``Finding`` -> aggregate into a scan-level
                           ``gate_verdict``/``inconclusive_reason``.
  - ``report_builder``  -- assembles and self-validates the complete, schema-valid evidence
                           report dict from one scan's results.

Run: python3 -m pytest orchestrator/ -v
"""
from __future__ import annotations

__all__ = ["graph", "report_builder"]
