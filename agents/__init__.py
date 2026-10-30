"""SentinelGate agent runtime package.

Hosts the LLM-driven exploit-agent runtime (``agents.base.ExploitAgent``) and the four concrete
vuln-class specialist factories (``agents.sqli``, ``agents.xss``, ``agents.rce``,
``agents.upload_traversal``), each wiring that runtime to its matching curated payload list
(``agents.payloads``) and a fixed, operator-authored, vuln-class-specific system prompt grounded
via ``rag.retrieve`` (through ``agents.grounding``).

``get_agent(vuln_class)`` is the one entry point the orchestrator (built later, by a different
component) is expected to call to obtain a ready-to-run agent for a given vulnerability class;
see its docstring for exactly which parameters are vuln-class-scoped (resolved here, at
construction time) vs. scan-scoped (left to the orchestrator's later ``ExploitAgent.run()`` call).
"""
from __future__ import annotations

from typing import Any, Callable

from agents.base import (
    AgentRunResult,
    AgentSelfReport,
    ExploitAgent,
    HttpCallRecord,
    TargetConfig,
    VERDICT_HINTS,
    make_langgraph_node,
)
from agents.payloads import VULN_CLASSES

__all__ = [
    "ExploitAgent",
    "AgentRunResult",
    "AgentSelfReport",
    "HttpCallRecord",
    "TargetConfig",
    "VERDICT_HINTS",
    "make_langgraph_node",
    "get_agent",
]

#: vuln_class -> the factory module's build_agent(**kwargs) callable, resolved lazily (see
#: get_agent) so importing this package does not eagerly pull in every specialist's own imports
#: (notably agents.grounding -> rag.retrieve -> qdrant_client/requests) for a caller that only
#: ever needs one vuln class.
_BUILDERS: dict[str, Callable[..., ExploitAgent]] = {}


def _resolve_builder(vuln_class: str) -> Callable[..., ExploitAgent]:
    if vuln_class in _BUILDERS:
        return _BUILDERS[vuln_class]
    if vuln_class == "sqli":
        from agents.sqli import build_agent
    elif vuln_class == "xss":
        from agents.xss import build_agent
    elif vuln_class == "rce":
        from agents.rce import build_agent
    elif vuln_class == "upload_traversal":
        from agents.upload_traversal import build_agent
    else:
        raise ValueError(f"unknown vuln_class {vuln_class!r}; expected one of {VULN_CLASSES}")
    _BUILDERS[vuln_class] = build_agent
    return build_agent


def get_agent(vuln_class: str, **kwargs: Any) -> ExploitAgent:
    """Build and return a ready-to-run :class:`agents.base.ExploitAgent` for ``vuln_class``.

    This is the one entry point the orchestrator is expected to call -- one call per vuln class,
    once per scan's agent roster. Everything resolved here (the curated payload list, the fixed
    system prompt, best-effort RAG grounding) is vuln-class-scoped and target-independent;
    everything scan-scoped (which target, the shared ``guardrails.budgets.BudgetTracker``,
    ``scan_id``, the BYOK ``llm_config``) is supplied later, to the returned agent's own
    ``.run(...)`` call -- not here, because the SAME agent returned by one ``get_agent("sqli")``
    call can legitimately run against either sandbox target in the course of one scan (most vuln
    classes have payload templates ``applicable_targets`` for both).

    ``**kwargs`` are forwarded to the vuln-class factory's ``build_agent()`` (see e.g.
    ``agents.sqli.build_agent``) and from there to ``ExploitAgent.__init__`` -- e.g.
    ``rag_context=None`` to skip RAG grounding, or ``ollama_model=...``/``ollama_base_url=...`` to
    override the local-provider default.

    Raises ``ValueError`` for anything not in ``agents.payloads.VULN_CLASSES``.
    """
    builder = _resolve_builder(vuln_class)
    return builder(**kwargs)
