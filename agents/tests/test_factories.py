"""Tests for agents/__init__.py's get_agent() entry point and the four vuln-class factories
(agents/sqli.py, agents/xss.py, agents/rce.py, agents/upload_traversal.py), including graceful
degradation when the RAG stack (Qdrant / nomic-embed-text) is unreachable -- which it genuinely
is in this environment (see this task's final response).

Run: python3 -m pytest agents/tests/test_factories.py -v
"""
from __future__ import annotations

import pytest

from agents import ExploitAgent, get_agent
from agents.payloads import VULN_CLASSES, get_payloads
from rag.retrieve import RetrievalError


@pytest.mark.parametrize("vuln_class", VULN_CLASSES)
def test_get_agent_builds_a_working_agent_for_every_vuln_class(vuln_class):
    agent = get_agent(vuln_class, rag_context=None)
    assert isinstance(agent, ExploitAgent)
    assert agent.vuln_class == vuln_class
    # PayloadTemplate instances that set a mapping-template field (query_params_template/
    # form_fields_template/headers_template) are not hashable (frozen dataclass auto-__hash__
    # over a MappingProxyType field raises) -- compare by name instead of via set().
    assert {t.name for t in agent.payloads} == {t.name for t in get_payloads(vuln_class)}
    assert agent.system_prompt.strip()
    # operator-authored system prompt never silently becomes empty/placeholder text
    assert "CRITICAL SAFETY RULE" in agent.system_prompt


def test_get_agent_rejects_unknown_vuln_class():
    with pytest.raises(ValueError, match="unknown vuln_class"):
        get_agent("not_a_real_vuln_class")


def test_get_agent_forwards_kwargs_to_exploit_agent_constructor():
    agent = get_agent("sqli", rag_context=None, ollama_model="qwen2.5:7b-instruct-custom")
    assert agent.ollama_model == "qwen2.5:7b-instruct-custom"


@pytest.mark.parametrize("vuln_class", VULN_CLASSES)
def test_get_agent_degrades_to_no_rag_context_when_qdrant_is_unreachable(monkeypatch, vuln_class):
    """The default rag_context="AUTO" path must not raise just because Qdrant/the embedding
    model aren't running -- this project's own brief: "you are not expected to bring the stack up
    ... use unit tests / mocked connections instead."
    """

    def _always_fails(*args, **kwargs):
        raise RetrievalError("Qdrant unreachable in this test")

    monkeypatch.setattr("rag.retrieve.retrieve", _always_fails)
    agent = get_agent(vuln_class)  # rag_context left at the "AUTO" default
    assert isinstance(agent, ExploitAgent)
    assert agent.rag_context is None


def test_every_factory_module_declares_a_vuln_class_specific_rag_query():
    from agents import rce, sqli, upload_traversal, xss

    queries = {sqli.RAG_QUERY, xss.RAG_QUERY, rce.RAG_QUERY, upload_traversal.RAG_QUERY}
    assert len(queries) == 4  # no two vuln classes accidentally share the same grounding query


def test_exploit_agent_rejects_a_payload_list_with_a_mismatched_vuln_class():
    sqli_payloads = get_payloads("sqli")
    with pytest.raises(ValueError, match="different vuln_class"):
        ExploitAgent("xss", sqli_payloads, "a system prompt", rag_context=None)


def test_exploit_agent_rejects_empty_payload_list():
    with pytest.raises(ValueError):
        ExploitAgent("sqli", [], "a system prompt", rag_context=None)


def test_exploit_agent_rejects_empty_system_prompt():
    with pytest.raises(ValueError):
        ExploitAgent("sqli", get_payloads("sqli"), "   ", rag_context=None)
