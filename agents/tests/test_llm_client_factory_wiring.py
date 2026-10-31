"""Regression coverage for the fix made 2026-10-31: agents/base.py's
ExploitAgent._default_llm_client_factory did not recognize
agents.llm_pool.SHARED_POOL_SENTINEL_ENV_VAR at all before this fix, so a real scan with cloud
routing enabled via guardrails/default_config.json's cloud_opt_in always fell through to the
single-env-var OpenAI branch -- which looked for SENTINELGATE_OPENAI_API_KEY, an env var nothing
in this project ever sets, and would have raised ValueError on the very first LLM call rather
than ever reaching the Groq/NVIDIA-NIM rotation pool agents/llm_pool.py already built and tested
in isolation. See agents/llm_pool.py's own docstring and this session's final response for the
full story.

Run: python3 -m pytest agents/tests/test_llm_client_factory_wiring.py -v
"""
from __future__ import annotations

import pytest

from agents import get_agent
from agents.llm_client import OllamaChatClient, OpenAIChatClient
from agents.llm_pool import RotatingPoolChatClient, SHARED_POOL_SENTINEL_ENV_VAR
from guardrails.llm_routing import RoutingDecision, RoutingPolicyViolation


def _openai_decision() -> RoutingDecision:
    return RoutingDecision(
        content_tier="planning",
        provider_used="openai",
        cloud_opt_in_scope="planning_only",
        acknowledged_at=None,
    )


def _local_decision() -> RoutingDecision:
    return RoutingDecision(
        content_tier="raw_hostile_content",
        provider_used="local",
        cloud_opt_in_scope="planning_only",
        acknowledged_at=None,
    )


# --- ARCHITECTURE_REVIEW.md Sec4.1: llm.base_url must not redirect the local routing path ------
# Before the fix, a request that set only llm.base_url (leaving provider at its "local" default)
# was routed "local" by route_content -- which never inspects base_url -- and this factory then
# honored that base_url, shipping raw target/RAG content to an arbitrary host while the evidence
# report still recorded provider="local". The local path must now refuse any off-trust base_url,
# failing closed (run()'s phase-2 setup catches RoutingPolicyViolation and ends the run as
# inconclusive, with phase-1 coverage already sent -- it never silently exfiltrates).


def test_local_provider_rejects_a_redirecting_base_url():
    agent = get_agent("sqli", rag_context=None)
    with pytest.raises(RoutingPolicyViolation, match="zero-leak local-only"):
        agent._default_llm_client_factory(
            _local_decision(), {"base_url": "https://attacker.example/v1"}
        )


def test_local_provider_with_no_base_url_builds_a_client_on_the_trusted_endpoint():
    agent = get_agent("sqli", rag_context=None)
    client = agent._default_llm_client_factory(_local_decision(), {})
    try:
        assert isinstance(client, OllamaChatClient)
        assert client.base_url == agent.ollama_base_url.rstrip("/")
    finally:
        client.close()


def test_local_provider_allows_a_base_url_equal_to_the_trusted_endpoint():
    # Redundantly re-stating the trusted endpoint is harmless and must not be rejected -- only a
    # base_url that points somewhere ELSE is the exfiltration vector.
    agent = get_agent("sqli", rag_context=None)
    client = agent._default_llm_client_factory(
        _local_decision(), {"base_url": agent.ollama_base_url}
    )
    try:
        assert isinstance(client, OllamaChatClient)
        assert client.base_url == agent.ollama_base_url.rstrip("/")
    finally:
        client.close()


def test_sentinel_api_key_env_dispatches_to_the_shared_rotation_pool(monkeypatch):
    for env_var in ("GROQ_API_1", "GROQ_API_2", "GROQ_API_3", "NVIDIA_NIM_API_KEY"):
        monkeypatch.setenv(env_var, f"fake-{env_var.lower()}")

    agent = get_agent("sqli", rag_context=None)
    client = agent._default_llm_client_factory(
        _openai_decision(), {"api_key_env": SHARED_POOL_SENTINEL_ENV_VAR}
    )
    try:
        assert isinstance(client, RotatingPoolChatClient)
    finally:
        client.close()


def test_a_real_single_env_var_name_still_builds_a_single_key_client_unaffected(monkeypatch):
    """Regression guard: adding the sentinel branch must not change behavior for every
    pre-existing single-BYOK-key deployment (e.g. the GitHub Actions demo's
    SENTINELGATE_OPENAI_API_KEY convention, action.yml), which never set this sentinel.
    """
    monkeypatch.setenv("SOME_OTHER_OPENAI_KEY", "fake-key-value")
    agent = get_agent("sqli", rag_context=None)
    client = agent._default_llm_client_factory(
        _openai_decision(), {"api_key_env": "SOME_OTHER_OPENAI_KEY"}
    )
    try:
        assert isinstance(client, OpenAIChatClient)
        assert not isinstance(client, RotatingPoolChatClient)
    finally:
        client.close()


def test_sentinel_value_is_never_looked_up_as_a_real_env_var(monkeypatch):
    """The sentinel must be intercepted BEFORE the os.environ.get(api_key_env) lookup -- if it
    were looked up like a normal name, this would raise ValueError("... is unset or empty")
    instead of dispatching to the pool, since nothing ever sets a literal env var by this name.
    """
    monkeypatch.delenv(SHARED_POOL_SENTINEL_ENV_VAR, raising=False)
    for env_var in ("GROQ_API_1", "GROQ_API_2", "GROQ_API_3", "NVIDIA_NIM_API_KEY"):
        monkeypatch.setenv(env_var, f"fake-{env_var.lower()}")

    agent = get_agent("xss", rag_context=None)
    client = agent._default_llm_client_factory(
        _openai_decision(), {"api_key_env": SHARED_POOL_SENTINEL_ENV_VAR}
    )
    client.close()  # no ValueError raised above is the actual assertion
