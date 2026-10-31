"""Tests for agents/llm_pool.py -- the shared Groq/NVIDIA-NIM key-pool rotation/failover wrapper.

Round-robin/failover tests use a real httpx.MockTransport per pool member, wired through a real
agents.llm_client.OpenAIChatClient per member -- the same mocked-transport pattern
agents/tests/test_llm_client.py already uses -- so a real LlmCallError.status_code/
provider_error_code actually has to flow from a real mocked HTTP response, through
OpenAIChatClient.chat(), into this module's failover decision; nothing here is faked at the
LlmClient level for those tests. A few bookkeeping-only tests (lazy construction / close()) reuse
agents/tests/_fakes.py's existing FakeLlmClient instead, where no HTTP semantics are under test.

No real GROQ_API_*/NVIDIA_NIM_API_KEY value is ever read or required by this file -- every test
either supplies its own client_factory (bypassing env-var resolution entirely) or, where the
default client_factory IS exercised, monkeypatches a clearly-fake, SentinelGate-test-only env var
name, never one of the real pool names.

Run: python3 -m pytest agents/tests/test_llm_pool.py -v
"""
from __future__ import annotations

import json

import httpx
import pytest

from agents.llm_client import LlmCallError, OpenAIChatClient
from agents.llm_pool import (
    DEFAULT_GROQ_BASE_URL,
    DEFAULT_NVIDIA_NIM_BASE_URL,
    PoolExhaustedError,
    PoolMember,
    RotatingPoolChatClient,
    _DEFAULT_SHARED_CURSOR,
    _SharedPoolCursor,
    _default_client_factory,
    _rewrite_tool_call_ids,
    _safe_tool_call_id,
    build_default_shared_pool_client,
    default_shared_pool_members,
)
from agents.tests._fakes import FakeLlmClient, make_plain_text_result


def _mock_openai_client(label: str, handler) -> OpenAIChatClient:
    return OpenAIChatClient(
        api_key=f"test-key-for-{label}",
        model=f"model-{label}",
        base_url=f"http://pool-test.invalid/{label}",
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
    )


def _record_and_succeed(label: str, log: list[str], captured_requests: list[httpx.Request] | None = None):
    def handler(request: httpx.Request) -> httpx.Response:
        log.append(label)
        if captured_requests is not None:
            captured_requests.append(request)
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": f"ok-from-{label}"}}], "usage": {"prompt_tokens": 1, "completion_tokens": 1}},
        )

    return handler


def _record_and_fail(label: str, log: list[str], status_code: int, body: dict | None = None):
    def handler(request: httpx.Request) -> httpx.Response:
        log.append(label)
        return httpx.Response(status_code, json=body if body is not None else {"error": {"message": f"status {status_code}"}})

    return handler


def _members(*labels: str) -> list[PoolMember]:
    return [
        PoolMember(label=label, api_key_env_var=f"UNUSED_TEST_ENV_{label}", base_url=f"http://unused/{label}", model=f"model-{label}")
        for label in labels
    ]


GROQ_413_RATE_LIMIT_BODY = {"error": {"message": "Request too large ... tokens per minute (TPM)", "type": "tokens", "code": "rate_limit_exceeded"}}


# --- per-call round-robin ---------------------------------------------------------------------
def test_successive_calls_on_one_instance_round_robin_across_members():
    members = _members("m0", "m1", "m2")
    log: list[str] = []
    clients = {m.label: _mock_openai_client(m.label, _record_and_succeed(m.label, log)) for m in members}
    pool = RotatingPoolChatClient(members, client_factory=lambda m: clients[m.label])

    assert pool.current_member_label is None  # nothing has run yet
    results = [pool.chat([{"role": "user", "content": "hi"}], []).content for _ in range(5)]
    assert results == ["ok-from-m0", "ok-from-m1", "ok-from-m2", "ok-from-m0", "ok-from-m1"]
    assert log == ["m0", "m1", "m2", "m0", "m1"]
    assert pool.current_member_label == "m1"


def test_shared_cursor_round_robins_across_different_instances_too():
    members = _members("m0", "m1", "m2")
    cursor = _SharedPoolCursor(member_count=3)
    log: list[str] = []
    clients = {m.label: _mock_openai_client(m.label, _record_and_succeed(m.label, log)) for m in members}

    def make_pool():
        return RotatingPoolChatClient(members, client_factory=lambda m: clients[m.label], cursor=cursor)

    # Simulate 5 separate agent runs (agents/base.py builds one fresh LlmClient per run) each
    # making exactly one call -- the shared cursor must still round-robin across them.
    labels_used = [make_pool().chat([], []).content for _ in range(5)]
    assert labels_used == ["ok-from-m0", "ok-from-m1", "ok-from-m2", "ok-from-m0", "ok-from-m1"]


# --- rate-limit-triggered failover ------------------------------------------------------------
def test_429_triggers_failover_to_the_next_member():
    members = _members("m0", "m1", "m2")
    log: list[str] = []
    clients = {
        "m0": _mock_openai_client("m0", _record_and_fail("m0", log, 429)),
        "m1": _mock_openai_client("m1", _record_and_succeed("m1", log)),
        "m2": _mock_openai_client("m2", _record_and_succeed("m2", log)),
    }
    pool = RotatingPoolChatClient(members, client_factory=lambda m: clients[m.label])

    result = pool.chat([{"role": "user", "content": "hi"}], [])
    assert result.content == "ok-from-m1"
    assert log == ["m0", "m1"]
    assert pool.current_member_label == "m1"
    assert pool.model == "model-m1"


def test_groq_413_rate_limit_exceeded_shape_also_triggers_failover():
    # Live-verified (2026-10-31) real Groq shape for a single over-budget request -- HTTP 413,
    # not 429. See this task's own final response for the full writeup.
    members = _members("m0", "m1")
    log: list[str] = []
    clients = {
        "m0": _mock_openai_client("m0", _record_and_fail("m0", log, 413, GROQ_413_RATE_LIMIT_BODY)),
        "m1": _mock_openai_client("m1", _record_and_succeed("m1", log)),
    }
    pool = RotatingPoolChatClient(members, client_factory=lambda m: clients[m.label])

    result = pool.chat([], [])
    assert result.content == "ok-from-m1"
    assert log == ["m0", "m1"]


def test_a_413_without_the_rate_limit_error_code_does_not_trigger_failover():
    members = _members("m0", "m1")
    log: list[str] = []
    clients = {
        "m0": _mock_openai_client("m0", _record_and_fail("m0", log, 413, {"error": {"message": "payload too large", "code": "something_else"}})),
        "m1": _mock_openai_client("m1", _record_and_succeed("m1", log)),
    }
    pool = RotatingPoolChatClient(members, client_factory=lambda m: clients[m.label])

    with pytest.raises(LlmCallError) as exc_info:
        pool.chat([], [])
    assert exc_info.value.status_code == 413
    assert not isinstance(exc_info.value, PoolExhaustedError)
    assert log == ["m0"]  # m1 never tried


def test_failover_wraps_around_the_ring_trying_every_member_until_success():
    members = _members("m0", "m1", "m2")
    log: list[str] = []
    clients = {
        "m0": _mock_openai_client("m0", _record_and_fail("m0", log, 429)),
        "m1": _mock_openai_client("m1", _record_and_fail("m1", log, 429)),
        "m2": _mock_openai_client("m2", _record_and_succeed("m2", log)),
    }
    pool = RotatingPoolChatClient(members, client_factory=lambda m: clients[m.label])
    result = pool.chat([], [])
    assert result.content == "ok-from-m2"
    assert log == ["m0", "m1", "m2"]


def test_all_members_rate_limited_raises_pool_exhausted_error():
    members = _members("m0", "m1", "m2")
    log: list[str] = []
    clients = {m.label: _mock_openai_client(m.label, _record_and_fail(m.label, log, 429)) for m in members}
    pool = RotatingPoolChatClient(members, client_factory=lambda m: clients[m.label])

    with pytest.raises(PoolExhaustedError) as exc_info:
        pool.chat([], [])
    assert isinstance(exc_info.value, LlmCallError)
    assert log == ["m0", "m1", "m2"]


def test_non_rate_limit_error_propagates_without_trying_the_next_member():
    members = _members("m0", "m1")
    log: list[str] = []
    clients = {
        "m0": _mock_openai_client("m0", _record_and_fail("m0", log, 500)),
        "m1": _mock_openai_client("m1", _record_and_succeed("m1", log)),
    }
    pool = RotatingPoolChatClient(members, client_factory=lambda m: clients[m.label])

    with pytest.raises(LlmCallError) as exc_info:
        pool.chat([], [])
    assert exc_info.value.status_code == 500
    assert not isinstance(exc_info.value, PoolExhaustedError)
    assert log == ["m0"]  # m1 was never even tried


# --- tool_call_id rewriting (the NVIDIA NIM hang workaround) ----------------------------------
def test_safe_tool_call_id_is_deterministic_and_shaped_like_nims_own_ids():
    rewritten = _safe_tool_call_id("fc_1b4f46b5-b5ef-4282-abe3-2bb810049f81")
    assert rewritten == _safe_tool_call_id("fc_1b4f46b5-b5ef-4282-abe3-2bb810049f81")
    assert rewritten.startswith("chatcmpl-tool-")
    suffix = rewritten[len("chatcmpl-tool-"):]
    assert len(suffix) == 16
    assert all(c in "0123456789abcdef" for c in suffix)


def test_safe_tool_call_id_differs_for_different_inputs():
    assert _safe_tool_call_id("fc_aaa") != _safe_tool_call_id("fc_bbb")


def test_rewrite_tool_call_ids_keeps_assistant_and_tool_message_paired():
    messages = [
        {"role": "user", "content": "go"},
        {
            "role": "assistant",
            "content": "",
            "tool_calls": [{"id": "fc_original", "type": "function", "function": {"name": "send_request", "arguments": "{}"}}],
        },
        {"role": "tool", "tool_call_id": "fc_original", "name": "send_request", "content": "{}"},
    ]
    rewritten = _rewrite_tool_call_ids(messages)
    assistant_id = rewritten[1]["tool_calls"][0]["id"]
    tool_id = rewritten[2]["tool_call_id"]
    assert assistant_id == tool_id
    assert assistant_id == _safe_tool_call_id("fc_original")
    # Original messages/dicts must be untouched.
    assert messages[1]["tool_calls"][0]["id"] == "fc_original"
    assert messages[2]["tool_call_id"] == "fc_original"


def test_rewrite_tool_call_ids_leaves_non_tool_messages_unchanged():
    messages = [{"role": "user", "content": "hello"}, {"role": "assistant", "content": "hi there"}]
    assert _rewrite_tool_call_ids(messages) == messages


def test_pool_actually_sends_rewritten_ids_over_the_wire():
    members = _members("m0")
    captured: list[httpx.Request] = []
    log: list[str] = []
    clients = {"m0": _mock_openai_client("m0", _record_and_succeed("m0", log, captured))}
    pool = RotatingPoolChatClient(members, client_factory=lambda m: clients[m.label])

    history = [
        {"role": "user", "content": "go"},
        {
            "role": "assistant",
            "content": "",
            "tool_calls": [{"id": "fc_original", "type": "function", "function": {"name": "send_request", "arguments": "{}"}}],
        },
        {"role": "tool", "tool_call_id": "fc_original", "name": "send_request", "content": "{}"},
    ]
    pool.chat(history, [])
    sent_body = json.loads(captured[0].read())
    sent_assistant = next(m for m in sent_body["messages"] if m.get("role") == "assistant")
    sent_tool = next(m for m in sent_body["messages"] if m.get("role") == "tool")
    assert sent_assistant["tool_calls"][0]["id"] == _safe_tool_call_id("fc_original")
    assert sent_tool["tool_call_id"] == _safe_tool_call_id("fc_original")
    # The caller's own history (what agents/base.py keeps appending to) must be untouched.
    assert history[1]["tool_calls"][0]["id"] == "fc_original"


# --- construction-time validation -------------------------------------------------------------
def test_pool_requires_at_least_one_member():
    with pytest.raises(ValueError):
        RotatingPoolChatClient([], client_factory=lambda m: None)


def test_cursor_member_count_mismatch_raises():
    members = _members("m0", "m1")
    cursor = _SharedPoolCursor(member_count=3)
    with pytest.raises(ValueError):
        RotatingPoolChatClient(members, client_factory=lambda m: None, cursor=cursor)


def test_default_factory_pool_fails_fast_at_construction_on_missing_env_var(monkeypatch):
    monkeypatch.delenv("SENTINELGATE_TEST_POOL_DEFINITELY_UNSET", raising=False)
    members = [
        PoolMember(label="x", api_key_env_var="SENTINELGATE_TEST_POOL_DEFINITELY_UNSET", base_url="http://x", model="m")
    ]
    with pytest.raises(ValueError, match="SENTINELGATE_TEST_POOL_DEFINITELY_UNSET"):
        RotatingPoolChatClient(members)  # default client_factory, deliberately not overridden


def test_default_factory_pool_construction_does_not_require_env_vars_for_a_custom_factory(monkeypatch):
    # A custom client_factory does not consult os.environ at all here -- construction must not
    # demand env vars a custom factory never uses.
    monkeypatch.delenv("SENTINELGATE_TEST_POOL_DEFINITELY_UNSET_3", raising=False)
    members = [
        PoolMember(label="x", api_key_env_var="SENTINELGATE_TEST_POOL_DEFINITELY_UNSET_3", base_url="http://x", model="m")
    ]
    pool = RotatingPoolChatClient(members, client_factory=lambda m: FakeLlmClient([make_plain_text_result("ok")]))
    assert pool is not None


# --- _default_client_factory -------------------------------------------------------------------
def test_default_client_factory_builds_a_real_openai_client_with_the_members_shape(monkeypatch):
    monkeypatch.setenv("SENTINELGATE_TEST_POOL_FAKE_KEY", "sk-test-not-a-real-secret")
    member = PoolMember(
        label="x", api_key_env_var="SENTINELGATE_TEST_POOL_FAKE_KEY", base_url="http://example-vendor/v1", model="some-model"
    )
    client = _default_client_factory(member)
    try:
        assert isinstance(client, OpenAIChatClient)
        assert client.base_url == "http://example-vendor/v1"
        assert client.model == "some-model"
    finally:
        client.close()


def test_default_client_factory_raises_a_clear_error_when_env_var_unset(monkeypatch):
    monkeypatch.delenv("SENTINELGATE_TEST_POOL_DEFINITELY_UNSET_4", raising=False)
    member = PoolMember(label="x", api_key_env_var="SENTINELGATE_TEST_POOL_DEFINITELY_UNSET_4", base_url="http://x", model="m")
    with pytest.raises(LlmCallError):
        _default_client_factory(member)


# --- close() --------------------------------------------------------------------------------
def test_close_closes_only_the_member_clients_actually_constructed():
    members = _members("m0", "m1", "m2")
    cursor = _SharedPoolCursor(member_count=3, start_index=0)
    fakes = {m.label: FakeLlmClient([make_plain_text_result("ok")]) for m in members}
    pool = RotatingPoolChatClient(members, client_factory=lambda m: fakes[m.label], cursor=cursor)

    pool.chat([], [])  # claims index 0 -- only ever touches m0
    assert list(pool._clients.keys()) == ["m0"]

    pool.close()
    assert fakes["m0"].closed is True
    assert fakes["m1"].closed is False
    assert fakes["m2"].closed is False
    assert pool._clients == {}


# --- default_shared_pool_members / the real owner-decided pool shape -------------------------
def test_default_shared_pool_members_uses_the_real_env_var_names_in_order():
    members = default_shared_pool_members()
    assert [m.api_key_env_var for m in members] == ["GROQ_API_1", "GROQ_API_2", "GROQ_API_3", "NVIDIA_NIM_API_KEY"]
    assert len({m.label for m in members}) == len(members)  # every label distinct
    assert all(m.base_url == DEFAULT_GROQ_BASE_URL for m in members[:3])
    assert members[3].base_url == DEFAULT_NVIDIA_NIM_BASE_URL


def test_default_shared_pool_members_honors_model_overrides():
    members = default_shared_pool_members(groq_model="custom-groq-model", nvidia_nim_model="custom-nim-model")
    assert all(m.model == "custom-groq-model" for m in members[:3])
    assert members[3].model == "custom-nim-model"


# --- build_default_shared_pool_client: the actual cross-instance sharing integration point ----
def test_build_default_shared_pool_client_shares_the_module_level_cursor_across_calls():
    _DEFAULT_SHARED_CURSOR._next_index = 0  # deterministic reset -- this IS the shared singleton

    def fake_factory(member: PoolMember):
        return FakeLlmClient([make_plain_text_result("ok")], provider="openai", model=member.model)

    # Simulate 5 separate agent runs, each building its own pool via the real factory function
    # and making exactly one call -- the module-level singleton cursor must round-robin them.
    labels = []
    for _ in range(5):
        pool = build_default_shared_pool_client(client_factory=fake_factory)
        pool.chat([], [])
        labels.append(pool.current_member_label)
    assert labels == ["groq-1", "groq-2", "groq-3", "nvidia-nim", "groq-1"]
