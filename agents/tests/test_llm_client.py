"""Tests for agents/llm_client.py -- all against a mocked HTTP transport (httpx.MockTransport),
never a live provider. See agents/tests/test_live_ollama_roundtrip.py for the one live-provider
exception.

Run: python3 -m pytest agents/tests/test_llm_client.py -v
"""
from __future__ import annotations

import json

import httpx
import pytest

from agents.llm_client import (
    AnthropicChatClient,
    LlmCallError,
    OllamaChatClient,
    OpenAIChatClient,
    ToolCall,
    _anthropic_translate_messages,
    _anthropic_translate_tools,
    _coerce_arguments,
    build_tool_schemas,
)


# --- build_tool_schemas --------------------------------------------------------------------
def test_build_tool_schemas_exposes_exactly_the_four_fixed_tools():
    tools = build_tool_schemas()
    names = [t["function"]["name"] for t in tools]
    assert names == ["send_request", "read_last_response", "plant_canary", "finish"]


def test_send_request_schema_never_exposes_a_headers_parameter():
    tools = build_tool_schemas()
    send_request = next(t for t in tools if t["function"]["name"] == "send_request")
    assert "headers" not in send_request["function"]["parameters"]["properties"]


def test_finish_schema_requires_verdict_hint_and_summary():
    tools = build_tool_schemas()
    finish = next(t for t in tools if t["function"]["name"] == "finish")
    assert set(finish["function"]["parameters"]["required"]) == {"verdict_hint", "summary"}


# --- _coerce_arguments ---------------------------------------------------------------------
@pytest.mark.parametrize(
    "raw,expected",
    [
        ({"a": 1}, {"a": 1}),
        ('{"a": 1}', {"a": 1}),
        ("", {}),
        (None, {}),
    ],
)
def test_coerce_arguments_handles_dict_and_json_string_and_empty(raw, expected):
    assert _coerce_arguments(raw) == expected


def test_coerce_arguments_falls_back_on_unparseable_string_without_raising():
    result = _coerce_arguments("{not valid json")
    assert result == {"_unparsed_arguments": "{not valid json"}


def test_coerce_arguments_falls_back_on_non_dict_json():
    result = _coerce_arguments("[1, 2, 3]")
    assert result == {"_unparsed_arguments": "[1, 2, 3]"}


# --- OllamaChatClient ------------------------------------------------------------------------
def test_ollama_client_parses_a_tool_call_with_dict_arguments():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/chat"
        body = json.loads(request.content)
        assert body["model"] == "qwen2.5:7b-instruct"
        assert body["stream"] is False
        return httpx.Response(
            200,
            json={
                "message": {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [{"function": {"name": "send_request", "arguments": {"method": "GET", "path": "/x"}}}],
                },
                "prompt_eval_count": 42,
                "eval_count": 7,
            },
        )

    client = OllamaChatClient(model="qwen2.5:7b-instruct", http_client=httpx.Client(transport=httpx.MockTransport(handler)))
    result = client.chat([{"role": "user", "content": "hi"}], build_tool_schemas())
    assert result.content == ""
    assert len(result.tool_calls) == 1
    assert result.tool_calls[0].name == "send_request"
    assert result.tool_calls[0].arguments == {"method": "GET", "path": "/x"}
    assert result.prompt_tokens == 42
    assert result.completion_tokens == 7


def test_ollama_client_parses_a_tool_call_with_json_string_arguments():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "message": {
                    "tool_calls": [
                        {"function": {"name": "plant_canary", "arguments": '{"token": "sgcanary-aaaa"}'}}
                    ],
                },
            },
        )

    client = OllamaChatClient(http_client=httpx.Client(transport=httpx.MockTransport(handler)))
    result = client.chat([], build_tool_schemas())
    assert result.tool_calls[0].arguments == {"token": "sgcanary-aaaa"}


def test_ollama_client_handles_plain_text_response_with_no_tool_calls():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"message": {"content": "just thinking out loud"}})

    client = OllamaChatClient(http_client=httpx.Client(transport=httpx.MockTransport(handler)))
    result = client.chat([], build_tool_schemas())
    assert result.content == "just thinking out loud"
    assert result.tool_calls == ()


def test_ollama_client_raises_llm_call_error_on_http_failure():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="internal server error")

    client = OllamaChatClient(http_client=httpx.Client(transport=httpx.MockTransport(handler)))
    with pytest.raises(LlmCallError):
        client.chat([], build_tool_schemas())


def test_ollama_client_raises_llm_call_error_on_non_json_body():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="not json at all")

    client = OllamaChatClient(http_client=httpx.Client(transport=httpx.MockTransport(handler)))
    with pytest.raises(LlmCallError):
        client.chat([], build_tool_schemas())


def test_ollama_client_close_closes_an_owned_client_but_not_an_injected_one():
    injected = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"message": {}})))
    client = OllamaChatClient(http_client=injected)
    client.close()
    assert not injected.is_closed

    owned_client = OllamaChatClient()
    owned_client.close()
    assert owned_client._client.is_closed


# --- OpenAIChatClient ------------------------------------------------------------------------
def test_openai_client_sends_bearer_auth_and_parses_tool_calls():
    seen_headers = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen_headers.update(request.headers)
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": "",
                            "tool_calls": [
                                {
                                    "id": "call_abc",
                                    "function": {"name": "finish", "arguments": '{"verdict_hint": "inconclusive", "summary": "done"}'},
                                }
                            ],
                        }
                    }
                ],
                "usage": {"prompt_tokens": 100, "completion_tokens": 20},
            },
        )

    client = OpenAIChatClient(api_key="sk-test-key", http_client=httpx.Client(transport=httpx.MockTransport(handler)))
    result = client.chat([{"role": "user", "content": "hi"}], build_tool_schemas())
    assert seen_headers.get("authorization") == "Bearer sk-test-key"
    assert result.tool_calls[0].id == "call_abc"
    assert result.tool_calls[0].arguments == {"verdict_hint": "inconclusive", "summary": "done"}
    assert result.prompt_tokens == 100
    assert result.completion_tokens == 20


def test_openai_client_requires_a_non_empty_api_key():
    with pytest.raises(ValueError):
        OpenAIChatClient(api_key="")


def test_openai_client_attaches_status_code_on_http_error():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, json={"error": {"message": "internal error"}})

    client = OpenAIChatClient(api_key="sk-test-key", http_client=httpx.Client(transport=httpx.MockTransport(handler)))
    with pytest.raises(LlmCallError) as exc_info:
        client.chat([], build_tool_schemas())
    assert exc_info.value.status_code == 500
    assert exc_info.value.provider_error_code is None


def test_openai_client_extracts_provider_error_code_from_a_groq_shaped_413_body():
    # Live-verified (2026-10-31) real Groq response shape for a single over-budget request --
    # see this task's own final response for the full writeup.
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            413,
            json={
                "error": {
                    "message": "Request too large for model ... on tokens per minute (TPM)",
                    "type": "tokens",
                    "code": "rate_limit_exceeded",
                }
            },
        )

    client = OpenAIChatClient(api_key="sk-test-key", http_client=httpx.Client(transport=httpx.MockTransport(handler)))
    with pytest.raises(LlmCallError) as exc_info:
        client.chat([], build_tool_schemas())
    assert exc_info.value.status_code == 413
    assert exc_info.value.provider_error_code == "rate_limit_exceeded"


def test_openai_client_provider_error_code_is_none_on_a_non_json_error_body():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, text="<html>service unavailable</html>")

    client = OpenAIChatClient(api_key="sk-test-key", http_client=httpx.Client(transport=httpx.MockTransport(handler)))
    with pytest.raises(LlmCallError) as exc_info:
        client.chat([], build_tool_schemas())
    assert exc_info.value.status_code == 503
    assert exc_info.value.provider_error_code is None


# --- AnthropicChatClient ----------------------------------------------------------------------
def test_anthropic_translate_messages_splits_system_and_translates_tool_round_trip():
    messages = [
        {"role": "system", "content": "you are an agent"},
        {"role": "user", "content": "go"},
        {
            "role": "assistant",
            "content": "",
            "tool_calls": [{"id": "call_1", "type": "function", "function": {"name": "send_request", "arguments": '{"method": "GET", "path": "/x"}'}}],
        },
        {"role": "tool", "tool_call_id": "call_1", "name": "send_request", "content": '{"status_code": 200}'},
    ]
    system, translated = _anthropic_translate_messages(messages)
    assert system == "you are an agent"
    assert translated[0] == {"role": "user", "content": "go"}
    assert translated[1]["role"] == "assistant"
    tool_use_block = next(b for b in translated[1]["content"] if b["type"] == "tool_use")
    assert tool_use_block["name"] == "send_request"
    assert tool_use_block["input"] == {"method": "GET", "path": "/x"}
    assert translated[2]["content"][0]["type"] == "tool_result"
    assert translated[2]["content"][0]["tool_use_id"] == "call_1"


def test_anthropic_translate_tools_shape():
    openai_tools = build_tool_schemas()
    translated = _anthropic_translate_tools(openai_tools)
    assert translated[0]["name"] == "send_request"
    assert "input_schema" in translated[0]
    assert "parameters" not in translated[0]


def test_anthropic_client_sends_x_api_key_and_parses_tool_use_block():
    seen_headers = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen_headers.update(request.headers)
        body = json.loads(request.content)
        assert body["system"] == "sys prompt"
        return httpx.Response(
            200,
            json={
                "content": [
                    {"type": "text", "text": "reasoning..."},
                    {"type": "tool_use", "id": "toolu_1", "name": "finish", "input": {"verdict_hint": "not_exploitable", "summary": "nothing found"}},
                ],
                "usage": {"input_tokens": 55, "output_tokens": 11},
            },
        )

    client = AnthropicChatClient(api_key="anthropic-test-key", http_client=httpx.Client(transport=httpx.MockTransport(handler)))
    result = client.chat([{"role": "system", "content": "sys prompt"}, {"role": "user", "content": "go"}], build_tool_schemas())
    assert seen_headers.get("x-api-key") == "anthropic-test-key"
    assert result.content == "reasoning..."
    assert result.tool_calls[0].name == "finish"
    assert result.tool_calls[0].arguments == {"verdict_hint": "not_exploitable", "summary": "nothing found"}
    assert result.prompt_tokens == 55
    assert result.completion_tokens == 11


def test_anthropic_client_requires_a_non_empty_api_key():
    with pytest.raises(ValueError):
        AnthropicChatClient(api_key="")
