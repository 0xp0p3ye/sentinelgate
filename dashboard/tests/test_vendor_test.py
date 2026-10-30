"""Tests for dashboard/vendor_test.py, against a mocked HTTP transport
(httpx.MockTransport) -- never a real live Groq/NVIDIA/OpenAI/Anthropic
call. A real live call against an actual vendor is a manual/integration
check, explicitly out of scope for this unit-test suite (see
dashboard/vendor_test.py's own module docstring).

Run: python3 -m pytest dashboard/tests/test_vendor_test.py -v
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import httpx

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from dashboard import crypto, vendor_test  # noqa: E402

FAKE_SECRET = "sk-FAKE-vendor-test-secret-0000000000"


def _vendor(**overrides: Any) -> dict[str, Any]:
    base = {
        "provider_type": "openai",
        "base_url": None,
        "model_default": None,
        "api_key_source": "env_var",
        "api_key_env_var": "GROQ_API_TEST_VAR",
        "encrypted_api_key": None,
    }
    base.update(overrides)
    return base


# ============================================================================
# local / Ollama
# ============================================================================


def test_local_success_reports_model_count():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/tags"
        return httpx.Response(200, json={"models": [{"name": "a"}, {"name": "b"}]})

    result = vendor_test.test_vendor_connection(
        _vendor(provider_type="local", api_key_source="none"),
        transport=httpx.MockTransport(handler),
    )
    assert result.ok is True
    assert "2 model(s)" in result.message


def test_local_connect_error_reported_cleanly():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    result = vendor_test.test_vendor_connection(
        _vendor(provider_type="local", api_key_source="none"),
        transport=httpx.MockTransport(handler),
    )
    assert result.ok is False
    assert "not reachable" in result.message


def test_local_timeout_reported_cleanly():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.TimeoutException("timed out", request=request)

    result = vendor_test.test_vendor_connection(
        _vendor(provider_type="local", api_key_source="none"),
        transport=httpx.MockTransport(handler),
    )
    assert result.ok is False
    assert "timed out" in result.message


# ============================================================================
# openai (and OpenAI-compatible, e.g. Groq/NVIDIA NIM, via base_url)
# ============================================================================


def _openai_success_handler(request: httpx.Request) -> httpx.Response:
    return httpx.Response(
        200,
        json={
            "choices": [{"message": {"content": "OK", "tool_calls": []}}],
            "usage": {"prompt_tokens": 9, "completion_tokens": 1},
        },
    )


def test_openai_success_resolves_key_from_env_var(monkeypatch):
    monkeypatch.setenv("GROQ_API_TEST_VAR", "gsk-FAKE-env-var-value")
    result = vendor_test.test_vendor_connection(
        _vendor(provider_type="openai", api_key_source="env_var", api_key_env_var="GROQ_API_TEST_VAR"),
        transport=httpx.MockTransport(_openai_success_handler),
    )
    assert result.ok is True
    assert "completion token" in result.message


def test_openai_sends_a_non_empty_tools_array_not_an_empty_one(monkeypatch):
    """Regression test: OpenAI's chat-completions API rejects an
    explicitly empty `tools` array with a 400 -- the payload this module
    actually sends must carry at least one tool."""
    monkeypatch.setenv("GROQ_API_TEST_VAR", "gsk-FAKE")
    captured: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        import json as _json

        captured["tools"] = _json.loads(request.content)["tools"]
        return _openai_success_handler(request)

    vendor_test.test_vendor_connection(
        _vendor(provider_type="openai", api_key_source="env_var", api_key_env_var="GROQ_API_TEST_VAR"),
        transport=httpx.MockTransport(handler),
    )
    assert len(captured["tools"]) >= 1


def test_openai_fails_fast_without_any_http_call_when_base_url_set_but_model_default_missing(monkeypatch):
    monkeypatch.setenv("GROQ_API_TEST_VAR", "gsk-FAKE")
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return _openai_success_handler(request)

    result = vendor_test.test_vendor_connection(
        _vendor(
            provider_type="openai",
            api_key_source="env_var",
            api_key_env_var="GROQ_API_TEST_VAR",
            base_url="https://api.groq.com/openai/v1",
            model_default=None,
        ),
        transport=httpx.MockTransport(handler),
    )
    assert result.ok is False
    assert "model_default" in result.message
    assert calls == []  # fails BEFORE any network call -- never silently sends the wrong model name


def test_openai_missing_env_var_fails_without_any_http_call():
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, json={})

    result = vendor_test.test_vendor_connection(
        _vendor(provider_type="openai", api_key_source="env_var", api_key_env_var="GROQ_API_TEST_VAR_UNSET"),
        transport=httpx.MockTransport(handler),
    )
    assert result.ok is False
    assert "GROQ_API_TEST_VAR_UNSET" in result.message
    assert "not set" in result.message
    assert calls == []  # key resolution failed before any network call was attempted


def test_openai_401_reported_as_authentication_failed(monkeypatch):
    monkeypatch.setenv("GROQ_API_TEST_VAR", "gsk-FAKE-wrong-value")

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"error": {"message": "invalid api key, definitely secret"}})

    result = vendor_test.test_vendor_connection(
        _vendor(provider_type="openai", api_key_source="env_var", api_key_env_var="GROQ_API_TEST_VAR"),
        transport=httpx.MockTransport(handler),
    )
    assert result.ok is False
    assert "401" in result.message
    assert "authentication failed" in result.message
    # The raw response body (which could echo back something sensitive)
    # must never appear in the result message -- only the status code.
    assert "invalid api key" not in result.message


def test_openai_timeout_reported_cleanly(monkeypatch):
    monkeypatch.setenv("GROQ_API_TEST_VAR", "gsk-FAKE")

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.TimeoutException("timed out", request=request)

    result = vendor_test.test_vendor_connection(
        _vendor(provider_type="openai", api_key_source="env_var", api_key_env_var="GROQ_API_TEST_VAR"),
        transport=httpx.MockTransport(handler),
    )
    assert result.ok is False
    assert "timed out" in result.message


def test_openai_non_json_response_does_not_leak_raw_body(monkeypatch):
    """agents/llm_client.OpenAIChatClient wraps a JSON-decode failure in a
    message that embeds the raw response body (`{data!r}`) -- this result
    must never surface that text verbatim."""
    monkeypatch.setenv("GROQ_API_TEST_VAR", "gsk-FAKE")

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"not json at all, SENSITIVE-MARKER")

    result = vendor_test.test_vendor_connection(
        _vendor(provider_type="openai", api_key_source="env_var", api_key_env_var="GROQ_API_TEST_VAR"),
        transport=httpx.MockTransport(handler),
    )
    assert result.ok is False
    assert "SENSITIVE-MARKER" not in result.message


def test_openai_fake_api_key_never_appears_in_any_result_message(monkeypatch):
    monkeypatch.setenv("GROQ_API_TEST_VAR", FAKE_SECRET)

    def handler(request: httpx.Request) -> httpx.Response:
        # Even if the key leaked into a header, assert the RESULT (what
        # this function returns to its caller) never carries it -- the
        # thing under test here is the leak boundary of the return value,
        # not whether httpx sent the header (it must, to authenticate).
        return httpx.Response(401, json={"error": {"message": "nope"}})

    result = vendor_test.test_vendor_connection(
        _vendor(provider_type="openai", api_key_source="env_var", api_key_env_var="GROQ_API_TEST_VAR"),
        transport=httpx.MockTransport(handler),
    )
    assert FAKE_SECRET not in result.message
    assert FAKE_SECRET not in repr(result)


# ============================================================================
# anthropic
# ============================================================================


def _anthropic_success_handler(request: httpx.Request) -> httpx.Response:
    return httpx.Response(
        200,
        json={
            "content": [{"type": "text", "text": "OK"}],
            "usage": {"input_tokens": 9, "output_tokens": 1},
        },
    )


def test_anthropic_success_resolves_key_from_encrypted_storage(monkeypatch):
    key = crypto.Fernet.generate_key().decode("ascii")
    monkeypatch.setenv(crypto.ENCRYPTION_KEY_ENV_VAR, key)
    encrypted = crypto.encrypt_secret("sk-ant-FAKE-value")
    result = vendor_test.test_vendor_connection(
        _vendor(provider_type="anthropic", api_key_source="encrypted", api_key_env_var=None, encrypted_api_key=encrypted),
        transport=httpx.MockTransport(_anthropic_success_handler),
    )
    assert result.ok is True


def test_anthropic_wrong_encryption_key_reports_re_enter_key_message(monkeypatch):
    other_key = crypto.Fernet.generate_key().decode("ascii")
    monkeypatch.setenv(crypto.ENCRYPTION_KEY_ENV_VAR, other_key)
    encrypted_under_a_different_key = crypto.encrypt_secret(
        "sk-ant-FAKE", env={crypto.ENCRYPTION_KEY_ENV_VAR: crypto.Fernet.generate_key().decode("ascii")}
    )
    result = vendor_test.test_vendor_connection(
        _vendor(
            provider_type="anthropic",
            api_key_source="encrypted",
            api_key_env_var=None,
            encrypted_api_key=encrypted_under_a_different_key,
        ),
        transport=httpx.MockTransport(lambda request: httpx.Response(200, json={})),
    )
    assert result.ok is False
    assert "re-enter" in result.message


def test_anthropic_403_reported_as_authentication_failed(monkeypatch):
    key = crypto.Fernet.generate_key().decode("ascii")
    monkeypatch.setenv(crypto.ENCRYPTION_KEY_ENV_VAR, key)
    encrypted = crypto.encrypt_secret("sk-ant-FAKE")

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, json={"error": {"message": "forbidden, secret detail"}})

    result = vendor_test.test_vendor_connection(
        _vendor(provider_type="anthropic", api_key_source="encrypted", api_key_env_var=None, encrypted_api_key=encrypted),
        transport=httpx.MockTransport(handler),
    )
    assert result.ok is False
    assert "403" in result.message
    assert "forbidden, secret detail" not in result.message


# ============================================================================
# Provider type with no key source resolvable at all
# ============================================================================


def test_unsupported_api_key_source_combination_fails_gracefully():
    result = vendor_test.test_vendor_connection(
        _vendor(provider_type="openai", api_key_source="none", api_key_env_var=None),
        transport=httpx.MockTransport(lambda request: httpx.Response(200, json={})),
    )
    assert result.ok is False
    assert "nothing to resolve" in result.message
