"""dashboard/vendor_test.py -- one-shot, cheap connection test for a stored
llm_vendors row (POST /config/vendors/{id}/test).

A LIBRARY module, not a test module, despite its filename -- its public
function, `test_vendor_connection`, is exactly what this task's own brief
names it; see /conftest.py at the repo root for why pytest is told not to
collect this file by its name alone.

Resolves a vendor's real key value (decrypted, or read from the
referenced env var) ONLY inside this module's own call chain, and ONLY for
the duration of one connection attempt -- the key is never returned,
logged, or placed in any exception message this module raises. See
dashboard/vendors.py's module docstring for the companion half of this
same guarantee (never *stored* or *logged* on the write path); this
module is the read/USE side of it.

SIBLING-INTERFACE MISMATCHES FOUND AGAINST THE REAL agents/llm_client.py
(not guessed, not trusted from a summary -- see this task's final
write-up):
  * That module exposes only `LlmClient.chat(messages, tools)` -- there is
    no models-list method on OpenAIChatClient/AnthropicChatClient, even
    though "a models-list call" is one of this task's own two suggested
    cheap-test shapes. A real models-list HTTP call would need to be made
    directly via httpx, bypassing those classes entirely, which this
    module avoids doing for openai/anthropic specifically so it keeps
    reusing this project's own existing BYOK request-construction code
    (headers, base_url handling) rather than a second, parallel copy of
    it. local's Ollama check below DOES bypass OllamaChatClient, because
    that class also has no models-list method and `/api/tags` is a plain,
    unauthenticated GET with no chat-shaped request to reuse at all.
  * OpenAIChatClient.chat() has no max_tokens knob at all (unlike
    AnthropicChatClient, whose constructor takes one) -- its payload is
    always exactly `{"model", "messages", "tools"}`. This module cannot
    bound OpenAI's completion length the way it bounds Anthropic's
    (`max_tokens=16` below); the real backstop for OpenAI is this
    module's own CONNECTION_TEST_TIMEOUT_SECONDS (10s, far below
    agents/llm_client.LLM_HTTP_TIMEOUT_SECONDS' 120s default), not a token
    cap. A pathologically slow/long completion on the OpenAI side would
    still be cut off by that timeout (reported as "connection timed out",
    a slightly imprecise but safe classification) rather than hang this
    endpoint's response.
  * LlmCallError's own message embeds the raw provider response body on a
    JSON-decode failure (`f"...: {data!r}"` in both OpenAIChatClient and
    AnthropicChatClient) -- `_classify_llm_call_error` below NEVER reads
    `str(exc)` for exactly this reason, only `exc.__cause__`'s TYPE and,
    for an HTTPStatusError, its numeric status code.

Run: python3 -m pytest dashboard/tests/test_vendor_test.py -v
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Optional

import httpx
from cryptography.fernet import InvalidToken

from agents.llm_client import (
    DEFAULT_ANTHROPIC_BASE_URL,
    DEFAULT_ANTHROPIC_MODEL,
    DEFAULT_OLLAMA_BASE_URL,
    DEFAULT_OPENAI_BASE_URL,
    DEFAULT_OPENAI_MODEL,
    AnthropicChatClient,
    LlmCallError,
    OpenAIChatClient,
)

from . import crypto

#: Far shorter than agents/llm_client.LLM_HTTP_TIMEOUT_SECONDS (120s) --
#: this is a connectivity probe a human is waiting on synchronously
#: (POST /config/vendors/{id}/test's own HTTP response), not a
#: budget-tracked agent step. Both OpenAIChatClient and AnthropicChatClient
#: accept an `http_client` override specifically to make a per-call
#: timeout override like this possible without touching
#: agents/llm_client.py at all.
CONNECTION_TEST_TIMEOUT_SECONDS = 10.0

_ANTHROPIC_TEST_MAX_TOKENS = 16

_PING_MESSAGES: list[dict[str, Any]] = [
    {"role": "user", "content": "Reply with only the single word: OK"}
]

# NOT an empty list. OpenAI's chat-completions API rejects an explicitly
# empty `tools` array with a 400 ("empty array, expected minimum length
# 1") -- OpenAIChatClient.chat() always includes the `tools` key in its
# payload (see agents/llm_client.py), so `tools=[]` would misclassify a
# perfectly valid key as "unexpected HTTP 400". A single, minimal,
# no-argument tool is accepted by every provider this module talks to --
# same {"type": "function", "function": {name, description, parameters}}
# shape agents/llm_client.build_tool_schemas() already uses elsewhere in
# this project, so _anthropic_translate_tools converts it correctly too.
_PING_TOOLS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "noop",
            "description": "No-op tool, used only to exercise this vendor's tool-calling capability during a connection test.",
            "parameters": {"type": "object", "properties": {}},
        },
    }
]


@dataclass(frozen=True)
class ConnectionTestResult:
    ok: bool
    message: str


class KeyResolutionError(Exception):
    """Raised, and always caught inside test_vendor_connection, when this
    vendor's real key value cannot even be resolved. Never carries the key
    itself, only a description of why it could not be obtained.
    """


def _resolve_key(vendor: Mapping[str, Any]) -> str:
    """Resolve this vendor's real key value. Called ONLY from directly
    inside test_vendor_connection -- see this module's own docstring for
    the scope guarantee this implements.
    """
    source = vendor["api_key_source"]
    if source == "env_var":
        name = vendor["api_key_env_var"]
        value = os.environ.get(name)
        if not value:
            raise KeyResolutionError(
                f"environment variable {name!r} is not set in this process -- "
                "cannot test this vendor's connection (uvicorn does not load a "
                ".env file on its own; start it with `--env-file .env` if that "
                "is where this variable lives)"
            )
        return value
    if source == "encrypted":
        blob = vendor.get("encrypted_api_key")
        if not blob:
            raise KeyResolutionError("api_key_source='encrypted' but no encrypted_api_key is stored")
        try:
            return crypto.decrypt_secret(blob)
        except InvalidToken as exc:
            raise KeyResolutionError(
                "the stored encrypted API key could not be decrypted under the "
                "current DASHBOARD_ENCRYPTION_KEY -- if this process started "
                "with that variable unset (or changed since), a different key "
                "was used to encrypt it; re-enter this vendor's API key"
            ) from exc
    raise KeyResolutionError(
        f"provider_type={vendor['provider_type']!r} has api_key_source={source!r} "
        "-- nothing to resolve (local providers need no key at all)"
    )


def _classify_llm_call_error(exc: LlmCallError) -> str:
    """Turn a raised LlmCallError into a FIXED, safe message -- see this
    module's docstring for why `str(exc)` itself is never used here.
    """
    cause = exc.__cause__
    if isinstance(cause, httpx.TimeoutException):
        return "connection timed out"
    if isinstance(cause, httpx.HTTPStatusError):
        status = cause.response.status_code
        if status in (401, 403):
            return f"authentication failed (HTTP {status}) -- check the API key"
        if status == 404:
            return "endpoint not found (HTTP 404) -- check base_url and model_default"
        if status == 400:
            # A common real cause: model_default does not support tool
            # calling (or does not exist on this endpoint) -- this
            # request always sends one minimal tool (_PING_TOOLS), so a
            # provider that rejects tool-calling requests outright for a
            # given model surfaces here, not as a 404.
            return (
                "request rejected (HTTP 400) -- check model_default exists on "
                "this endpoint and supports tool calling"
            )
        if status >= 500:
            return f"provider server error (HTTP {status})"
        return f"unexpected HTTP {status} response from provider"
    if isinstance(cause, httpx.ConnectError):
        return "connection failed (host unreachable or DNS failure)"
    if isinstance(cause, httpx.HTTPError):
        return "network error contacting provider"
    return "connection test failed (could not parse the provider's response)"


def _build_http_client(transport: Optional[httpx.BaseTransport]) -> httpx.Client:
    """A real httpx.Client bound to CONNECTION_TEST_TIMEOUT_SECONDS, or (in
    tests) one wired to an injected `httpx.MockTransport` instead of a real
    socket -- this is the one seam every `_test_*` helper below threads
    `transport` through for, so dashboard/tests/test_vendor_test.py never
    needs to monkeypatch `httpx.Client` globally.
    """
    if transport is not None:
        return httpx.Client(transport=transport, timeout=CONNECTION_TEST_TIMEOUT_SECONDS)
    return httpx.Client(timeout=CONNECTION_TEST_TIMEOUT_SECONDS)


def _test_local(
    vendor: Mapping[str, Any], *, transport: Optional[httpx.BaseTransport] = None
) -> ConnectionTestResult:
    base_url = (vendor.get("base_url") or DEFAULT_OLLAMA_BASE_URL).rstrip("/")
    try:
        with _build_http_client(transport) as client:
            response = client.get(f"{base_url}/api/tags")
            response.raise_for_status()
            data = response.json()
    except httpx.TimeoutException:
        return ConnectionTestResult(False, f"connection timed out reaching Ollama at {base_url}")
    except httpx.HTTPStatusError as exc:
        return ConnectionTestResult(
            False, f"Ollama returned HTTP {exc.response.status_code} at {base_url}"
        )
    except httpx.HTTPError:
        return ConnectionTestResult(False, f"Ollama not reachable at {base_url}")
    except ValueError:
        return ConnectionTestResult(False, f"Ollama at {base_url} returned a non-JSON response")
    model_count = len(data.get("models") or []) if isinstance(data, dict) else 0
    return ConnectionTestResult(True, f"reached Ollama at {base_url}, {model_count} model(s) available")


def _require_model_default_for_a_non_default_base_url(vendor: Mapping[str, Any]) -> Optional[str]:
    """Fail FAST, before any network call, when `base_url` is set (a
    Groq/NVIDIA-NIM-style non-default endpoint) but `model_default` is
    empty. Without this, this module would silently fall back to
    agents.llm_client's OpenAI/Anthropic-proper default model name (e.g.
    "gpt-4.1") and send THAT to the non-default host -- almost always a
    404 from a provider that has no model by that name, misleadingly
    classified as "check base_url" when the real problem is the missing
    model_default. Returns a ready-to-use failure message, or None when
    there is nothing wrong here.
    """
    if vendor.get("base_url") and not vendor.get("model_default"):
        return (
            "base_url is set but model_default is empty -- this vendor's "
            "own default model name cannot be guessed for a non-default "
            "endpoint; set model_default explicitly before testing"
        )
    return None


def _test_openai(
    vendor: Mapping[str, Any], api_key: str, *, transport: Optional[httpx.BaseTransport] = None
) -> ConnectionTestResult:
    fail_fast = _require_model_default_for_a_non_default_base_url(vendor)
    if fail_fast:
        return ConnectionTestResult(False, fail_fast)
    base_url = vendor.get("base_url") or DEFAULT_OPENAI_BASE_URL
    model = vendor.get("model_default") or DEFAULT_OPENAI_MODEL
    # The outer `with` owns and closes THIS httpx.Client -- OpenAIChatClient
    # is constructed with an explicit http_client, which makes IT think it
    # does not own that client (agents/llm_client.py's own
    # `self._owns_client = http_client is None`), so OpenAIChatClient.close()
    # is deliberately a no-op here; without this `with`, every call to this
    # function would leak one httpx.Client (and its connection pool).
    with _build_http_client(transport) as http_client:
        client = OpenAIChatClient(api_key=api_key, model=model, base_url=base_url, http_client=http_client)
        try:
            result = client.chat(_PING_MESSAGES, tools=_PING_TOOLS)
        except LlmCallError as exc:
            return ConnectionTestResult(False, _classify_llm_call_error(exc))
    return ConnectionTestResult(
        True,
        f"reached {base_url}, chat completion succeeded "
        f"({result.completion_tokens} completion token(s))",
    )


def _test_anthropic(
    vendor: Mapping[str, Any], api_key: str, *, transport: Optional[httpx.BaseTransport] = None
) -> ConnectionTestResult:
    fail_fast = _require_model_default_for_a_non_default_base_url(vendor)
    if fail_fast:
        return ConnectionTestResult(False, fail_fast)
    base_url = vendor.get("base_url") or DEFAULT_ANTHROPIC_BASE_URL
    model = vendor.get("model_default") or DEFAULT_ANTHROPIC_MODEL
    # Same client-ownership/leak reasoning as _test_openai above.
    with _build_http_client(transport) as http_client:
        client = AnthropicChatClient(
            api_key=api_key,
            model=model,
            base_url=base_url,
            max_tokens=_ANTHROPIC_TEST_MAX_TOKENS,
            http_client=http_client,
        )
        try:
            result = client.chat(_PING_MESSAGES, tools=_PING_TOOLS)
        except LlmCallError as exc:
            return ConnectionTestResult(False, _classify_llm_call_error(exc))
    return ConnectionTestResult(
        True,
        f"reached {base_url}, chat completion succeeded "
        f"({result.completion_tokens} completion token(s))",
    )


def test_vendor_connection(
    vendor: Mapping[str, Any], *, transport: Optional[httpx.BaseTransport] = None
) -> ConnectionTestResult:
    """Make ONE minimal, cheap, real call to prove `vendor`'s key/endpoint
    actually works. `vendor` must be the INTERNAL row shape
    (dashboard/vendors.get_vendor_with_key_material's return value) --
    this function reads `encrypted_api_key`/`api_key_env_var` directly
    from it but never returns either, or the resolved key, to its caller.

    `transport`, if given, replaces the real network transport every
    underlying httpx.Client uses (`httpx.MockTransport` in tests) -- always
    None in production, where the default (a real socket) applies.
    """
    provider_type = vendor["provider_type"]
    if provider_type == "local":
        return _test_local(vendor, transport=transport)

    try:
        api_key: Optional[str] = _resolve_key(vendor)
    except KeyResolutionError as exc:
        return ConnectionTestResult(False, str(exc))

    try:
        if provider_type == "openai":
            return _test_openai(vendor, api_key, transport=transport)
        if provider_type == "anthropic":
            return _test_anthropic(vendor, api_key, transport=transport)
        return ConnectionTestResult(False, f"unsupported provider_type {provider_type!r}")
    finally:
        # Best-effort only -- CPython gives no hard guarantee a str is
        # scrubbed from memory immediately, but this at least drops this
        # function's own reference the moment the real call is done.
        api_key = None
