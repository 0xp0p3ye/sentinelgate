"""agents/llm_client.py -- uniform tool-calling chat client for SentinelGate's exploit agents.

This module is deliberately small: one provider-agnostic result shape (:class:`ChatResult`,
:class:`ToolCall`), one abstract interface (:class:`LlmClient`), and three concrete
implementations -- :class:`OllamaChatClient` (local, the primary/default provider),
:class:`OpenAIChatClient` and :class:`AnthropicChatClient` (BYOK cloud, opt-in only).

This module does NOT decide *which* provider a given piece of content is allowed to reach --
that is ``guardrails.llm_routing.route_content``'s job (guardrails/POLICY.md Sec5), a single
chokepoint this module's callers (``agents/base.py``) are expected to consult first. This module
only knows how to actually *talk* to whichever provider that decision names.

Verification status (see this task's final response for the full writeup):
  * ``OllamaChatClient`` is the one path this project can exercise against a real server in this
    environment (Ollama runs natively on localhost:11434) -- see ``agents/tests/`` for both a
    mocked-transport unit test and an attempted live round-trip.
  * ``OpenAIChatClient``/``AnthropicChatClient`` are real, runnable implementations of each
    provider's long-stable chat/tool-calling HTTP contract, but are NOT exercised against a live
    API in this session -- no BYOK key is configured in this environment. Treat them as
    reviewed-but-unverified-live, consistent with this project's own convention of flagging that
    distinction explicitly rather than implying a confidence level this session cannot back up.
  * CONFIRMED (a later task, 2026-10-31): ``OpenAIChatClient`` already honors a caller-supplied
    ``base_url`` everywhere it talks to the network -- ``api.openai.com`` only ever appears as
    ``DEFAULT_OPENAI_BASE_URL``, a default value, never hardcoded inside ``chat()`` itself (which
    only ever uses ``self.base_url``). This is what makes it usable, unmodified, against any
    OpenAI-*compatible* HTTP API (Groq, NVIDIA NIM, a self-hosted proxy, ...) -- no new provider
    enum value needed; see ``agents/llm_pool.py`` for the shared-key-pool rotation/failover
    wrapper built around exactly this, and that same task's final response for a real, live
    chat-completion proof against both Groq and NVIDIA NIM (including the real HTTP 413, not
    429, Groq uses for a single over-budget request -- see ``LlmCallError.provider_error_code``
    below).
"""
from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from typing import Any, Optional

import httpx

logger = logging.getLogger("sentinelgate.agents.llm_client")

DEFAULT_OLLAMA_BASE_URL = "http://localhost:11434"
DEFAULT_OLLAMA_MODEL = "qwen2.5:7b-instruct"
DEFAULT_OPENAI_BASE_URL = "https://api.openai.com/v1"
DEFAULT_OPENAI_MODEL = "gpt-4.1"
DEFAULT_ANTHROPIC_BASE_URL = "https://api.anthropic.com/v1"
DEFAULT_ANTHROPIC_MODEL = "claude-sonnet-4-5"
DEFAULT_ANTHROPIC_VERSION = "2023-06-01"
DEFAULT_ANTHROPIC_MAX_TOKENS = 2048

#: Generous but bounded -- a hung local model or a slow cloud provider must not hang this agent
#: forever (the real bound on wall-clock is guardrails.budgets.BudgetTracker; this is a lower-level
#: transport-level safety net so a single call can't silently block past that ceiling unnoticed).
LLM_HTTP_TIMEOUT_SECONDS = 120.0


class LlmCallError(RuntimeError):
    """Raised when a provider HTTP call fails, times out, or returns a response this client
    cannot parse into a :class:`ChatResult`. Callers (agents/base.py's tool-calling loop) are
    expected to catch this and end the agent's turn with a budget/system-failure-style outcome,
    never to retry silently forever.
    """

    def __init__(
        self, message: str, *, status_code: Optional[int] = None, provider_error_code: Optional[str] = None
    ) -> None:
        super().__init__(message)
        #: The provider's real HTTP status code, set only when this error was raised because
        #: ``response.raise_for_status()`` rejected the response (``httpx.HTTPStatusError``) --
        #: ``None`` for every other failure mode (connection error, timeout, non-JSON body, a
        #: malformed response shape).
        self.status_code = status_code
        #: The provider's own machine-readable error code from its JSON body's
        #: ``error.code`` field (OpenAI-compatible providers' documented shape), when the body
        #: was parseable -- ``None`` otherwise. Set only by :class:`OpenAIChatClient` (the one
        #: provider shape this project confirmed actually needs it -- see below). Exists
        #: specifically because a provider's rate-limit condition is not always a 429: live-
        #: verified (2026-10-31) that Groq returns HTTP 413 ("Request Entity Too Large"), not
        #: 429, when a single request's prompt alone exceeds the account's per-minute token
        #: budget for that model -- with a body shaped
        #: ``{"error": {"code": "rate_limit_exceeded", "type": "tokens", ...}}``. Checking
        #: ``status_code`` alone cannot distinguish that from an unrelated, non-retryable 413;
        #: this field is what lets a caller (agents/llm_pool.py's RotatingPoolChatClient) make
        #: that distinction structurally instead of parsing this exception's message string.
        self.provider_error_code = provider_error_code


@dataclass(frozen=True)
class ToolCall:
    """One tool/function call the model asked for, normalized across providers.

    ``arguments`` is always a ``dict`` by the time it reaches a caller of this module -- a
    provider that returns a JSON-encoded string (OpenAI's documented contract; some Ollama
    versions too) has already been decoded here. If decoding fails, ``arguments`` carries a
    single ``"_unparsed_arguments"`` key with the raw string, so a caller can still see what the
    model actually sent rather than this module silently swallowing it.
    """

    id: str
    name: str
    arguments: dict[str, Any]


@dataclass(frozen=True)
class ChatResult:
    """One normalized chat-completion turn."""

    content: str
    tool_calls: tuple[ToolCall, ...]
    prompt_tokens: int
    completion_tokens: int
    raw: Any  # the raw provider response body -- debugging/trace only, never re-parsed by callers


def _coerce_arguments(raw_args: Any) -> dict[str, Any]:
    if isinstance(raw_args, dict):
        return raw_args
    if isinstance(raw_args, str):
        if not raw_args:
            return {}
        try:
            decoded = json.loads(raw_args)
        except json.JSONDecodeError:
            return {"_unparsed_arguments": raw_args}
        return decoded if isinstance(decoded, dict) else {"_unparsed_arguments": raw_args}
    if raw_args is None:
        return {}
    return {"_unparsed_arguments": raw_args}


class LlmClient:
    """Common interface every concrete provider client below implements.

    Not an ``abc.ABC`` deliberately -- a test fake only needs to duck-type ``chat()``/``provider``/
    ``model``/``close()``, not inherit from anything.
    """

    provider: str
    model: str

    def chat(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> ChatResult:
        raise NotImplementedError

    def close(self) -> None:
        """Release any owned HTTP client. A no-op for a client constructed with a caller-supplied
        (not owned) ``httpx.Client`` -- see each subclass's ``_owns_client``.
        """


class OllamaChatClient(LlmClient):
    """Calls Ollama's native ``/api/chat`` endpoint (OpenAI-compatible tool-calling shape) --
    the default, zero-config, zero-cost, zero-leak provider (guardrails/POLICY.md Sec5.1).
    """

    provider = "local"

    def __init__(
        self,
        model: str = DEFAULT_OLLAMA_MODEL,
        base_url: str = DEFAULT_OLLAMA_BASE_URL,
        *,
        http_client: Optional[httpx.Client] = None,
    ) -> None:
        self.model = model
        self.base_url = base_url.rstrip("/")
        self._client = http_client or httpx.Client(timeout=LLM_HTTP_TIMEOUT_SECONDS)
        self._owns_client = http_client is None

    def chat(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> ChatResult:
        payload = {"model": self.model, "messages": messages, "tools": tools, "stream": False}
        try:
            response = self._client.post(f"{self.base_url}/api/chat", json=payload)
            response.raise_for_status()
            data = response.json()
        except httpx.HTTPStatusError as exc:
            raise LlmCallError(
                f"Ollama chat call to {self.base_url}/api/chat failed: {exc}",
                status_code=exc.response.status_code,
            ) from exc
        except httpx.HTTPError as exc:
            raise LlmCallError(f"Ollama chat call to {self.base_url}/api/chat failed: {exc}") from exc
        except json.JSONDecodeError as exc:
            raise LlmCallError(f"Ollama chat call returned a non-JSON response body: {exc}") from exc

        message = data.get("message") or {}
        content = message.get("content") or ""
        raw_tool_calls = message.get("tool_calls") or []
        tool_calls: list[ToolCall] = []
        for index, raw_call in enumerate(raw_tool_calls):
            function = raw_call.get("function") or {}
            tool_calls.append(
                ToolCall(
                    id=str(raw_call.get("id") or f"ollama-tool-call-{index}"),
                    name=str(function.get("name", "")),
                    arguments=_coerce_arguments(function.get("arguments")),
                )
            )

        return ChatResult(
            content=content,
            tool_calls=tuple(tool_calls),
            prompt_tokens=int(data.get("prompt_eval_count") or 0),
            completion_tokens=int(data.get("eval_count") or 0),
            raw=data,
        )

    def close(self) -> None:
        if self._owns_client:
            self._client.close()


class OpenAIChatClient(LlmClient):
    """Calls an OpenAI (or OpenAI-*compatible*, via ``base_url`` override) ``/chat/completions``
    endpoint. BYOK cloud -- only ever constructed once ``guardrails.llm_routing.route_content``
    has already authorized routing this content to ``"openai"`` (this class performs no routing
    decision of its own).

    NOT exercised against a live OpenAI endpoint in this session -- no API key configured in this
    environment. Implemented against OpenAI's long-stable chat-completions tool-calling contract
    (``tools``/``tool_calls`` with JSON-string ``arguments``); if that contract has changed since
    this module's author's knowledge cutoff, this has not been re-verified live.
    """

    provider = "openai"

    def __init__(
        self,
        api_key: str,
        model: str = DEFAULT_OPENAI_MODEL,
        base_url: str = DEFAULT_OPENAI_BASE_URL,
        *,
        http_client: Optional[httpx.Client] = None,
    ) -> None:
        if not api_key:
            raise ValueError("OpenAIChatClient requires a non-empty api_key")
        self.model = model
        self.base_url = base_url.rstrip("/")
        self._api_key = api_key
        self._client = http_client or httpx.Client(timeout=LLM_HTTP_TIMEOUT_SECONDS)
        self._owns_client = http_client is None

    def chat(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> ChatResult:
        payload = {"model": self.model, "messages": messages, "tools": tools}
        headers = {"Authorization": f"Bearer {self._api_key}"}
        try:
            response = self._client.post(
                f"{self.base_url}/chat/completions", json=payload, headers=headers
            )
            response.raise_for_status()
            data = response.json()
        except httpx.HTTPStatusError as exc:
            # Best-effort: extract the provider's own machine-readable error.code (OpenAI-
            # compatible providers' documented body shape -- {"error": {"code": ..., ...}}) so a
            # caller can distinguish e.g. Groq's real, live-verified "413 + rate_limit_exceeded"
            # (this project's own agents/llm_pool.py does exactly that) from an unrelated 413.
            # Never raises itself -- a non-JSON or unexpectedly-shaped error body just leaves
            # provider_error_code as None, same as any other failure mode.
            provider_error_code = None
            try:
                error_body = exc.response.json()
                provider_error_code = (error_body.get("error") or {}).get("code")
            except (json.JSONDecodeError, AttributeError, ValueError):
                provider_error_code = None
            raise LlmCallError(
                f"OpenAI chat call to {self.base_url}/chat/completions failed: {exc}",
                status_code=exc.response.status_code,
                provider_error_code=provider_error_code,
            ) from exc
        except httpx.HTTPError as exc:
            raise LlmCallError(f"OpenAI chat call to {self.base_url}/chat/completions failed: {exc}") from exc
        except json.JSONDecodeError as exc:
            raise LlmCallError(f"OpenAI chat call returned a non-JSON response body: {exc}") from exc

        try:
            choice = (data.get("choices") or [{}])[0]
            message = choice.get("message") or {}
        except (IndexError, AttributeError) as exc:
            raise LlmCallError(f"OpenAI chat response missing an expected choices[0].message: {data!r}") from exc

        content = message.get("content") or ""
        raw_tool_calls = message.get("tool_calls") or []
        tool_calls = [
            ToolCall(
                id=str(raw_call.get("id") or f"openai-tool-call-{index}"),
                name=str((raw_call.get("function") or {}).get("name", "")),
                arguments=_coerce_arguments((raw_call.get("function") or {}).get("arguments")),
            )
            for index, raw_call in enumerate(raw_tool_calls)
        ]

        usage = data.get("usage") or {}
        return ChatResult(
            content=content,
            tool_calls=tuple(tool_calls),
            prompt_tokens=int(usage.get("prompt_tokens") or 0),
            completion_tokens=int(usage.get("completion_tokens") or 0),
            raw=data,
        )

    def close(self) -> None:
        if self._owns_client:
            self._client.close()


def _anthropic_translate_messages(messages: list[dict[str, Any]]) -> tuple[Optional[str], list[dict[str, Any]]]:
    """Split this module's uniform OpenAI-shaped message list into Anthropic's own shape:
    ``system`` is a top-level request field, not a message; ``tool``-role messages become a
    ``user`` message carrying a ``tool_result`` content block; an assistant message's
    ``tool_calls`` become ``tool_use`` content blocks.
    """
    system_parts: list[str] = []
    anthropic_messages: list[dict[str, Any]] = []
    for message in messages:
        role = message.get("role")
        if role == "system":
            system_parts.append(str(message.get("content") or ""))
            continue
        if role == "tool":
            anthropic_messages.append(
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "tool_result",
                            "tool_use_id": message.get("tool_call_id"),
                            "content": str(message.get("content") or ""),
                        }
                    ],
                }
            )
            continue
        if role == "assistant" and message.get("tool_calls"):
            blocks: list[dict[str, Any]] = []
            if message.get("content"):
                blocks.append({"type": "text", "text": message["content"]})
            for tool_call in message["tool_calls"]:
                function = tool_call.get("function") or {}
                blocks.append(
                    {
                        "type": "tool_use",
                        "id": tool_call.get("id"),
                        "name": function.get("name"),
                        "input": _coerce_arguments(function.get("arguments")),
                    }
                )
            anthropic_messages.append({"role": "assistant", "content": blocks})
            continue
        anthropic_messages.append({"role": role, "content": str(message.get("content") or "")})
    system = "\n\n".join(p for p in system_parts if p) or None
    return system, anthropic_messages


def _anthropic_translate_tools(tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """OpenAI/Ollama-shaped ``{"type": "function", "function": {name, description, parameters}}``
    -> Anthropic's ``{"name", "description", "input_schema"}``.
    """
    translated = []
    for tool in tools:
        function = tool.get("function", tool)
        translated.append(
            {
                "name": function["name"],
                "description": function.get("description", ""),
                "input_schema": function.get("parameters", {"type": "object", "properties": {}}),
            }
        )
    return translated


class AnthropicChatClient(LlmClient):
    """Calls Anthropic's Messages API (``/v1/messages``) with tool use. BYOK cloud -- same
    routing precondition and the same "not exercised live in this session" caveat as
    :class:`OpenAIChatClient`.
    """

    provider = "anthropic"

    def __init__(
        self,
        api_key: str,
        model: str = DEFAULT_ANTHROPIC_MODEL,
        base_url: str = DEFAULT_ANTHROPIC_BASE_URL,
        *,
        max_tokens: int = DEFAULT_ANTHROPIC_MAX_TOKENS,
        http_client: Optional[httpx.Client] = None,
    ) -> None:
        if not api_key:
            raise ValueError("AnthropicChatClient requires a non-empty api_key")
        self.model = model
        self.base_url = base_url.rstrip("/")
        self._api_key = api_key
        self._max_tokens = max_tokens
        self._client = http_client or httpx.Client(timeout=LLM_HTTP_TIMEOUT_SECONDS)
        self._owns_client = http_client is None

    def chat(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> ChatResult:
        system, anthropic_messages = _anthropic_translate_messages(messages)
        payload: dict[str, Any] = {
            "model": self.model,
            "max_tokens": self._max_tokens,
            "messages": anthropic_messages,
            "tools": _anthropic_translate_tools(tools),
        }
        if system:
            payload["system"] = system
        headers = {
            "x-api-key": self._api_key,
            "anthropic-version": DEFAULT_ANTHROPIC_VERSION,
        }
        try:
            response = self._client.post(f"{self.base_url}/messages", json=payload, headers=headers)
            response.raise_for_status()
            data = response.json()
        except httpx.HTTPStatusError as exc:
            raise LlmCallError(
                f"Anthropic messages call to {self.base_url}/messages failed: {exc}",
                status_code=exc.response.status_code,
            ) from exc
        except httpx.HTTPError as exc:
            raise LlmCallError(f"Anthropic messages call to {self.base_url}/messages failed: {exc}") from exc
        except json.JSONDecodeError as exc:
            raise LlmCallError(f"Anthropic messages call returned a non-JSON response body: {exc}") from exc

        content_blocks = data.get("content") or []
        text_parts = [b.get("text", "") for b in content_blocks if b.get("type") == "text"]
        tool_calls = [
            ToolCall(
                id=str(b.get("id") or f"anthropic-tool-call-{i}"),
                name=str(b.get("name", "")),
                arguments=_coerce_arguments(b.get("input")),
            )
            for i, b in enumerate(content_blocks)
            if b.get("type") == "tool_use"
        ]
        usage = data.get("usage") or {}
        return ChatResult(
            content="".join(text_parts),
            tool_calls=tuple(tool_calls),
            prompt_tokens=int(usage.get("input_tokens") or 0),
            completion_tokens=int(usage.get("output_tokens") or 0),
            raw=data,
        )

    def close(self) -> None:
        if self._owns_client:
            self._client.close()


def build_tool_schemas() -> list[dict[str, Any]]:
    """The fixed, small tool set every ExploitAgent exposes to the model (OpenAI/Ollama function-
    calling JSON-schema shape; :func:`_anthropic_translate_tools` converts this for Anthropic).

    Deliberately NOT exposing a generic ``headers`` parameter on ``send_request`` -- control
    headers (``X-SentinelGate-*``) are always set by this project's own code, never by anything
    the model supplies, so there is no tool-schema path for the model to spoof or omit them.
    """
    return [
        {
            "type": "function",
            "function": {
                "name": "send_request",
                "description": (
                    "Send one HTTP request to the current scan target, through the mandatory "
                    "egress proxy. Use this to try an exploit payload. 'path' must start with "
                    "'/' and may include a query string. If you are embedding a probe/marker "
                    "value, use the token most recently returned by plant_canary -- do not "
                    "invent your own marker value."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "method": {
                            "type": "string",
                            "enum": ["GET", "POST", "PUT", "PATCH", "DELETE"],
                        },
                        "path": {
                            "type": "string",
                            "description": "Request path starting with '/', e.g. '/rest/products/search?q=foo'.",
                        },
                        "body": {
                            "type": "string",
                            "description": "Optional raw request body, e.g. a JSON or form-urlencoded string.",
                        },
                        "content_type": {
                            "type": "string",
                            "description": "Optional Content-Type header describing 'body', e.g. 'application/json'.",
                        },
                    },
                    "required": ["method", "path"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "read_last_response",
                "description": (
                    "Re-read the most recent HTTP response observation this agent has already "
                    "received (already safety-wrapped), without sending a new request."
                ),
                "parameters": {"type": "object", "properties": {}},
            },
        },
        {
            "type": "function",
            "function": {
                "name": "plant_canary",
                "description": (
                    "Register a fresh canary token to embed in your NEXT send_request call, so "
                    "its effect can later be independently verified. A candidate token is "
                    "optional; an empty, missing, or unsafe one is replaced with a freshly "
                    "generated value, which is always returned to you -- use exactly the "
                    "returned value, not whatever you proposed."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "token": {
                            "type": "string",
                            "description": "Optional candidate token (lowercase letters, digits, hyphens only).",
                        }
                    },
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "finish",
                "description": (
                    "End your turn and report your own belief about this vulnerability class. "
                    "This belief is informational only -- it is never the authoritative verdict."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "verdict_hint": {
                            "type": "string",
                            "enum": ["confirmed_exploitable", "not_exploitable", "inconclusive"],
                        },
                        "summary": {
                            "type": "string",
                            "description": "One-line human-readable summary of what was tried and found.",
                        },
                        "confidence_hint": {
                            "type": "number",
                            "description": "Your own confidence in verdict_hint, from 0.0 to 1.0.",
                        },
                    },
                    "required": ["verdict_hint", "summary"],
                },
            },
        },
    ]
