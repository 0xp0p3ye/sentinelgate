"""agents/tests/_fakes.py -- shared test doubles for agents/tests/*.

Not itself a test module (no ``test_*`` functions) -- imported by the real test modules in this
package. Keeps the "mocked HTTP layer" / "scripted LLM client" plumbing in one place instead of
duplicated across every test file.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Any, Callable

import httpx

from agents.llm_client import ChatResult, LlmCallError, LlmClient, ToolCall


class FakeLlmClient(LlmClient):
    """A scripted :class:`agents.llm_client.LlmClient` -- returns one pre-built
    :class:`ChatResult` per call, in order, and records every ``(messages, tools)`` call it
    received (deep-copied, so later mutation of the live ``messages`` list by the agent cannot
    retroactively change what a test asserts about an earlier call).
    """

    def __init__(self, scripted_results: list[ChatResult], *, provider: str = "local", model: str = "fake-model"):
        self.provider = provider
        self.model = model
        self._scripted = list(scripted_results)
        self.calls: list[tuple[list[dict[str, Any]], list[dict[str, Any]]]] = []
        self.closed = False

    def chat(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> ChatResult:
        self.calls.append((copy.deepcopy(messages), copy.deepcopy(tools)))
        if not self._scripted:
            raise LlmCallError("FakeLlmClient: ran out of scripted ChatResults -- script a longer sequence")
        return self._scripted.pop(0)

    def close(self) -> None:
        self.closed = True


class InfiniteToolCallLlmClient(LlmClient):
    """Always returns the same tool call, forever -- for proving a budget breach actually stops
    the loop rather than the model "naturally" finishing first.
    """

    provider = "local"
    model = "fake-infinite-model"

    def __init__(self, tool_name: str, arguments: dict[str, Any]):
        self._tool_name = tool_name
        self._arguments = arguments
        self.call_count = 0
        self.closed = False

    def chat(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> ChatResult:
        self.call_count += 1
        return ChatResult(
            content="",
            tool_calls=(ToolCall(id=f"call-{self.call_count}", name=self._tool_name, arguments=dict(self._arguments)),),
            prompt_tokens=50,
            completion_tokens=10,
            raw={},
        )

    def close(self) -> None:
        self.closed = True


def make_tool_call_result(
    name: str,
    arguments: dict[str, Any],
    *,
    call_id: str | None = None,
    content: str = "",
    prompt_tokens: int = 10,
    completion_tokens: int = 5,
) -> ChatResult:
    return ChatResult(
        content=content,
        tool_calls=(ToolCall(id=call_id or f"call-{name}", name=name, arguments=arguments),),
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        raw={"_fake": True},
    )


def make_plain_text_result(content: str, *, prompt_tokens: int = 10, completion_tokens: int = 5) -> ChatResult:
    return ChatResult(content=content, tool_calls=(), prompt_tokens=prompt_tokens, completion_tokens=completion_tokens, raw={"_fake": True})


@dataclass
class RecordedRequest:
    method: str
    url: str
    headers: dict[str, str]
    content: bytes


def mock_http_client(
    handler: Callable[[httpx.Request], httpx.Response], *, recorded: list[RecordedRequest] | None = None
) -> httpx.Client:
    """Build a real ``httpx.Client`` backed by ``httpx.MockTransport`` -- no real socket, no
    proxy, no live target required. If ``recorded`` is supplied, every request is appended to it
    (as a :class:`RecordedRequest`) before ``handler`` is invoked, so a test can assert on
    headers/bodies actually sent without the handler itself needing to do its own bookkeeping.
    """

    def wrapped(request: httpx.Request) -> httpx.Response:
        if recorded is not None:
            recorded.append(
                RecordedRequest(
                    method=request.method,
                    url=str(request.url),
                    headers=dict(request.headers),
                    content=request.read(),
                )
            )
        return handler(request)

    return httpx.Client(transport=httpx.MockTransport(wrapped))


def text_response(status_code: int, body: str, *, headers: dict[str, str] | None = None) -> httpx.Response:
    return httpx.Response(status_code, text=body, headers=headers or {})
