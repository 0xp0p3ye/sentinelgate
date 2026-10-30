"""Optional, extra check (not one of the three required by this task): an actual call to the
local Ollama server to prove the tool-calling format round-trips end to end against the real
qwen2.5:7b-instruct model, not just a mocked transport.

Skips cleanly (not a failure) when the model is not present in `ollama list` -- which, at the
time this suite was written, it was not: see this task's final response for the full
transcript. Repeated `ollama pull qwen2.5:7b-instruct` attempts during this task's build session
failed with `Error: EOF` / `Error: unexpected EOF`, traced to `registry.ollama.ai` itself
returning HTTP 503 at the time, not a problem in this repo's own code or environment -- general
internet connectivity (e.g. to google.com) worked throughout. If the model becomes available
later, this test runs for real and reports a genuine pass/fail on tool-calling reliability
against this specific 7B model -- a live, important, and explicitly NOT assumed answer for this
project (see agents/llm_client.py's module docstring and this task's final response).

Run: python3 -m pytest agents/tests/test_live_ollama_roundtrip.py -v -s
"""
from __future__ import annotations

import httpx
import pytest

from agents.llm_client import DEFAULT_OLLAMA_BASE_URL, OllamaChatClient, build_tool_schemas

MODEL = "qwen2.5:7b-instruct"


def _model_is_pulled() -> bool:
    try:
        response = httpx.get(f"{DEFAULT_OLLAMA_BASE_URL}/api/tags", timeout=3.0)
        response.raise_for_status()
        names = {m.get("name") for m in response.json().get("models", [])}
        return MODEL in names
    except httpx.HTTPError:
        return False


pytestmark = pytest.mark.skipif(
    not _model_is_pulled(),
    reason=(
        f"{MODEL!r} is not present in `ollama list` in this environment (registry.ollama.ai "
        "returned 503 on every pull attempt during this task's build session -- see this test "
        "module's docstring and this task's final response) -- skipping the live round-trip"
    ),
)


def test_live_tool_call_round_trip_against_qwen2_5_7b_instruct():
    client = OllamaChatClient(model=MODEL)
    messages = [
        {
            "role": "system",
            "content": (
                "You are a test agent. You must call exactly one tool for every turn. To answer "
                "this request, call the send_request tool with method='GET' and "
                "path='/rest/products/search?q=test'. Do not reply with plain text."
            ),
        },
        {"role": "user", "content": "Probe the product search endpoint for a reflected value."},
    ]
    try:
        result = client.chat(messages, build_tool_schemas())
    finally:
        client.close()

    print(f"\n--- live Ollama ({MODEL}) raw response ---\n{result.raw}\n--- end raw response ---")

    if not result.tool_calls:
        pytest.fail(
            f"model returned no tool_calls at all for an explicit single-tool instruction. "
            f"content={result.content!r} raw={result.raw!r}"
        )
    assert result.tool_calls[0].name == "send_request"
    assert result.tool_calls[0].arguments.get("path", "").startswith("/rest/products/search")
