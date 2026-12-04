"""agents/llm_pool.py -- shared-key-pool round-robin + rate-limit-triggered-failover wrapper
around agents.llm_client's OpenAI-compatible BYOK client.

The 4 exploit agents (sqli/xss/rce/upload_traversal) share ONE rotation pool of BYOK keys:
GROQ_API_1, GROQ_API_2, GROQ_API_3 and NVIDIA_NIM_API_KEY. Calls are round-robin by default and
fail over to the next member on a rate-limit response. These are env var NAMES only; the values are
read from os.environ inside _default_client_factory and are never stored on a PoolMember or logged.

The pool is selected by setting ``llm_routing.cloud_opt_in.api_key_env`` to
``SHARED_POOL_SENTINEL_ENV_VAR`` (the value in guardrails/default_config.json); agents/base.py's
``_default_llm_client_factory`` recognizes it and calls ``build_default_shared_pool_client()``.

Groq and NVIDIA NIM are OpenAI-*compatible* HTTP APIs reachable via a custom base_url, NOT new
entries in the BYOK provider enum, which stays {local, openai, anthropic}. Every PoolMember is
served by its own agents.llm_client.OpenAIChatClient, differing only in api_key/base_url/model.

PROVIDER BEHAVIOR (observed 2026-10-31 with model "openai/gpt-oss-20b", which is available and
tool-calling-capable on both providers):

  * Groq limits on the tested account, per key: 1000 requests per rolling 24 hours and 8000 tokens
    per rolling minute. 8000 TPM is tight for an exploit-agent turn (system prompt + 4 tool schemas
    + a wrapped HTTP observation), so expect rate-limiting to be ROUTINE during a multi-turn run.
    Groq applies limits per organization, so rotating keys only adds throughput when each key
    belongs to a different one.

  * A single Groq request whose prompt alone exceeds the TPM ceiling gets HTTP 413, NOT 429, with
    ``error.code == "rate_limit_exceeded"`` in the body. ``_is_rate_limited`` checks
    ``LlmCallError.provider_error_code`` to catch this shape. NVIDIA NIM is treated identically,
    but its rate-limit responses have not been verified live.

  * NVIDIA NIM HANGS (75s+, no response) when the history contains a tool-role message whose
    ``tool_call_id`` does not match NIM's own shape (``chatcmpl-tool-<16 lowercase hex chars>``),
    e.g. an id minted by Groq. Only the format matters, so ``_rewrite_tool_call_ids`` rewrites
    every outgoing id into that shape, for every member. Groq accepts any id shape.

ROTATION GRANULARITY: every ``chat()`` call claims a fresh index from the shared cursor, so a
single conversation moves between members (and vendors) from turn to turn.

CONCURRENCY: orchestrator/graph.py runs the 4 exploit-agent nodes concurrently on LangGraph's
thread pool, so two agents can race to claim a pool index. ``_SharedPoolCursor`` is guarded by a
``threading.Lock`` for this reason. The cursor is shared within one process only; it is neither
durable nor shared across processes.

LIMITATION: the member list is hard-coded in ``default_shared_pool_members()``. The dashboard's
llm_vendors table (including its pool_group column) is not read here.

Run: python3 -m pytest agents/tests/test_llm_pool.py -v
"""
from __future__ import annotations

import hashlib
import logging
import os
import threading
from dataclasses import dataclass
from typing import Any, Callable, Optional, Sequence

from agents.llm_client import ChatResult, LlmCallError, LlmClient, OpenAIChatClient

logger = logging.getLogger("sentinelgate.agents.llm_pool")

DEFAULT_GROQ_BASE_URL = "https://api.groq.com/openai/v1"
DEFAULT_NVIDIA_NIM_BASE_URL = "https://integrate.api.nvidia.com/v1"
#: Available and tool-calling-capable on both providers.
DEFAULT_GROQ_MODEL = "openai/gpt-oss-20b"
DEFAULT_NVIDIA_NIM_MODEL = "nvidia/nemotron-3.5-lightning-30b-a3b"

#: Env var NAMES only -- never resolved to a value by this module except inside
#: _default_client_factory, at the exact point an OpenAIChatClient is actually constructed for
#: that member. Order is significant: it is round-robin START order (default_shared_pool_members'
#: own return order), not merely a set.
GROQ_POOL_ENV_VARS: tuple[str, ...] = ("GROQ_API_1", "GROQ_API_2", "GROQ_API_3")
NVIDIA_NIM_POOL_ENV_VAR = "NVIDIA_NIM_API_KEY"

#: Marker value for llm_routing.cloud_opt_in.api_key_env meaning "use the shared pool, not a single
#: key". It matches guardrails/config.schema.json's api_key_env pattern (^[A-Z_][A-Z0-9_]*$) but is
#: deliberately NOT a real environment variable: agents/base.py checks for this exact string BEFORE
#: treating api_key_env as an env var name, so it is never passed to os.environ.get().
SHARED_POOL_SENTINEL_ENV_VAR = "__SENTINELGATE_SHARED_GROQ_NIM_POOL__"

#: Standard OpenAI-compatible rate-limit status. See REQUEST_TOO_LARGE_STATUS_CODE below for the
#: second shape (seen on Groq) that is ALSO rate-limiting despite a different status.
RATE_LIMIT_STATUS_CODE = 429
#: Groq returns this status, not 429, when a single request's own prompt already exceeds the
#: account's per-minute token budget (TPM) for the model -- see this module's own docstring. Only
#: treated as rate-limiting when paired with RATE_LIMIT_ERROR_CODE below; a 413 without that
#: specific body is a normal, non-retryable failure (e.g. a genuinely malformed oversized request
#: with no realistic chance of succeeding on a different pool member either).
REQUEST_TOO_LARGE_STATUS_CODE = 413
#: The ``error.code`` value in Groq's 413 body (see above). Both Groq and NVIDIA NIM document the
#: same string for a standard 429 rate-limit body too.
RATE_LIMIT_ERROR_CODE = "rate_limit_exceeded"


def _is_rate_limited(exc: LlmCallError) -> bool:
    """True if `exc` represents a condition this pool should fail over for -- a standard 429, or
    Groq's "413 + body error.code == rate_limit_exceeded" shape. Anything else (a different status,
    a connection error, a timeout, a malformed response, or even a 413 WITHOUT that exact error
    code) is NOT rate-limiting as far as this function is concerned, and is left to propagate as a
    normal, terminal failure -- see RotatingPoolChatClient.chat().
    """
    status_code = getattr(exc, "status_code", None)
    if status_code == RATE_LIMIT_STATUS_CODE:
        return True
    if status_code == REQUEST_TOO_LARGE_STATUS_CODE and getattr(exc, "provider_error_code", None) == RATE_LIMIT_ERROR_CODE:
        return True
    return False


class PoolExhaustedError(LlmCallError):
    """Every member of the pool was rate-limited for this one ``chat()`` call -- there is nothing
    left to fail over to. Same "never retry silently forever" contract as
    ``agents.llm_client.LlmCallError`` itself: this module's caller (agents/base.py's tool-calling
    loop) is expected to catch this and end the agent's turn with a budget/system-failure-style
    outcome.
    """


@dataclass(frozen=True)
class PoolMember:
    """One rotation-pool slot. ``api_key_env_var`` is a NAME, never a value -- this project's
    existing BYOK convention (api/openapi.yaml's LlmConfig.api_key_env,
    guardrails/config.schema.json's llm_routing.cloud_opt_in.api_key_env) reused verbatim here.
    The actual secret is read from ``os.environ`` only inside a ``client_factory``, at the point
    a client for this member is actually built -- never stored on this dataclass, logged, or
    retained anywhere else in this module.
    """

    label: str
    api_key_env_var: str
    base_url: str
    model: str


def default_shared_pool_members(
    *,
    groq_model: str = DEFAULT_GROQ_MODEL,
    nvidia_nim_model: str = DEFAULT_NVIDIA_NIM_MODEL,
) -> list[PoolMember]:
    """The default pool: 3 Groq keys then 1 NVIDIA NIM key, one shared rotation across all 4 exploit
    agents. Order matters -- this is round-robin START order, not merely a set.
    """
    members = [
        PoolMember(label=f"groq-{i}", api_key_env_var=env_var, base_url=DEFAULT_GROQ_BASE_URL, model=groq_model)
        for i, env_var in enumerate(GROQ_POOL_ENV_VARS, start=1)
    ]
    members.append(
        PoolMember(
            label="nvidia-nim",
            api_key_env_var=NVIDIA_NIM_POOL_ENV_VAR,
            base_url=DEFAULT_NVIDIA_NIM_BASE_URL,
            model=nvidia_nim_model,
        )
    )
    return members


def _default_client_factory(member: PoolMember) -> LlmClient:
    """Build a real :class:`agents.llm_client.OpenAIChatClient` for ``member``, resolving its API
    key from ``os.environ`` at this exact point -- never earlier, never cached anywhere except
    inside the resulting client's own memory for its lifetime (the same place every other
    BYOK client in this project already keeps it -- see OpenAIChatClient.__init__).
    """
    api_key = os.environ.get(member.api_key_env_var)
    if not api_key:
        raise LlmCallError(
            f"llm_pool: pool member {member.label!r} needs environment variable "
            f"{member.api_key_env_var!r} to be set (to a non-empty value), but it is unset or "
            "empty"
        )
    return OpenAIChatClient(api_key=api_key, model=member.model, base_url=member.base_url)


def _safe_tool_call_id(original_id: str) -> str:
    """Deterministically rewrite `original_id` into NVIDIA NIM's own observed self-minted
    tool_call_id shape (``chatcmpl-tool-<16 lowercase hex chars>``), which NIM accepts even when it
    never issued the id. Deterministic (the same input always produces the same output, via a plain
    SHA256 hash) so that an assistant message's ``tool_calls[].id`` and the matching tool-role
    message's ``tool_call_id`` stay correctly paired after rewriting, and so rewriting the same
    growing conversation history again on a later turn always lands on the same rewritten id. See
    this module's own docstring for the NVIDIA NIM hang this exists to defend against, and why
    rewriting unconditionally (for every member, not only NIM) is simpler than special-casing which
    vendor is picky about this.
    """
    digest = hashlib.sha256(original_id.encode("utf-8")).hexdigest()[:16]
    return f"chatcmpl-tool-{digest}"


def _rewrite_tool_call_ids(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return a NEW messages list -- the caller's own list and dicts are never mutated -- with
    every tool_call_id-shaped identifier (an assistant message's ``tool_calls[].id``, and the
    matching tool-role message's ``tool_call_id``) rewritten via :func:`_safe_tool_call_id`.
    Applied to every outgoing ``chat()`` call, for every pool member, regardless of which vendor
    originally minted the id or which vendor is about to receive it -- see this module's own
    docstring for why unconditional rewriting is the chosen fix, not a per-vendor special case.
    """
    rewritten: list[dict[str, Any]] = []
    for message in messages:
        role = message.get("role")
        if role == "assistant" and message.get("tool_calls"):
            new_message = dict(message)
            new_tool_calls = []
            for tool_call in message["tool_calls"]:
                new_tool_call = dict(tool_call)
                if "id" in new_tool_call:
                    new_tool_call["id"] = _safe_tool_call_id(str(new_tool_call["id"]))
                new_tool_calls.append(new_tool_call)
            new_message["tool_calls"] = new_tool_calls
            rewritten.append(new_message)
        elif role == "tool" and "tool_call_id" in message:
            new_message = dict(message)
            new_message["tool_call_id"] = _safe_tool_call_id(str(message["tool_call_id"]))
            rewritten.append(new_message)
        else:
            rewritten.append(message)
    return rewritten


class _SharedPoolCursor:
    """Rotation-cursor state literally shared across every :class:`RotatingPoolChatClient` that is
    handed the SAME cursor instance -- this is what makes the pool "ONE shared pool across all 4
    exploit agents" true even though agents/base.py builds a fresh ``LlmClient`` per agent run and
    closes it at the end of that run (a per-instance cursor alone would give each agent its own
    independent rotation, every one of them starting at member 0). Guarded by a plain
    ``threading.Lock``, not asyncio -- orchestrator/graph.py's own LangGraph fan-out runs the 4
    agent nodes concurrently on real OS threads, so two agents' calls can genuinely race for this
    cursor at the same wall-clock instant.
    """

    def __init__(self, member_count: int, start_index: int = 0) -> None:
        if member_count <= 0:
            raise ValueError("_SharedPoolCursor requires member_count > 0")
        self.member_count = member_count
        self._lock = threading.Lock()
        self._next_index = start_index % member_count

    def claim_index(self) -> int:
        """Atomically read-and-advance: returns the index THIS call should start ring-probing
        from, and advances the shared pointer so the next call sharing this same cursor -- on
        this or any other RotatingPoolChatClient instance -- is handed a different starting
        member. Claimed once per ``chat()`` call (see RotatingPoolChatClient.chat()) -- this is
        what makes rotation genuinely per-call and genuinely shared, not merely per-instance.
        """
        with self._lock:
            index = self._next_index
            self._next_index = (self._next_index + 1) % self.member_count
            return index


#: The one cursor every RotatingPoolChatClient built by build_default_shared_pool_client() below
#: shares -- a process-wide singleton, deliberately: constructing it fresh per call would defeat
#: the entire point of a SHARED pool. Sized for the default 4-member pool.
_DEFAULT_SHARED_CURSOR = _SharedPoolCursor(member_count=len(GROQ_POOL_ENV_VARS) + 1)


class RotatingPoolChatClient(LlmClient):
    """An :class:`agents.llm_client.LlmClient` (duck-typed: ``provider``/``model``/``chat()``/
    ``close()``) that, on every ``chat()`` call, claims a starting member from ``cursor``
    (round-robin -- shared across every RotatingPoolChatClient instance sharing that same
    cursor) and ring-probes forward from there, failing over to the next member whenever the
    current one is rate-limited (see :func:`_is_rate_limited` -- a standard 429, or Groq's
    413-shaped equivalent), until one succeeds or every member has been tried.

    Every outgoing call's ``messages`` are first passed through :func:`_rewrite_tool_call_ids` --
    see this module's own docstring for the NVIDIA NIM bug that exists to defend
    against.

    Any ``LlmCallError`` that is NOT rate-limiting (a different HTTP status, a connection error,
    a timeout, a malformed response) propagates immediately, unchanged -- this class does not
    silently retry a member that is failing for a reason other than being rate-limited, matching
    agents/llm_client.py's own "never retry silently forever" contract.
    """

    def __init__(
        self,
        members: Sequence[PoolMember],
        *,
        client_factory: Callable[[PoolMember], LlmClient] = _default_client_factory,
        cursor: Optional[_SharedPoolCursor] = None,
    ) -> None:
        members = list(members)
        if not members:
            raise ValueError("RotatingPoolChatClient requires at least one PoolMember")

        # Fail fast on a misconfigured deployment (missing env var) at construction time, not
        # lazily mid-conversation on whichever turn happens to rotate onto that member -- but
        # only when the DEFAULT client_factory is in use, since only that factory actually reads
        # these env vars; a caller-supplied client_factory (e.g. every test in this package) may
        # not need them at all, and it is not this class's business to demand env vars a custom
        # factory never consults.
        if client_factory is _default_client_factory:
            missing = [m.api_key_env_var for m in members if not os.environ.get(m.api_key_env_var)]
            if missing:
                raise ValueError(
                    f"RotatingPoolChatClient: environment variable(s) {missing!r} must be set "
                    "(to a non-empty value) before constructing a pool that uses the default "
                    "client_factory -- fix this deployment's environment rather than deferring "
                    "the failure to whichever agent turn happens to rotate onto that member"
                )

        if cursor is not None and cursor.member_count != len(members):
            raise ValueError(
                f"RotatingPoolChatClient: supplied cursor was built for {cursor.member_count} "
                f"members, but this pool has {len(members)} -- a shared cursor's member_count "
                "must match every pool that shares it"
            )

        self._members = members
        self._client_factory = client_factory
        self._clients: dict[str, LlmClient] = {}
        self._cursor = cursor if cursor is not None else _SharedPoolCursor(len(members))

        self.provider = "openai"
        #: Reflects whichever member actually served the MOST RECENT chat() call. Before any
        #: call has been made, `model` is the first member's model (a reasonable placeholder --
        #: no call has claimed a real starting member yet, since claiming happens per-call, not
        #: at construction) and `current_member_label` is None (explicitly: nothing has run yet).
        self.model = self._members[0].model
        self.current_member_label: Optional[str] = None

    def _client_for(self, index: int) -> LlmClient:
        member = self._members[index]
        client = self._clients.get(member.label)
        if client is None:
            client = self._client_factory(member)
            self._clients[member.label] = client
        return client

    def chat(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> ChatResult:
        safe_messages = _rewrite_tool_call_ids(messages)
        attempted: list[str] = []
        index = self._cursor.claim_index()
        start_index = index
        for _ in range(len(self._members)):
            member = self._members[index]
            attempted.append(member.label)
            client = self._client_for(index)
            try:
                result = client.chat(safe_messages, tools)
            except LlmCallError as exc:
                if _is_rate_limited(exc):
                    logger.warning(
                        "llm_pool: member %r rate-limited (status_code=%r provider_error_code=%r)"
                        " -- failing over to the next pool member",
                        member.label,
                        getattr(exc, "status_code", None),
                        getattr(exc, "provider_error_code", None),
                    )
                    index = (index + 1) % len(self._members)
                    continue
                raise
            self.current_member_label = member.label
            self.model = member.model
            return result

        raise PoolExhaustedError(
            "llm_pool: every pool member was rate-limited for this call -- tried, in ring order "
            f"starting from {self._members[start_index].label!r}: {attempted}"
        )

    def close(self) -> None:
        for client in self._clients.values():
            client.close()
        self._clients.clear()


def build_default_shared_pool_client(
    *,
    groq_model: str = DEFAULT_GROQ_MODEL,
    nvidia_nim_model: str = DEFAULT_NVIDIA_NIM_MODEL,
    client_factory: Callable[[PoolMember], LlmClient] = _default_client_factory,
) -> RotatingPoolChatClient:
    """Build a client for the shared 4-key pool (called by agents/base.py). Every call returns a NEW
    ``RotatingPoolChatClient`` wrapping its OWN per-member ``OpenAIChatClient`` instances (so one
    agent's ``close()`` can never reach into another agent's own HTTP clients), but every such
    instance shares the SAME module-level rotation cursor (``_DEFAULT_SHARED_CURSOR``) -- which is
    what makes this one pool across all 4 exploit agents. Sharing is in-process only, not
    cross-process or durable.
    """
    return RotatingPoolChatClient(
        default_shared_pool_members(groq_model=groq_model, nvidia_nim_model=nvidia_nim_model),
        client_factory=client_factory,
        cursor=_DEFAULT_SHARED_CURSOR,
    )
