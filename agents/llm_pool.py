"""agents/llm_pool.py -- shared-key-pool round-robin + rate-limit-triggered-failover wrapper
around agents.llm_client's OpenAI-compatible BYOK client.

WHY THIS EXISTS, AND WHY IT IS NOT INSIDE agents/llm_client.py ITSELF: that module's own
docstring says it is "deliberately small" -- one client per (key, base_url, model). This file
answers a separate, narrower question the owner decided explicitly (2026-10-31, see
to-do.md's SentinelGate entries): the 4 exploit agents (sqli/xss/rce/upload_traversal) share ONE
rotation pool of BYOK keys -- GROQ_API_1, GROQ_API_2, GROQ_API_3, and NVIDIA_NIM_API_KEY (env var
NAMES only; the actual values are read from os.environ at the point of use -- inside
_default_client_factory -- and are never stored on a PoolMember, logged, or otherwise retained
anywhere in this module) -- round-robin by default, failing over to the next member on a
rate-limit response from whichever member a given call lands on.

Both Groq and NVIDIA NIM are OpenAI-*compatible* HTTP APIs (same /chat/completions request/
response shape as api.openai.com, reachable via a custom base_url) -- NOT new entries in the
frozen BYOK provider enum (api/openapi.yaml's LlmConfig.provider / guardrails/llm_routing.py's
VALID_PROVIDERS / db/schema.sql's llm_vendors_provider_type_valid CHECK all stay exactly
{local, openai, anthropic}). Confirmed directly against agents/llm_client.py before writing any
of this: OpenAIChatClient already never hardcodes api.openai.com inside chat() itself (only as
DEFAULT_OPENAI_BASE_URL, a default value) -- every network call there already goes through
self.base_url, so it works against Groq/NVIDIA NIM completely unmodified (no fix needed). Every
PoolMember below is therefore served by a real agents.llm_client.OpenAIChatClient under the
hood, one instance per member, differing only in api_key/base_url/model -- never a new provider
type.

LIVE-VERIFIED (2026-10-31, this task's own session -- see its final response for the full
writeup; NOT guessed from training-data knowledge of either vendor's catalog or rate-limit
contract, both of which this session found to not match assumption):

  * base_url: "https://api.groq.com/openai/v1" (Groq) and
    "https://integrate.api.nvidia.com/v1" (NVIDIA NIM) -- both confirmed by a real GET /models
    call (HTTP 200, real model lists) and a real POST /chat/completions tool-calling completion.
  * model: "openai/gpt-oss-20b" -- the one model this task found actually present AND tool-
    calling-capable on BOTH providers' real, live catalogs for these specific keys (Groq's
    catalog here is small -- 11 models, several audio/guard/TTS, not general chat; NVIDIA NIM's
    is large -- 85 models -- but tool-calling support is per-model/per-wrapper, not guaranteed
    for every entry). A real minimal tool-calling chat completion succeeded against both with
    this exact model name.

  * REAL RATE LIMITS, measured directly off this account's real Groq response headers (NOT
    assumed from generic "Groq has rate limits" knowledge): 1000 requests per ROLLING 24-HOUR
    window and 8000 tokens per ROLLING 1-MINUTE window, per key, for this model. Derived from
    the `x-ratelimit-reset-requests` header growing by EXACTLY 86.4s on each of 15 consecutive
    calls (86400s / 1000 = 86.4s -- a daily budget, not per-minute) and `x-ratelimit-reset-tokens`
    matching a straightforward linear-refill model at 8000 tokens/60s. 8000 TPM is tight for a
    real exploit-agent turn (system prompt + 4 fixed tool schemas + a wrapped raw HTTP
    observation easily approaches or exceeds it) -- rate-limiting is expected to be ROUTINE
    during a real multi-turn run, not a rare edge case. This is why PoolMember count (4) and
    per-call rotation (not "stick to one member until it fails", considered and rejected -- see
    "ROTATION GRANULARITY" below) both matter for real throughput, and why this number belongs
    in to-do.md next to the existing GROQ_API_1/2/3 rotation reminder (the owner should know the
    real budget before relying on it for the queued validation run).

  * A REAL, REPRODUCIBLE, NON-429 RATE-LIMIT SHAPE, found and handled, not just documented: a
    SINGLE request whose prompt alone exceeds the 8000 TPM ceiling gets HTTP 413 ("Request
    Entity Too Large") from Groq, NOT 429 -- confirmed with a real oversized request, real body:
    ``{"error": {"message": "Request too large ... tokens per minute (TPM): Limit 8000,
    Requested 11278 ...", "type": "tokens", "code": "rate_limit_exceeded"}}``, alongside a
    `retry-after` header and UNCHANGED `x-ratelimit-remaining-*` headers (the request was
    rejected before being counted against the budget at all). Checking HTTP status alone
    (429) would have missed this entirely and treated a real, retryable-by-failover rate-limit
    condition as a hard, non-retryable failure. ``agents.llm_client.LlmCallError`` now carries a
    ``provider_error_code`` field (populated by ``OpenAIChatClient`` from the response body's
    ``error.code``) specifically so ``_is_rate_limited`` below can catch this shape too, not just
    a literal 429. NVIDIA NIM's real 429/413 shape was NOT separately triggered live (to avoid
    burning its own, separately-scarce free-tier quota with no pool-mate to protect it) --
    treated identically via the same, standard OpenAI-compatible contract both providers
    document, flagged as not NIM-specific-live-verified.

  * CHECKED, NOT ASSUMED: whether GROQ_API_1/2/3 share one rate-limit bucket (one Groq
    "organization") or three separate ones -- this changes whether rotating among them adds
    real throughput at all. A deliberately oversized request against each of the 3 keys
    returned a DIFFERENT `organization` id in Groq's 413 body for every one of the three --
    confirmed 3 distinct orgs, not 1 shared one. Rotating across all 3 Groq keys therefore does
    multiply real throughput (roughly 3x the single-key 1000-req/day + 8000-TPM budget above,
    not merely 3x redundancy against one shared budget).

  * THE FULL MODULE, LIVE, END TO END -- not just OpenAIChatClient in isolation: a fresh-process
    4-turn tool-calling conversation through the real, unmodified
    ``build_default_shared_pool_client()`` (default client_factory, real env vars, a fresh
    module-level cursor starting at index 0) landed turns 1-3 on groq-1/groq-2/groq-3 in order
    (0.6-1.0s each, each minting its own real tool_call_id) and turn 4 -- by then carrying all
    THREE Groq-minted tool_call_ids in its message history -- on nvidia-nim, which answered in
    8.7s (not the 75s+ hang this exact shape caused before the id-rewrite fix below existed).
    This is the real, complete, previously-untested path (every other live check in this
    writeup exercised a bare ``OpenAIChatClient`` with a hand-built history, not this module's
    own rotation/rewrite logic together) -- now verified working as a whole, not just in its
    separate parts.

  * A REAL, REPRODUCIBLE NVIDIA NIM BUG, found and WORKED AROUND in this module (not silently --
    see "TOOL_CALL_ID REWRITING" below): NVIDIA NIM's hosted "openai/gpt-oss-20b" HANGS (no
    response at all -- not a clean 4xx -- confirmed to 75s+ twice) when a chat turn's history
    contains a tool-role message whose ``tool_call_id`` does not match NIM's own self-minted
    shape (``chatcmpl-tool-<16 lowercase hex chars>``) -- regardless of whether that id was
    actually minted by a different provider (Groq) or is simply an arbitrary string. Isolated
    with controls, not assumed: (a) NIM given its OWN self-minted id back succeeds in ~3-4s; (b)
    NIM given a Groq-minted id, or an arbitrary string, hangs for 75s+; (c) NIM given a
    FABRICATED id merely shaped like ``chatcmpl-tool-<16 hex>`` (including the real output of
    this module's own ``_safe_tool_call_id`` helper, SHA256-hash-derived, never actually issued
    by NIM) succeeds in ~1-9s. So the bug is about FORMAT, not provenance -- and is fixable by
    rewriting every outgoing tool_call_id into that one shape, which this module now always does
    (``_rewrite_tool_call_ids``), for every call to every member, regardless of vendor (Groq's
    own "openai/gpt-oss-20b" was separately confirmed to accept an arbitrary foreign id shape
    with no issue at all, so rewriting unconditionally costs it nothing). This is a real bug in
    NVIDIA NIM's hosted wrapper for this model -- flagged here as such, not silently assumed to
    be this module's own mistake, and not something this module can "fix" upstream; only worked
    around on the outgoing side.

ROTATION GRANULARITY -- PER-CALL ROUND ROBIN, A DELIBERATE READING OF AN AMBIGUOUS BRIEF, FLAGGED
AS SUCH: an earlier draft of this module pinned each RotatingPoolChatClient instance to one
"sticky" member for its whole lifetime (one claim from the shared cursor at construction,
changing only on failover), reasoning that the brief's "failover ... from the ONE CURRENTLY IN
USE" phrasing implies persistence across calls, and that this would minimize exposure to the NIM
cross-vendor hang above. Reconsidered, and changed to literal PER-CALL rotation (every single
``chat()`` call claims a fresh index from the shared cursor), for two reasons found during this
same verification pass: (1) the NIM hang turned out to be fixable (see above), removing the one
concrete cost of per-call rotation that "sticky" was specifically bought to avoid; (2) with that
cost gone, the plainer reading of "round-robin by default" -- rotate every call, with "the one
currently in use" simply naming whichever member THIS call happened to land on -- is at least as
defensible, and is literally what "round-robin" means without a special case. The 8000-TPM
finding above also weakens the original "sticky reduces how often we have to cross vendors
mid-conversation" argument, since cross-vendor failover will already be routine either way once
real token budgets are in play. If the next, already-approved integration task intended the
original sticky reading instead, reverting is a small, contained change (claim the cursor once in
__init__ instead of once per chat() call) -- flagged here rather than silently re-litigated.

CONCURRENCY: orchestrator/graph.py fans the 4 exploit-agent nodes out to run concurrently via
LangGraph's own internal thread pool on ``.invoke()`` (confirmed by reading that module's own
docstring and its ``orchestrator/tests/test_graph.py``'s ``threading.Barrier``-based proof, not
assumed) -- so two agents' calls can genuinely race to claim a pool index at the same wall-clock
instant. ``_SharedPoolCursor`` below is guarded by a plain ``threading.Lock`` for exactly this
reason -- the same pattern ``orchestrator/graph.py``'s own ``ThreadSafeBudgetTracker`` already
uses for the identical reason, re-confirmed here rather than assumed transferable. This gives
real in-process sharing across every RotatingPoolChatClient instance that is handed the SAME
cursor object (``build_default_shared_pool_client()`` below does this via
``_DEFAULT_SHARED_CURSOR``) -- it does NOT give cross-process or durable sharing (e.g. if the 4
agents ever ran as 4 separate OS processes instead of 4 threads in one process, or across a
restart). That would need a durable, shared cursor -- exactly what db/schema.sql's unused
llm_vendors.pool_group column anticipates for a later task; wiring this module to that column is
explicitly out of THIS task's scope (db/schema.sql and db/repository.py are both off-limits here,
and that column's own comment already says "not consumed by anything yet").

NOT built here (explicitly out of scope, left to the next, already-approved integration task):
  * Reading db/schema.sql's llm_vendors table at all -- default_shared_pool_members() below
    hard-codes the owner's actual 4-member decision directly from env-var NAMES instead, which
    is the only source of truth this task needs; every other piece of this file depends only on
    the generic PoolMember shape, not on where the member list came from, so swapping that one
    function's body for a real llm_vendors query later should not require touching anything else
    here.
  * Wiring this module into agents/base.py's ``_default_llm_client_factory`` (so a real scan
    actually uses it) -- that factory already supports a custom ``base_url`` per the BYOK
    ``llm_config`` an individual request supplies (api/openapi.yaml's LlmConfig.base_url,
    confirmed present, not missing), but "use the shared 4-key pool instead of one single BYOK
    key" is a different, additional decision for that integration task to make, not something
    this module should reach into agents/base.py to decide for it.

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

#: Live-verified 2026-10-31 against the real Groq API (GET /models, then a real tool-calling
#: POST /chat/completions) -- see this module's own docstring.
DEFAULT_GROQ_BASE_URL = "https://api.groq.com/openai/v1"
#: Live-verified 2026-10-31 against the real NVIDIA NIM integrate API, same two real calls.
DEFAULT_NVIDIA_NIM_BASE_URL = "https://integrate.api.nvidia.com/v1"
#: The one model this task found, live, actually present AND tool-calling-capable on BOTH
#: providers' real catalogs for these specific keys -- see this module's own docstring for the
#: full verification writeup (including the two candidates that were NOT chosen and why).
DEFAULT_GROQ_MODEL = "openai/gpt-oss-20b"
DEFAULT_NVIDIA_NIM_MODEL = "openai/gpt-oss-20b"

#: Env var NAMES only -- never resolved to a value by this module except inside
#: _default_client_factory, at the exact point an OpenAIChatClient is actually constructed for
#: that member. Order is significant: it is round-robin START order (default_shared_pool_members'
#: own return order), not merely a set.
GROQ_POOL_ENV_VARS: tuple[str, ...] = ("GROQ_API_1", "GROQ_API_2", "GROQ_API_3")
NVIDIA_NIM_POOL_ENV_VAR = "NVIDIA_NIM_API_KEY"

#: RESOLVED 2026-10-31: this module's own docstring originally deferred "wiring this into
#: agents/base.py's _default_llm_client_factory" to a later integration task, on the grounds that
#: "use the shared pool instead of one BYOK key" is a deployment decision, not this module's to
#: make. That deferral was never picked back up -- confirmed live, this task's own session, that a
#: real cli.py scan with cloud routing enabled still pointed at a single
#: SENTINELGATE_OPENAI_API_KEY env var that was never set, which would fail every single LLM call
#: rather than ever reach this pool. Fixing that requires guardrails/default_config.json's
#: llm_routing.cloud_opt_in.api_key_env to name something agents/base.py's factory recognizes as
#: "use the pool, not a single key" -- this sentinel is that name. It deliberately matches
#: guardrails/config.schema.json's existing api_key_env pattern (^[A-Z_][A-Z0-9_]*$) so no schema
#: change is needed, and is deliberately NOT a real environment variable (nothing ever sets it) --
#: agents/base.py checks for this exact string BEFORE treating api_key_env as a real env var name
#: to look up, so it is never passed to os.environ.get().
SHARED_POOL_SENTINEL_ENV_VAR = "__SENTINELGATE_SHARED_GROQ_NIM_POOL__"

#: Standard OpenAI-compatible rate-limit status. See REQUEST_TOO_LARGE_STATUS_CODE below for the
#: second, live-verified-on-Groq shape that is ALSO rate-limiting despite a different status.
RATE_LIMIT_STATUS_CODE = 429
#: Live-verified (2026-10-31): Groq returns this status, not 429, when a single request's own
#: prompt already exceeds the account's per-minute token budget (TPM) for the model -- see this
#: module's own docstring. Only treated as rate-limiting when paired with
#: RATE_LIMIT_ERROR_CODE below; a 413 without that specific body is a normal, non-retryable
#: failure (e.g. a genuinely malformed oversized request with no realistic chance of succeeding
#: on a different pool member either).
REQUEST_TOO_LARGE_STATUS_CODE = 413
#: The real ``error.code`` value observed in Groq's real 413 body (see above). Both Groq and
#: NVIDIA NIM document the same string for a standard 429 rate-limit body too, so checking this
#: code (when present) rather than only the status code is also a reasonable, if unverified for
#: NIM, generalization.
RATE_LIMIT_ERROR_CODE = "rate_limit_exceeded"


def _is_rate_limited(exc: LlmCallError) -> bool:
    """True if `exc` represents a condition this pool should fail over for -- a standard 429, or
    Groq's live-verified "413 + body error.code == rate_limit_exceeded" shape. Anything else
    (a different status, a connection error, a timeout, a malformed response, or even a 413
    WITHOUT that exact error code) is NOT rate-limiting as far as this function is concerned, and
    is left to propagate as a normal, terminal failure -- see RotatingPoolChatClient.chat().
    """
    status_code = getattr(exc, "status_code", None)
    if status_code == RATE_LIMIT_STATUS_CODE:
        return True
    if status_code == REQUEST_TOO_LARGE_STATUS_CODE and getattr(exc, "provider_error_code", None) == RATE_LIMIT_ERROR_CODE:
        return True
    return False


class PoolExhaustedError(LlmCallError):
    """Every member of the pool was rate-limited for this one ``chat()`` call -- there is
    nothing left to fail over to. Same "never retry silently forever" contract as
    ``agents.llm_client.LlmCallError`` itself: this module's own caller (eventually
    agents/base.py's tool-calling loop) is expected to catch this and end the agent's turn with a
    budget/system-failure-style outcome.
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
    """The owner's actual pool decision (2026-10-31, see to-do.md): 3 Groq keys then 1 NVIDIA
    NIM key, one shared rotation across all 4 exploit agents. Order matters -- this is
    round-robin START order, not merely a set.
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
    tool_call_id shape (``chatcmpl-tool-<16 lowercase hex chars>``) -- live-verified (2026-10-31)
    to be accepted by NIM's hosted "openai/gpt-oss-20b" even when, as here, the id was never
    actually issued by NIM at all, merely shaped like one of its own ids. Deterministic (the same
    input always produces the same output, via a plain SHA256 hash) so that an assistant
    message's ``tool_calls[].id`` and the matching tool-role message's ``tool_call_id`` stay
    correctly paired after rewriting, and so rewriting the same growing conversation history
    again on a later turn always lands on the same rewritten id. See this module's own docstring
    for the live-verified NVIDIA NIM hang this exists to defend against, and why rewriting
    unconditionally (for every member, not only NIM) is simpler than special-casing which vendor
    is picky about this.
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
    """Rotation-cursor state literally shared across every :class:`RotatingPoolChatClient` that
    is handed the SAME cursor instance -- this is what makes the pool "ONE shared pool across all
    4 exploit agents" true even though agents/base.py builds a fresh ``LlmClient`` per agent run
    and closes it at the end of that run (a per-instance cursor alone would give each agent its
    own independent rotation, every one of them starting at member 0, which is not the owner's
    decision). Guarded by a plain ``threading.Lock``, not asyncio -- orchestrator/graph.py's own
    LangGraph fan-out runs the 4 agent nodes concurrently on real OS threads (confirmed by reading
    that module, not assumed), so two agents' calls can genuinely race for this cursor at the
    same wall-clock instant.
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
#: the entire point of a SHARED pool. Sized for the owner's actual 4-member decision.
_DEFAULT_SHARED_CURSOR = _SharedPoolCursor(member_count=len(GROQ_POOL_ENV_VARS) + 1)


class RotatingPoolChatClient(LlmClient):
    """An :class:`agents.llm_client.LlmClient` (duck-typed: ``provider``/``model``/``chat()``/
    ``close()``) that, on every ``chat()`` call, claims a starting member from ``cursor``
    (round-robin -- shared across every RotatingPoolChatClient instance sharing that same
    cursor) and ring-probes forward from there, failing over to the next member whenever the
    current one is rate-limited (see :func:`_is_rate_limited` -- a standard 429, or Groq's
    live-verified 413-shaped equivalent), until one succeeds or every member has been tried.

    Every outgoing call's ``messages`` are first passed through :func:`_rewrite_tool_call_ids` --
    see this module's own docstring for the live-verified NVIDIA NIM bug that exists to defend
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
    """The one function a future agents/base.py integration should call to get "the" shared
    4-key pool. Every call returns a NEW ``RotatingPoolChatClient`` wrapping its OWN per-member
    ``OpenAIChatClient`` instances (so one agent's ``close()`` can never reach into another
    agent's own HTTP clients), but every such instance shares the SAME module-level rotation
    cursor (``_DEFAULT_SHARED_CURSOR``) -- which is what actually makes "ONE shared pool across
    all 4 exploit agents" (owner decision, 2026-10-31) true within one process, not merely
    documented as an intention. See this module's own docstring for why this is in-process-only
    sharing, not cross-process/durable sharing, and for why that is an explicitly accepted,
    out-of-scope limitation for this task rather than an oversight.
    """
    return RotatingPoolChatClient(
        default_shared_pool_members(groq_model=groq_model, nvidia_nim_model=nvidia_nim_model),
        client_factory=client_factory,
        cursor=_DEFAULT_SHARED_CURSOR,
    )
