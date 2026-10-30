"""agents/grounding.py -- RAG-grounding helper shared by the four vuln-class agent factories.

Reconciliation note (read before trusting ``rag.retrieve.retrieve_as_safe_observation`` for
anything -- this module deliberately does NOT call it):

``rag/retrieve.py``'s own docstring already flags that its
``retrieve_as_safe_observation()`` call to ``guardrails.prompt_injection.wrap_observation()`` was
written as "a **guess** at a conventional name/signature ... not a confirmed contract," before
``guardrails/prompt_injection.py`` existed to check against. That guess turned out wrong, and in a
way worth stating plainly rather than quietly working around: ``retrieve_as_safe_observation()``
calls ``wrap_observation(payload["observation_type"], payload, max_chars=max_chars)`` --
positional-argument order ``(content, observation_type)`` -- but the real, landed signature is
``wrap_observation(content, observation_type, max_observation_chars=..., ...)``. Because the real
function also accepts ``**extra_fields: Any``, this does NOT raise a ``TypeError`` the way a
stricter signature would have -- it silently "succeeds" with the arguments swapped:
``content`` ends up being the literal string ``"rag_retrieved_chunks"`` (so THAT is what actually
gets neutralized/truncated/delimited), while ``payload`` -- the real dict containing every
retrieved chunk's untrusted text -- is passed as ``observation_type`` and stored verbatim on
``ObservationEnvelope.observation_type``, never neutralized, truncated, or delimited at all. And
``max_chars`` is silently absorbed into ``**extra_fields`` (the real parameter name is
``max_observation_chars``), so a non-default truncation bound a caller asked for is silently
ignored too. Confirmed empirically, not just read from the source (see this task's final
response for the transcript). This is a genuine prompt-injection-defense bypass for any caller of
``retrieve_as_safe_observation()`` specifically, not merely a style nit -- the one piece of
content Sec1.1/1.2 most needs wrapped (raw retrieved RAG text) is exactly the piece that function
currently does not wrap.

This module therefore calls ``rag.retrieve.retrieve()`` + ``rag.retrieve.to_observation_payload()``
and ``guardrails.prompt_injection.wrap_observation()`` directly, with the real, correct argument
order/names, instead of going through that helper. ``rag/retrieve.py`` itself is NOT modified
here -- it is a different component's deliverable in this same multi-agent build, flagged for its
owner (also recorded in this project's to-do.md per the standing owner rule) rather than silently
patched by this task.
"""
from __future__ import annotations

import json
import logging
from typing import Any, Optional

from guardrails.prompt_injection import DEFAULT_MAX_OBSERVATION_CHARS, ObservationEnvelope, wrap_observation

logger = logging.getLogger("sentinelgate.agents.grounding")


def ground_with_rag(
    vuln_class: str,
    query: str,
    *,
    top_k: int = 5,
    max_observation_chars: int = DEFAULT_MAX_OBSERVATION_CHARS,
    ml_classifier_enabled: bool = False,
    **retrieve_kwargs: Any,
) -> Optional[ObservationEnvelope]:
    """Best-effort RAG grounding for one vuln-class agent.

    Retrieves corpus chunks for ``vuln_class``/``query`` and wraps them through the real
    prompt-injection observation wrapper (guardrails/POLICY.md Sec1.1/5.4: RAG-retrieved content
    is untrusted content too, routed through the identical delimited-observation control as a
    target's own HTTP responses -- never concatenated into a system/control prompt).

    Deliberately does NOT raise when Qdrant or the embedding model is unreachable: this project's
    sandbox/RAG stack is not required to be running for this agent runtime to be constructed or
    unit-tested (the brief is explicit: "you are not expected to bring the stack up ... use unit
    tests / mocked connections instead"). A retrieval failure is logged and this returns ``None``
    -- the caller (``agents/base.py``) treats a ``None`` rag context as "no RAG grounding
    available for this run," not as a fatal error. The one thing this function refuses to do
    silently is fall back to UNWRAPPED content on a *wrapping* failure: if retrieval itself
    succeeds but ``wrap_observation`` raises for some other reason, that propagates -- returning
    "safe-looking" unwrapped RAG text would be exactly the false assurance POLICY.md Sec0 warns
    against (same stance ``rag.retrieve.PromptInjectionGuardMissing`` takes).
    """
    from rag.ingest import OllamaEmbeddingError
    from rag.retrieve import RetrievalError, retrieve, to_observation_payload

    try:
        chunks = retrieve(query, top_k=top_k, vuln_class=vuln_class, **retrieve_kwargs)
    except (RetrievalError, OllamaEmbeddingError) as exc:
        logger.warning(
            "RAG grounding unavailable for vuln_class=%s (%s: %s); continuing with no rag_context",
            vuln_class,
            type(exc).__name__,
            exc,
        )
        return None

    if not chunks:
        logger.info("RAG grounding returned zero chunks for vuln_class=%s query=%r", vuln_class, query)
        return None

    payload = to_observation_payload(chunks, max_chars=max_observation_chars)
    return wrap_observation(
        json.dumps(payload, default=str),
        "rag_retrieved_chunks",
        max_observation_chars=max_observation_chars,
        ml_classifier_enabled=ml_classifier_enabled,
    )
