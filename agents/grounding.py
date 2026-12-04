"""agents/grounding.py -- RAG-grounding helper shared by the four vuln-class agent factories.

Calls ``rag.retrieve.retrieve()``, ``rag.retrieve.to_observation_payload()`` and
``guardrails.prompt_injection.wrap_observation()`` directly.

SECURITY: ``wrap_observation(content, observation_type, max_observation_chars=..., **extra_fields)``
only neutralizes, truncates and delimits ``content``. Because it accepts ``**extra_fields``,
swapped positional arguments or a misspelled keyword do not raise: untrusted text passed as
``observation_type`` or as an extra field reaches the model unwrapped. Always pass untrusted text
(such as retrieved RAG chunks) as ``content``.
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
    unit-tested. A retrieval failure is logged and this returns ``None`` -- the caller
    (``agents/base.py``) treats a ``None`` rag context as "no RAG grounding available for this run,"
    not as a fatal error. The one thing this function refuses to do silently is fall back to
    UNWRAPPED content on a *wrapping* failure: if retrieval itself succeeds but ``wrap_observation``
    raises for some other reason, that propagates -- returning "safe-looking" unwrapped RAG text
    would be exactly the false assurance POLICY.md Sec0 warns against (same stance
    ``rag.retrieve.PromptInjectionGuardMissing`` takes).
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
