"""Dense retrieval over the SentinelGate static RAG corpus.

Embeds a query via the same ``nomic-embed-text`` model used at ingestion time
(``rag/ingest.py``), searches the Qdrant collection it was ingested into, and returns scored
chunks with their full provenance (source file, content hash, CWE/ATT&CK ids) so a caller -- or a
later audit of an evidence report -- can see exactly what grounded an agent's reasoning
(``guardrails/POLICY.md`` Sec1.1, Sec5.4).

*** Retrieved text is untrusted content ***
Per ``guardrails/POLICY.md`` Sec5.4: "Documents retrieved from the RAG knowledge base ... are
treated as untrusted content under this same routing rule [as a target's HTTP response] ... They
go into the same delimited observation-style field (Sec1.1), are subject to the same default
local-only routing, and are not exempted just because they came from 'the knowledge base' rather
than 'the target.'" Concretely: nothing this module returns should ever be concatenated into an
agent's system/control prompt. ``to_observation_payload()`` below builds the untrusted-content
payload in the shape Sec1.1 describes; it deliberately does **not** apply the nonce-delimiting
wrapper itself -- that control belongs to ``guardrails.prompt_injection`` (Sec1.2), which is a
separate module built by a different agent in this project.

*** Reconciliation note (resolved 2026-10-31) ***
``guardrails/prompt_injection.py`` now exists. Its real signature is
``wrap_observation(content: str, observation_type: str, max_observation_chars: int = 8000,
ml_classifier_enabled: bool = False, **extra_fields) -> ObservationEnvelope`` -- this module's
original guessed call (``wrap_observation(payload["observation_type"], payload,
max_chars=max_chars)``) had the first two positional arguments backwards and used the wrong
keyword name for the truncation limit. Concretely, that bug meant: the harmless 21-character
literal ``"rag_retrieved_chunks"`` was the only thing ever delimited/neutralized/truncated, while
the entire untrusted payload -- every retrieved chunk's actual text -- was passed as
``observation_type`` and ended up on the returned object completely unwrapped, bypassing this
module's whole reason for calling the guardrail in the first place. Fixed below to serialize the
full payload as ``content`` and pass ``max_observation_chars`` by its real name.
"""

from __future__ import annotations

import json
import logging
import pathlib
import sys
from dataclasses import dataclass, field
from typing import Any

# This repo has no setup.py/pyproject.toml installed-package layout (confirmed at the time this
# module was written). `python3 -m rag.retrieve` and a normal `from rag import retrieve` both put
# the repo root on sys.path correctly on their own; running this file directly
# (`python3 rag/retrieve.py`) does not -- Python only adds this file's own directory (`rag/`) to
# sys.path in that case, which breaks the `from rag.ingest import ...` below. `__package__` is
# unset/empty only in that direct-script-execution case, so this only ever fires then, never on a
# normal package import.
if __package__ in (None, ""):
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from rag.ingest import (
    DEFAULT_COLLECTION,
    DEFAULT_EMBED_MODEL,
    DEFAULT_OLLAMA_URL,
    DEFAULT_QDRANT_HOST,
    DEFAULT_QDRANT_PORT,
    OllamaEmbeddingError,
    embed_text,
)

logger = logging.getLogger("sentinelgate.rag.retrieve")

# nomic-embed-text's documented query-side task prefix -- see rag/ingest.py's
# EMBED_DOCUMENT_PREFIX docstring note for the same caveat (not independently re-verified live
# against `ollama show nomic-embed-text` in this environment; must stay in sync with the
# ingestion-side prefix).
EMBED_QUERY_PREFIX = "search_query: "

# vuln_class -> CWE id(s), matching api/evidence_report.schema.json's VulnClass enum description
# exactly: "sqli = SQL injection (CWE-89). xss = cross-site scripting (CWE-79). rce = remote code
# execution / OS command injection (CWE-78). upload_traversal = unrestricted file upload / path
# traversal (CWE-434, CWE-22)." Defined here once, not duplicated in rag/ingest.py;
# rag/tests/test_rag.py cross-checks this dict directly against that schema file's description
# text so the two cannot silently drift apart.
VULN_CLASS_TO_CWE: dict[str, tuple[str, ...]] = {
    "sqli": ("CWE-89",),
    "xss": ("CWE-79",),
    "rce": ("CWE-78",),
    "upload_traversal": ("CWE-22", "CWE-434"),
}


@dataclass(frozen=True)
class RetrievedChunk:
    """One retrieved chunk, with enough provenance to audit or to safely wrap as an
    agent-facing observation."""

    text: str
    source_file: str
    content_hash: str
    score: float
    chunk_index: int
    heading: str = ""
    cwe_ids: tuple[str, ...] = field(default_factory=tuple)
    attack_technique_ids: tuple[str, ...] = field(default_factory=tuple)


class RetrievalError(RuntimeError):
    """Raised when Qdrant cannot be reached or the query otherwise fails. (An embedding failure
    raises ``rag.ingest.OllamaEmbeddingError`` instead -- kept distinct so a caller can tell which
    dependency is missing.)"""


class PromptInjectionGuardMissing(RuntimeError):
    """Raised by ``retrieve_as_safe_observation`` when ``guardrails.prompt_injection`` is not
    importable. This is intentionally a hard failure, not a silent fallback -- returning
    "safe-looking" unwrapped content here would be exactly the kind of false assurance
    ``guardrails/POLICY.md`` Sec0 warns against."""


def _embed_query(query: str, *, model: str, ollama_url: str) -> list[float]:
    return embed_text(EMBED_QUERY_PREFIX + query, model=model, ollama_url=ollama_url)


def _build_filter(vuln_class: str | None) -> Any:
    if vuln_class is None:
        return None
    if vuln_class not in VULN_CLASS_TO_CWE:
        raise ValueError(
            f"Unknown vuln_class {vuln_class!r}; expected one of {sorted(VULN_CLASS_TO_CWE)}"
        )
    from qdrant_client import models as qmodels

    cwe_ids = list(VULN_CLASS_TO_CWE[vuln_class])
    # cwe_ids is stored per-point as a *list* payload field (see rag/ingest.py); MatchAny against
    # a list-valued payload field matches a point if any element of its list equals any of the
    # given target values -- i.e. "this chunk is tagged with at least one of these CWE ids", which
    # is exactly the intended vuln_class filter semantics. (Standard, documented Qdrant filtering
    # behavior for array-of-keyword payload fields -- not independently re-verified against a
    # live Qdrant instance in this environment; see the task's final response.)
    return qmodels.Filter(
        must=[qmodels.FieldCondition(key="cwe_ids", match=qmodels.MatchAny(any=cwe_ids))]
    )


def retrieve(
    query: str,
    top_k: int = 5,
    vuln_class: str | None = None,
    *,
    qdrant_host: str = DEFAULT_QDRANT_HOST,
    qdrant_port: int = DEFAULT_QDRANT_PORT,
    collection_name: str = DEFAULT_COLLECTION,
    ollama_url: str = DEFAULT_OLLAMA_URL,
    embed_model: str = DEFAULT_EMBED_MODEL,
) -> list[RetrievedChunk]:
    """Dense retrieval over the static RAG corpus.

    Args:
        query: natural-language or payload-pattern query text (e.g. "boolean-based blind SQL
            injection detection signatures").
        top_k: maximum number of chunks to return.
        vuln_class: optional filter -- one of ``"sqli"``/``"xss"``/``"rce"``/
            ``"upload_traversal"`` (``api/evidence_report.schema.json``'s ``VulnClass``). When
            set, only chunks tagged with that class's CWE id(s) (``VULN_CLASS_TO_CWE``) are
            considered. Raises ``ValueError`` for any other value.

    Returns:
        Chunks ordered by descending similarity score.

    Raises:
        rag.ingest.OllamaEmbeddingError: the query embedding call failed.
        RetrievalError: Qdrant could not be reached or the query otherwise failed.
        ValueError: ``vuln_class`` was set to something other than a known value.
    """
    from qdrant_client import QdrantClient

    query_vector = _embed_query(query, model=embed_model, ollama_url=ollama_url)
    query_filter = _build_filter(vuln_class)

    client = QdrantClient(host=qdrant_host, port=qdrant_port)
    try:
        response = client.query_points(
            collection_name=collection_name,
            query=query_vector,
            query_filter=query_filter,
            limit=top_k,
            with_payload=True,
        )
    except Exception as exc:
        raise RetrievalError(
            f"Qdrant query failed against collection {collection_name!r} at "
            f"{qdrant_host}:{qdrant_port}: {exc}"
        ) from exc

    chunks: list[RetrievedChunk] = []
    for point in response.points:
        payload = point.payload or {}
        chunks.append(
            RetrievedChunk(
                text=payload.get("text", ""),
                source_file=payload.get("source_file", ""),
                content_hash=payload.get("content_hash", ""),
                score=point.score,
                chunk_index=payload.get("chunk_index", -1),
                heading=payload.get("heading", ""),
                cwe_ids=tuple(payload.get("cwe_ids", [])),
                attack_technique_ids=tuple(payload.get("attack_technique_ids", [])),
            )
        )
    return chunks


def to_observation_payload(
    chunks: list[RetrievedChunk], *, max_chars: int = 8000
) -> dict[str, Any]:
    """Builds the untrusted-content observation payload for a set of retrieved chunks, in the
    shape ``guardrails/POLICY.md`` Sec1.1 describes for any non-operator-authored content
    (``{"observation_type": ..., ...}}``), hard-truncated to ``max_chars`` (matching
    ``guardrails/config.schema.json``'s ``prompt_injection_defense.max_observation_chars``,
    default 8000) per Sec1.2.

    This is the raw, *un-delimited* payload -- it still must be passed through
    ``guardrails.prompt_injection``'s nonce-delimiting wrapper before an agent ever sees it. Use
    ``retrieve_as_safe_observation`` for that; this function exists standalone so callers/tests can
    exercise the payload-shaping logic without that module being available.
    """
    rendered = []
    for c in chunks:
        rendered.append(
            {
                "source_file": c.source_file,
                "content_hash": c.content_hash,
                "cwe_ids": list(c.cwe_ids),
                "attack_technique_ids": list(c.attack_technique_ids),
                "score": c.score,
                "heading": c.heading,
                "text": c.text[: max(0, max_chars)],
            }
        )
    full_len = sum(len(c.text) for c in chunks)
    return {
        "observation_type": "rag_retrieved_chunks",
        "truncated": any(len(c.text) > max_chars for c in chunks),
        "total_chars_before_truncation": full_len,
        "chunks": rendered,
    }


def retrieve_as_safe_observation(
    query: str,
    top_k: int = 5,
    vuln_class: str | None = None,
    *,
    max_chars: int = 8000,
    **retrieve_kwargs: Any,
) -> Any:
    """``retrieve()`` + ``to_observation_payload()``, then wrapped through
    ``guardrails.prompt_injection`` (nonce delimiters, per ``guardrails/POLICY.md`` Sec1.2) before
    being handed back -- the form an agent should actually be shown.

    The full payload (every retrieved chunk's text, not just the label) is what gets
    serialized and passed as ``content`` -- that is the untrusted material this call exists to
    delimit/neutralize/truncate. ``payload["observation_type"]`` is passed separately, as the
    label it actually is.

    Raises ``PromptInjectionGuardMissing`` if ``guardrails.prompt_injection`` is not importable in
    this environment, rather than silently returning the unwrapped payload.
    """
    try:
        from guardrails.prompt_injection import wrap_observation  # type: ignore[import-not-found]
    except ImportError as exc:
        raise PromptInjectionGuardMissing(
            "guardrails.prompt_injection is not importable in this environment -- cannot safely "
            "delimit retrieved RAG content before handing it to an agent. Refusing to fall back "
            "to an unwrapped observation (guardrails/POLICY.md Sec0/Sec1)."
        ) from exc

    chunks = retrieve(query, top_k=top_k, vuln_class=vuln_class, **retrieve_kwargs)
    payload = to_observation_payload(chunks, max_chars=max_chars)
    return wrap_observation(
        json.dumps(payload, default=str),
        payload["observation_type"],
        max_observation_chars=max_chars,
    )


def main(argv: list[str] | None = None) -> int:
    import argparse
    import json

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    parser = argparse.ArgumentParser(description="Query the SentinelGate static RAG corpus.")
    parser.add_argument("query")
    parser.add_argument("--top-k", type=int, default=5)
    parser.add_argument(
        "--vuln-class", choices=sorted(VULN_CLASS_TO_CWE), default=None, dest="vuln_class"
    )
    parser.add_argument("--qdrant-host", default=DEFAULT_QDRANT_HOST)
    parser.add_argument("--qdrant-port", type=int, default=DEFAULT_QDRANT_PORT)
    parser.add_argument("--collection", default=DEFAULT_COLLECTION, dest="collection_name")
    parser.add_argument("--ollama-url", default=DEFAULT_OLLAMA_URL)
    parser.add_argument("--embed-model", default=DEFAULT_EMBED_MODEL)
    args = parser.parse_args(argv)

    try:
        chunks = retrieve(
            args.query,
            top_k=args.top_k,
            vuln_class=args.vuln_class,
            qdrant_host=args.qdrant_host,
            qdrant_port=args.qdrant_port,
            collection_name=args.collection_name,
            ollama_url=args.ollama_url,
            embed_model=args.embed_model,
        )
    except (OllamaEmbeddingError, RetrievalError) as exc:
        logger.error("%s", exc)
        return 1

    print(json.dumps([c.__dict__ for c in chunks], indent=2, default=list))
    return 0


if __name__ == "__main__":
    import sys

    sys.exit(main())
