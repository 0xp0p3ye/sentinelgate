"""SentinelGate RAG ingestion pipeline.

Chunks the static, hand-curated corpus in ``rag/corpus/*.md``, embeds each chunk via Ollama's
``nomic-embed-text`` model, and upserts into a Qdrant collection with provenance metadata
(``source_file``, ``content_hash``, ``cwe_ids``/``attack_technique_ids``, ``ingested_at``).

Scope (see the task brief and ``guardrails/risk_table.md`` row 7): this is the **static**,
signed-and-read-only corpus path only. Scan-time dynamic-agent new-CVE ingestion is a separate,
explicitly out-of-scope stretch feature for a later pass and is not implemented here -- nothing in
this module live-scrapes anything; it only ever reads the files committed under ``rag/corpus/``.

Idempotent: point ids are deterministic (``uuid5`` derived from ``source_file`` + ``chunk_index``),
so re-running this script re-embeds and re-upserts the same points in place rather than creating
duplicates. The ``content_hash`` recorded in each point's payload is a SHA-256 of the *source
file's* raw bytes at ingestion time -- this is what makes the "signed and read-only" corpus claim
in ``guardrails/risk_table.md`` row 7 / the project's "signed and read-only" framing checkable
after the fact (a consumer can re-hash ``rag/corpus/<file>.md`` and confirm it matches what a
retrieved chunk claims it came from), rather than just an assertion.

Usage::

    python3 rag/ingest.py
    python3 rag/ingest.py --qdrant-host localhost --qdrant-port 6333 \\
        --ollama-url http://localhost:11434 --embed-model nomic-embed-text

Requires a reachable Ollama instance (serving ``nomic-embed-text``) and a reachable Qdrant
instance. Neither is contacted at import time -- only when ``ingest_all()``/``main()`` actually
runs -- so this module can be imported, and its pure chunking/parsing logic unit-tested, with
neither service available (see ``rag/tests/test_rag.py``).
"""

from __future__ import annotations

import argparse
import hashlib
import logging
import re
import sys
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests

logger = logging.getLogger("sentinelgate.rag.ingest")

CORPUS_DIR = Path(__file__).resolve().parent / "corpus"

DEFAULT_OLLAMA_URL = "http://localhost:11434"
DEFAULT_EMBED_MODEL = "nomic-embed-text"
DEFAULT_QDRANT_HOST = "localhost"
DEFAULT_QDRANT_PORT = 6333
DEFAULT_COLLECTION = "sentinelgate_rag_corpus"

# nomic-embed-text is documented (Nomic's own model card, carried through to the Ollama-hosted
# version) as trained with task-specific prefixes: "search_document: " for indexed/ingested text,
# "search_query: " for the query side of a retrieval pair (see rag/retrieve.py's
# EMBED_QUERY_PREFIX). NOT independently re-verified live against `ollama show nomic-embed-text`
# in this environment -- that model was not pulled here at the time this module was written (see
# the task's final response for the exact verification transcript). If a future check of
# `ollama show nomic-embed-text` / Nomic's docs contradicts this, update both prefixes together --
# ingestion and retrieval must always agree on which prefix convention is in effect.
EMBED_DOCUMENT_PREFIX = "search_document: "

# Soft chunk-size target (characters, pre-tokenization) -- a simple paragraph/section chunker,
# deliberately not a semantic one (see chunk_markdown()).
MAX_CHUNK_CHARS = 1800

# Fixed, arbitrary namespace UUID for deterministic point-id derivation (uuid5). This must never
# change across runs/versions of this module -- changing it would change every point's id and turn
# "idempotent re-ingestion" into "duplicate every point once".
POINT_ID_NAMESPACE = uuid.UUID("a9f5a6d2-3b7b-4e36-9e3a-9d9f2b9d9a01")

# File-level default CWE id(s), used only when a chunk's own heading doesn't mention a CWE/ATT&CK
# id explicitly (see extract_ids()). The two cross-cutting files (attack-techniques.md,
# owasp-top10-excerpt.md) intentionally have no entry here: every section in those files is
# authored to name its own CWE/technique id in its own heading, so the per-chunk extraction should
# always succeed for them without needing a file-level fallback.
FILE_DEFAULT_CWE: dict[str, tuple[str, ...]] = {
    "cwe-89-sqli.md": ("CWE-89",),
    "cwe-79-xss.md": ("CWE-79",),
    "cwe-78-rce.md": ("CWE-78",),
    "cwe-22-434-traversal-upload.md": ("CWE-22", "CWE-434"),
}

_SECTION_HEADING_RE = re.compile(r"^##[ \t]+(.*)$", re.MULTILINE)
_CWE_RE = re.compile(r"CWE-(\d+)")
_ATTACK_TECHNIQUE_RE = re.compile(r"\bT(\d{4})(\.\d{3})?\b")


@dataclass(frozen=True)
class Chunk:
    """One chunked unit of a corpus file, ready to be embedded and upserted."""

    source_file: str
    chunk_index: int
    heading: str
    text: str
    cwe_ids: tuple[str, ...]
    attack_technique_ids: tuple[str, ...]


class OllamaEmbeddingError(RuntimeError):
    """Raised when Ollama's embeddings endpoint cannot be reached, times out, or returns an
    error (most commonly: the embedding model has not been pulled)."""


# --------------------------------------------------------------------------------------------- #
# Chunking (simple, section-then-paragraph -- deliberately not a semantic chunker)
# --------------------------------------------------------------------------------------------- #


def chunk_markdown(text: str, max_chunk_chars: int = MAX_CHUNK_CHARS) -> list[tuple[str, str]]:
    """Splits a corpus markdown document into ``(heading, chunk_text)`` pairs, in document order.

    Step 1 -- split on level-2 (``## ``) headings. Text before the first such heading (the H1
    title plus any intro paragraph) becomes its own leading chunk with heading ``""``.
    Step 2 -- any resulting section whose body exceeds ``max_chunk_chars`` is further split on
    blank-line-separated paragraphs, greedily packed so each sub-chunk stays at or under the
    limit. A single paragraph that is itself longer than the limit is kept whole (never split
    mid-paragraph, never dropped) -- simplicity over strict size enforcement, per the brief's "do
    not over-engineer a semantic chunker" instruction.

    This intentionally does not recurse into ``###``-and-deeper headings as separate chunk
    boundaries; they remain part of their enclosing ``##`` section's text.
    """
    matches = list(_SECTION_HEADING_RE.finditer(text))

    sections: list[tuple[str, str]] = []
    if not matches:
        stripped = text.strip()
        if stripped:
            sections.append(("", stripped))
    else:
        if matches[0].start() > 0:
            leading = text[: matches[0].start()].strip()
            if leading:
                sections.append(("", leading))
        for i, m in enumerate(matches):
            heading = m.group(1).strip()
            body_start = m.end()
            body_end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
            body = text[body_start:body_end].strip()
            if body:
                sections.append((heading, body))

    chunks: list[tuple[str, str]] = []
    for heading, body in sections:
        if len(body) <= max_chunk_chars:
            chunks.append((heading, body))
            continue

        paragraphs = [p.strip() for p in re.split(r"\n\s*\n", body) if p.strip()]
        current: list[str] = []
        current_len = 0
        for para in paragraphs:
            para_len = len(para)
            joined_len = current_len + (2 if current else 0) + para_len
            if current and joined_len > max_chunk_chars:
                chunks.append((heading, "\n\n".join(current)))
                current = [para]
                current_len = para_len
            else:
                current.append(para)
                current_len = joined_len
        if current:
            chunks.append((heading, "\n\n".join(current)))

    return chunks


def extract_ids(heading_text: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Extracts ``CWE-NNN`` and MITRE ATT&CK ``Tnnnn``/``Tnnnn.nnn`` identifiers mentioned in
    ``heading_text``, de-duplicated, in first-seen order."""
    cwe_ids: list[str] = []
    for m in _CWE_RE.finditer(heading_text):
        cid = f"CWE-{m.group(1)}"
        if cid not in cwe_ids:
            cwe_ids.append(cid)

    technique_ids: list[str] = []
    for m in _ATTACK_TECHNIQUE_RE.finditer(heading_text):
        tid = f"T{m.group(1)}{m.group(2) or ''}"
        if tid not in technique_ids:
            technique_ids.append(tid)

    return tuple(cwe_ids), tuple(technique_ids)


def compute_file_hash(path: Path) -> str:
    """SHA-256 hex digest of ``path``'s raw bytes -- the content hash recorded on every chunk
    upserted from that file."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_corpus_chunks(corpus_dir: Path = CORPUS_DIR) -> dict[str, list[Chunk]]:
    """Chunks every ``*.md`` file in ``corpus_dir``. Returns ``{source_file_name: [Chunk, ...]}``,
    with files (and files' own chunks) in a deterministic order.

    Per-chunk CWE/ATT&CK id tagging falls back through three levels, in order: (1) the chunk's
    own heading (the common case -- every corpus section is authored to name its own id there);
    (2) the chunk's body text, for a section like "Mapping Table" or "Scope and Honest Framing"
    whose heading itself names no single id but whose body substantively discusses/tabulates
    specific ones (e.g. a summary table mentioning every CWE in one place should be retrievable
    under any of their vuln_class filters, not just whichever one happened to be in its heading);
    (3) this file's ``FILE_DEFAULT_CWE`` entry, for the four single-topic files only -- the two
    cross-cutting files (``attack-techniques.md``, ``owasp-top10-excerpt.md``) have no single
    file-level default, so a section with no id anywhere in heading or body (by design, e.g. a
    purely cross-cutting note) is left untagged rather than forced under an arbitrary default."""
    result: dict[str, list[Chunk]] = {}
    for path in sorted(corpus_dir.glob("*.md")):
        text = path.read_text(encoding="utf-8")
        file_default = FILE_DEFAULT_CWE.get(path.name, ())
        chunks: list[Chunk] = []
        for idx, (heading, body) in enumerate(chunk_markdown(text)):
            cwe_ids, technique_ids = extract_ids(heading)
            if not cwe_ids and not technique_ids:
                cwe_ids, technique_ids = extract_ids(body)
            if not cwe_ids and not technique_ids:
                cwe_ids = file_default
            chunks.append(
                Chunk(
                    source_file=path.name,
                    chunk_index=idx,
                    heading=heading,
                    text=body,
                    cwe_ids=cwe_ids,
                    attack_technique_ids=technique_ids,
                )
            )
        result[path.name] = chunks
    return result


def point_id_for(source_file: str, chunk_index: int) -> str:
    """Deterministic point id (uuid5) so re-ingestion upserts the same point in place instead of
    creating a duplicate."""
    return str(uuid.uuid5(POINT_ID_NAMESPACE, f"{source_file}::chunk::{chunk_index}"))


# --------------------------------------------------------------------------------------------- #
# Embedding (Ollama HTTP API, called directly -- no `ollama` python package dependency)
# --------------------------------------------------------------------------------------------- #


def embed_text(
    text: str,
    *,
    model: str = DEFAULT_EMBED_MODEL,
    ollama_url: str = DEFAULT_OLLAMA_URL,
    timeout: float = 30.0,
) -> list[float]:
    """Embeds ``text`` via Ollama's single-prompt embeddings endpoint::

        POST {ollama_url}/api/embeddings
        {"model": "nomic-embed-text", "prompt": "..."}
        -> {"embedding": [0.1, 0.2, ...]}

    This exact endpoint path and request/response shape was confirmed live against this project's
    Ollama instance while writing this module: ``GET /api/tags`` returned ``200`` (server
    reachable), and ``POST /api/embeddings`` with this payload shape returned a well-formed
    ``{"error": "model \\"nomic-embed-text\\" not found, try pulling it first"}`` JSON body --
    i.e. the route and request shape were accepted and parsed correctly; only the model itself was
    not pulled in that environment at that time. See the task's final response for the exact
    verification transcript.

    Raises ``OllamaEmbeddingError`` on a connection failure, timeout, non-2xx response, or an
    unexpected response shape -- callers (``ingest_all``, ``rag.retrieve.retrieve``) should treat
    this as a live-dependency-unavailable signal, not a code bug.
    """
    url = f"{ollama_url.rstrip('/')}/api/embeddings"
    try:
        resp = requests.post(url, json={"model": model, "prompt": text}, timeout=timeout)
    except requests.exceptions.ConnectionError as exc:
        raise OllamaEmbeddingError(
            f"Could not connect to Ollama at {ollama_url!r}. Is the Ollama server running?"
        ) from exc
    except requests.exceptions.Timeout as exc:
        raise OllamaEmbeddingError(
            f"Timed out waiting for Ollama embeddings at {url!r} after {timeout}s."
        ) from exc
    except requests.exceptions.RequestException as exc:
        raise OllamaEmbeddingError(f"Ollama embeddings request to {url!r} failed: {exc}") from exc

    if resp.status_code == 404:
        try:
            detail = resp.json().get("error", resp.text)
        except ValueError:
            detail = resp.text
        raise OllamaEmbeddingError(
            f"Ollama embeddings request failed (model not found?): {detail!r}. Expected model "
            f"{model!r} to already be pulled (`ollama pull {model}`)."
        )
    if not resp.ok:
        raise OllamaEmbeddingError(
            f"Ollama embeddings request failed: HTTP {resp.status_code} {resp.text!r}"
        )

    try:
        data = resp.json()
    except ValueError as exc:
        raise OllamaEmbeddingError(f"Ollama embeddings response was not valid JSON: {resp.text!r}") from exc

    embedding = data.get("embedding")
    if not isinstance(embedding, list) or not embedding or not all(isinstance(x, (int, float)) for x in embedding):
        raise OllamaEmbeddingError(
            f"Unexpected Ollama embeddings response shape (expected a non-empty numeric "
            f"'embedding' list): {data!r}"
        )
    return embedding


# --------------------------------------------------------------------------------------------- #
# Qdrant (lazy-imported: pure chunking/parsing logic above can be unit-tested without the
# qdrant_client package needing to be importable at all, per the brief's "unit-test the chunking
# logic ... without needing either live service" instruction)
# --------------------------------------------------------------------------------------------- #


def _get_qdrant_client(host: str, port: int):
    from qdrant_client import QdrantClient

    return QdrantClient(host=host, port=port)


def ensure_collection(client: Any, collection_name: str, vector_size: int) -> None:
    """Creates ``collection_name`` with the given vector size (cosine distance) if it does not
    already exist. ``vector_size`` is learned from a real embedding call at ingestion time (see
    ``ingest_all``), never hardcoded, so a future embedding-model swap can't silently create a
    collection with the wrong dimensionality."""
    from qdrant_client import models as qmodels

    existing = {c.name for c in client.get_collections().collections}
    if collection_name in existing:
        return
    client.create_collection(
        collection_name=collection_name,
        vectors_config=qmodels.VectorParams(size=vector_size, distance=qmodels.Distance.COSINE),
    )


def ingest_all(
    *,
    corpus_dir: Path = CORPUS_DIR,
    qdrant_host: str = DEFAULT_QDRANT_HOST,
    qdrant_port: int = DEFAULT_QDRANT_PORT,
    collection_name: str = DEFAULT_COLLECTION,
    ollama_url: str = DEFAULT_OLLAMA_URL,
    embed_model: str = DEFAULT_EMBED_MODEL,
) -> dict[str, Any]:
    """Full ingestion run: chunk every corpus file, embed each chunk (via Ollama), upsert every
    chunk into Qdrant with its provenance payload. Idempotent -- safe to re-run; point ids are
    deterministic (``point_id_for``) so re-running re-embeds and re-upserts in place rather than
    duplicating points.

    Requires a reachable Ollama (serving ``embed_model``) and a reachable Qdrant. Raises
    ``OllamaEmbeddingError`` or a ``qdrant_client`` exception (uncaught, intentionally -- this is a
    standalone ingestion script, not something that needs to degrade gracefully the way
    ``rag.retrieve.retrieve`` is used from inside the guardrailed agent runtime) if either is
    unavailable.

    Returns a small summary dict (``files``, ``chunks``, ``points_upserted``, ``collection``,
    ``ingested_at``) for logging/tests.
    """
    from qdrant_client import models as qmodels

    client = _get_qdrant_client(qdrant_host, qdrant_port)
    chunks_by_file = load_corpus_chunks(corpus_dir)
    all_chunks: list[Chunk] = [c for chunks in chunks_by_file.values() for c in chunks]
    if not all_chunks:
        raise RuntimeError(f"No corpus chunks found under {corpus_dir}")

    ingested_at = datetime.now(timezone.utc).isoformat()
    file_hashes = {name: compute_file_hash(corpus_dir / name) for name in chunks_by_file}

    # Embed the first chunk up front so the collection is created with the real, live vector size
    # -- never a hardcoded assumption about nomic-embed-text's dimensionality.
    first_vector = embed_text(
        EMBED_DOCUMENT_PREFIX + all_chunks[0].text, model=embed_model, ollama_url=ollama_url
    )
    ensure_collection(client, collection_name, vector_size=len(first_vector))

    points = []
    for i, chunk in enumerate(all_chunks):
        vector = first_vector if i == 0 else embed_text(
            EMBED_DOCUMENT_PREFIX + chunk.text, model=embed_model, ollama_url=ollama_url
        )
        points.append(
            qmodels.PointStruct(
                id=point_id_for(chunk.source_file, chunk.chunk_index),
                vector=vector,
                payload={
                    "text": chunk.text,
                    "heading": chunk.heading,
                    "source_file": chunk.source_file,
                    "chunk_index": chunk.chunk_index,
                    "content_hash": file_hashes[chunk.source_file],
                    "cwe_ids": list(chunk.cwe_ids),
                    "attack_technique_ids": list(chunk.attack_technique_ids),
                    "ingested_at": ingested_at,
                },
            )
        )

    client.upsert(collection_name=collection_name, points=points)

    summary = {
        "files": len(chunks_by_file),
        "chunks": len(all_chunks),
        "points_upserted": len(points),
        "collection": collection_name,
        "ingested_at": ingested_at,
    }
    logger.info("Ingestion complete: %s", summary)
    return summary


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    parser = argparse.ArgumentParser(
        description="Ingest SentinelGate's static RAG corpus (rag/corpus/*.md) into Qdrant."
    )
    parser.add_argument("--corpus-dir", type=Path, default=CORPUS_DIR)
    parser.add_argument("--qdrant-host", default=DEFAULT_QDRANT_HOST)
    parser.add_argument("--qdrant-port", type=int, default=DEFAULT_QDRANT_PORT)
    parser.add_argument("--collection", default=DEFAULT_COLLECTION)
    parser.add_argument("--ollama-url", default=DEFAULT_OLLAMA_URL)
    parser.add_argument("--embed-model", default=DEFAULT_EMBED_MODEL)
    args = parser.parse_args(argv)

    try:
        ingest_all(
            corpus_dir=args.corpus_dir,
            qdrant_host=args.qdrant_host,
            qdrant_port=args.qdrant_port,
            collection_name=args.collection,
            ollama_url=args.ollama_url,
            embed_model=args.embed_model,
        )
    except OllamaEmbeddingError as exc:
        logger.error("Embedding step failed: %s", exc)
        return 1
    except Exception as exc:  # top-level safety net for a standalone CLI script
        logger.error("Ingestion failed: %s", exc)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
