"""Tests for the SentinelGate RAG pipeline (rag/ingest.py, rag/retrieve.py).

Per the task brief: unit-test the chunking logic and the vuln_class-to-cwe_id mapping without
needing either live service (Ollama / Qdrant) -- these run unconditionally. The live/integration
tests additionally exercise a real Ollama embeddings call and a real Qdrant round trip, but each
skips gracefully, with a clear reason, if its dependency isn't reachable/ready -- this suite must
never fail outright just because the docker-compose stack or the embedding model isn't up yet.

Run: python3 -m pytest rag/tests/test_rag.py -v
"""

from __future__ import annotations

import importlib.util
import json
import pathlib
import re
import sys
import types
import uuid as uuid_mod

import pytest
import requests

# Mirrors tests/unit/test_api_contract.py's own approach (manual pathlib resolution of the repo
# root) rather than relying on pytest's package-discovery/import-mode behavior -- robust
# regardless of how/where pytest is invoked from.
REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from rag import ingest as ingest_mod  # noqa: E402
from rag import retrieve as retrieve_mod  # noqa: E402

EXPECTED_CORPUS_FILES = {
    "cwe-89-sqli.md",
    "cwe-79-xss.md",
    "cwe-78-rce.md",
    "cwe-22-434-traversal-upload.md",
    "attack-techniques.md",
    "owasp-top10-excerpt.md",
}

EVIDENCE_SCHEMA_PATH = REPO_ROOT / "api" / "evidence_report.schema.json"


# ================================================================================================
# chunk_markdown()
# ================================================================================================

SAMPLE_MD = """# Title

Intro paragraph before any heading.

## CWE-89: First Section

Paragraph one of section one.

Paragraph two of section one.

## T1190: Second Section

Paragraph one of section two.
"""


def test_chunk_markdown_splits_on_h2_headings_and_keeps_order():
    chunks = ingest_mod.chunk_markdown(SAMPLE_MD)
    assert len(chunks) == 3

    leading_heading, leading_text = chunks[0]
    assert leading_heading == ""
    assert "Title" in leading_text
    assert "Intro paragraph before any heading." in leading_text

    assert chunks[1] == (
        "CWE-89: First Section",
        "Paragraph one of section one.\n\nParagraph two of section one.",
    )
    assert chunks[2] == ("T1190: Second Section", "Paragraph one of section two.")


def test_chunk_markdown_no_headings_at_all_is_one_chunk():
    chunks = ingest_mod.chunk_markdown("Just a plain paragraph, no headings anywhere.")
    assert len(chunks) == 1
    assert chunks[0][0] == ""
    assert chunks[0][1] == "Just a plain paragraph, no headings anywhere."


def test_chunk_markdown_does_not_split_on_h3_subheadings():
    text = "## A Section\n\nSome text.\n\n### A sub-heading inline\n\nMore text under it."
    chunks = ingest_mod.chunk_markdown(text, max_chunk_chars=10_000)
    assert len(chunks) == 1
    assert chunks[0][0] == "A Section"
    assert "### A sub-heading inline" in chunks[0][1]


def test_chunk_markdown_splits_oversized_section_by_paragraph():
    text = "## Big Section\n\nAAAAAAAAAA\n\nBBBBBBBBBB\n\nCCCCCCCCCC\n\nDDDDDDDDDD\n"
    chunks = ingest_mod.chunk_markdown(text, max_chunk_chars=25)
    assert chunks == [
        ("Big Section", "AAAAAAAAAA\n\nBBBBBBBBBB"),
        ("Big Section", "CCCCCCCCCC\n\nDDDDDDDDDD"),
    ]
    for _, chunk_text in chunks:
        assert len(chunk_text) <= 25


def test_chunk_markdown_keeps_oversized_single_paragraph_whole():
    long_paragraph = "X" * 50
    text = f"## Section\n\n{long_paragraph}\n"
    chunks = ingest_mod.chunk_markdown(text, max_chunk_chars=25)
    assert len(chunks) == 1
    assert chunks[0] == ("Section", long_paragraph)
    assert len(chunks[0][1]) == 50  # kept whole, not truncated/dropped despite exceeding the limit


# ================================================================================================
# extract_ids()
# ================================================================================================


@pytest.mark.parametrize(
    "heading,expected_cwe,expected_technique",
    [
        ("CWE-89 / CAPEC-66 — Definitions", ("CWE-89",), ()),
        (
            "CWE-22 (Path Traversal) — Definition and CAPEC-126",
            ("CWE-22",),
            (),
        ),
        ("T1190 — Exploit Public-Facing Application", (), ("T1190",)),
        ("T1059.004 — Unix Shell", (), ("T1059.004",)),
        ("Mapping Table", (), ()),
        ("CWE-78 and CAPEC-88 plus T1059 together", ("CWE-78",), ("T1059",)),
    ],
)
def test_extract_ids(heading, expected_cwe, expected_technique):
    cwe_ids, technique_ids = ingest_mod.extract_ids(heading)
    assert cwe_ids == expected_cwe
    assert technique_ids == expected_technique


def test_extract_ids_deduplicates_repeated_ids():
    cwe_ids, _ = ingest_mod.extract_ids("CWE-89 ... CWE-89 again")
    assert cwe_ids == ("CWE-89",)


# ================================================================================================
# point_id_for() / compute_file_hash()
# ================================================================================================


def test_point_id_for_is_deterministic_and_a_valid_uuid():
    id1 = ingest_mod.point_id_for("a.md", 0)
    id2 = ingest_mod.point_id_for("a.md", 0)
    assert id1 == id2
    assert uuid_mod.UUID(id1)  # does not raise -- well-formed UUID string


def test_point_id_for_differs_by_chunk_index_and_source_file():
    base = ingest_mod.point_id_for("a.md", 0)
    assert ingest_mod.point_id_for("a.md", 1) != base
    assert ingest_mod.point_id_for("b.md", 0) != base


def test_compute_file_hash_deterministic_and_content_sensitive(tmp_path):
    f1 = tmp_path / "a.md"
    f1.write_text("hello world")
    f2 = tmp_path / "b.md"
    f2.write_text("hello world")
    f3 = tmp_path / "c.md"
    f3.write_text("different content entirely")

    h1 = ingest_mod.compute_file_hash(f1)
    h2 = ingest_mod.compute_file_hash(f2)
    h3 = ingest_mod.compute_file_hash(f3)

    assert h1 == h2, "identical content must hash identically"
    assert h1 != h3, "different content must hash differently"
    assert len(h1) == 64 and all(c in "0123456789abcdef" for c in h1), "expected a sha256 hex digest"


# ================================================================================================
# Real corpus (rag/corpus/*.md) -- pure parsing, no network
# ================================================================================================


def test_real_corpus_files_present():
    present = {p.name for p in ingest_mod.CORPUS_DIR.glob("*.md")}
    assert EXPECTED_CORPUS_FILES <= present


def test_load_corpus_chunks_on_real_corpus():
    chunks_by_file = ingest_mod.load_corpus_chunks()
    assert EXPECTED_CORPUS_FILES <= set(chunks_by_file)

    for fname, chunks in chunks_by_file.items():
        assert len(chunks) > 0, f"{fname} produced no chunks at all"
        for c in chunks:
            assert c.text.strip(), f"{fname} chunk {c.chunk_index} has empty text"
            assert c.source_file == fname

        # Every chunk that came from a real "## " heading should carry at least one CWE or
        # ATT&CK id (via its own heading or this file's FILE_DEFAULT_CWE fallback). The one
        # leading chunk per file (heading == "", the H1 title + intro blurb) is deliberately
        # exempt -- it isn't "about" any single CWE/technique, and for the two cross-cutting
        # files (attack-techniques.md, owasp-top10-excerpt.md) there is no file-level default to
        # fall back to for it.
        untagged = [c for c in chunks if c.heading and not c.cwe_ids and not c.attack_technique_ids]
        assert not untagged, f"{fname} has heading-bearing chunks with no CWE/ATT&CK tag: " + str(
            [c.chunk_index for c in untagged]
        )


def test_real_corpus_single_topic_files_tag_every_chunk_including_leading():
    """The four single-CWE files have a FILE_DEFAULT_CWE fallback, so even their leading
    (heading=="") chunk should end up tagged -- unlike the two cross-cutting files."""
    chunks_by_file = ingest_mod.load_corpus_chunks()
    for fname, default_cwe in ingest_mod.FILE_DEFAULT_CWE.items():
        for c in chunks_by_file[fname]:
            assert c.cwe_ids, f"{fname} chunk {c.chunk_index} (heading={c.heading!r}) is untagged"


def test_real_corpus_heading_extracts_expected_technique_ids():
    chunks_by_file = ingest_mod.load_corpus_chunks()
    attack_chunks = chunks_by_file["attack-techniques.md"]
    matching = [c for c in attack_chunks if c.heading.startswith("T1059 ")]
    assert matching, "expected a 'T1059 ...' section heading in attack-techniques.md"
    assert "T1059" in matching[0].attack_technique_ids
    assert "T1059.004" in matching[0].attack_technique_ids


def test_real_corpus_heading_extracts_expected_cwe_ids():
    chunks_by_file = ingest_mod.load_corpus_chunks()
    upload_chunks = chunks_by_file["cwe-22-434-traversal-upload.md"]
    assert any(c.cwe_ids == ("CWE-22",) for c in upload_chunks), "expected a chunk tagged exactly CWE-22"
    assert any(c.cwe_ids == ("CWE-434",) for c in upload_chunks), "expected a chunk tagged exactly CWE-434"


def test_real_corpus_content_hash_is_stable_across_calls():
    hash1 = ingest_mod.compute_file_hash(ingest_mod.CORPUS_DIR / "cwe-89-sqli.md")
    hash2 = ingest_mod.compute_file_hash(ingest_mod.CORPUS_DIR / "cwe-89-sqli.md")
    assert hash1 == hash2
    assert len(hash1) == 64


# ================================================================================================
# vuln_class -> CWE mapping, cross-checked against the frozen evidence report schema
# ================================================================================================


def test_vuln_class_to_cwe_matches_evidence_report_schema():
    schema = json.loads(EVIDENCE_SCHEMA_PATH.read_text())
    vuln_class_def = schema["$defs"]["VulnClass"]
    schema_enum_values = set(vuln_class_def["enum"])
    schema_cwe_ids = set(re.findall(r"CWE-\d+", vuln_class_def["description"]))

    mapping = retrieve_mod.VULN_CLASS_TO_CWE

    # The real, RAG-grounded pipeline covers exactly the four classes the schema
    # documents a CWE for. The remaining enum members are demo-only
    # (orchestrator/demo_report.py) and are intentionally NOT RAG-grounded, so
    # they appear in the enum without a VULN_CLASS_TO_CWE entry.
    real_cwe_classes = {"sqli", "xss", "rce", "upload_traversal"}
    assert set(mapping.keys()) == real_cwe_classes, (
        "rag.retrieve.VULN_CLASS_TO_CWE's keys must be exactly the four real, "
        "RAG-grounded vuln classes"
    )
    assert set(mapping.keys()) <= schema_enum_values, (
        "every rag.retrieve.VULN_CLASS_TO_CWE key must be a valid "
        "api/evidence_report.schema.json VulnClass enum member"
    )
    mapped_cwe_ids = {cwe for ids in mapping.values() for cwe in ids}
    assert mapped_cwe_ids == schema_cwe_ids, (
        "rag.retrieve.VULN_CLASS_TO_CWE's CWE ids must match exactly what "
        "api/evidence_report.schema.json's VulnClass description documents"
    )


def test_vuln_class_to_cwe_exact_values():
    assert retrieve_mod.VULN_CLASS_TO_CWE == {
        "sqli": ("CWE-89",),
        "xss": ("CWE-79",),
        "rce": ("CWE-78",),
        "upload_traversal": ("CWE-22", "CWE-434"),
    }


# ================================================================================================
# to_observation_payload() / _build_filter()
# ================================================================================================


def _fake_chunk(text="x" * 20, **overrides):
    defaults = dict(
        text=text,
        source_file="cwe-89-sqli.md",
        content_hash="a" * 64,
        score=0.87,
        chunk_index=0,
        heading="Exploitation Patterns",
        cwe_ids=("CWE-89",),
        attack_technique_ids=(),
    )
    defaults.update(overrides)
    return retrieve_mod.RetrievedChunk(**defaults)


def test_to_observation_payload_shape():
    chunks = [_fake_chunk(), _fake_chunk(source_file="cwe-79-xss.md", cwe_ids=("CWE-79",))]
    payload = retrieve_mod.to_observation_payload(chunks, max_chars=8000)
    assert payload["observation_type"] == "rag_retrieved_chunks"
    assert payload["truncated"] is False
    assert len(payload["chunks"]) == 2
    assert payload["chunks"][0]["source_file"] == "cwe-89-sqli.md"
    assert payload["chunks"][0]["cwe_ids"] == ["CWE-89"]


def test_to_observation_payload_truncates_long_chunks():
    long_text = "y" * 100
    chunks = [_fake_chunk(text=long_text)]
    payload = retrieve_mod.to_observation_payload(chunks, max_chars=10)
    assert payload["truncated"] is True
    assert payload["total_chars_before_truncation"] == 100
    assert payload["chunks"][0]["text"] == long_text[:10]
    assert len(payload["chunks"][0]["text"]) == 10


def test_build_filter_none_for_no_vuln_class():
    assert retrieve_mod._build_filter(None) is None


def test_build_filter_rejects_unknown_vuln_class():
    with pytest.raises(ValueError):
        retrieve_mod._build_filter("not_a_real_vuln_class")


def test_build_filter_builds_a_real_qdrant_filter_for_known_class():
    from qdrant_client import models as qmodels

    f = retrieve_mod._build_filter("upload_traversal")
    assert isinstance(f, qmodels.Filter)
    assert len(f.must) == 1
    condition = f.must[0]
    assert condition.key == "cwe_ids"
    assert set(condition.match.any) == {"CWE-22", "CWE-434"}


# ================================================================================================
# guardrails.prompt_injection integration point (lazy/optional import -- see rag/retrieve.py's
# module docstring reconciliation note)
# ================================================================================================


def test_guardrails_prompt_injection_reconciliation_status():
    """Documents the live status of the guardrails.prompt_injection integration point.

    If this module does not exist yet (the state at the time this suite was written -- confirmed
    both by a direct filesystem search and by this very check), retrieve_as_safe_observation()
    must fail loudly (PromptInjectionGuardMissing), never silently return unwrapped content. If
    the module has since landed, this test intentionally skips rather than asserting behavior
    against a signature this code only guessed at -- see rag/retrieve.py's docstring.
    """
    try:
        spec = importlib.util.find_spec("guardrails.prompt_injection")
    except (ImportError, ModuleNotFoundError):
        spec = None

    if spec is not None:
        pytest.skip(
            "guardrails.prompt_injection now exists in this repo -- "
            "rag.retrieve.retrieve_as_safe_observation's call to wrap_observation() was written "
            "as a guess before that module existed and needs reconciling against its real, "
            "now-landed signature (see rag/retrieve.py's module docstring)."
        )

    with pytest.raises(retrieve_mod.PromptInjectionGuardMissing):
        retrieve_mod.retrieve_as_safe_observation("sql injection detection signatures")


def test_retrieve_as_safe_observation_uses_real_wrapper_when_present(monkeypatch):
    """Proves the adapter wiring itself (optional import + call-through + argument shape) is
    correct, independent of whether the real guardrails.prompt_injection module exists yet in
    this environment -- via a stub module injected into sys.modules."""
    calls = {}

    def fake_wrap_observation(content, observation_type, max_observation_chars=8000):
        calls["content"] = content
        calls["observation_type"] = observation_type
        calls["max_observation_chars"] = max_observation_chars
        return f"<<<OBS_FAKE>>>{observation_type}<<<END_OBS_FAKE>>>"

    fake_submodule = types.ModuleType("guardrails.prompt_injection")
    fake_submodule.wrap_observation = fake_wrap_observation
    fake_package = types.ModuleType("guardrails")
    fake_package.prompt_injection = fake_submodule

    monkeypatch.setitem(sys.modules, "guardrails", fake_package)
    monkeypatch.setitem(sys.modules, "guardrails.prompt_injection", fake_submodule)
    monkeypatch.setattr(retrieve_mod, "retrieve", lambda *a, **k: [_fake_chunk()])

    result = retrieve_mod.retrieve_as_safe_observation("sql injection", top_k=1, vuln_class="sqli")

    assert result == "<<<OBS_FAKE>>>rag_retrieved_chunks<<<END_OBS_FAKE>>>"
    # Regression guard for the argument-order bug found and fixed on 2026-10-31: the actual
    # untrusted payload (every retrieved chunk's text) must be the wrapped `content`, and
    # `observation_type` must be the plain label string -- not swapped.
    assert calls["observation_type"] == "rag_retrieved_chunks"
    assert isinstance(calls["content"], str)
    parsed_content = json.loads(calls["content"])
    assert parsed_content["chunks"][0]["source_file"] == "cwe-89-sqli.md"
    assert calls["max_observation_chars"] == 8000


# ================================================================================================
# Misc sanity: the deliverable matches what the brief asked for
# ================================================================================================


def test_requirements_txt_lists_expected_dependencies():
    text = (REPO_ROOT / "rag" / "requirements.txt").read_text()
    assert "qdrant-client" in text
    assert "requests" in text or "ollama" in text


def test_embed_prefixes_are_distinct_and_nonempty():
    assert ingest_mod.EMBED_DOCUMENT_PREFIX
    assert retrieve_mod.EMBED_QUERY_PREFIX
    assert ingest_mod.EMBED_DOCUMENT_PREFIX != retrieve_mod.EMBED_QUERY_PREFIX


# ================================================================================================
# Live/integration tests -- real Ollama embeddings, real Qdrant. Skip gracefully, with a clear
# reason, when a dependency isn't reachable/ready; never fail the suite for that reason alone.
# ================================================================================================


def _ollama_tags(ollama_url: str = ingest_mod.DEFAULT_OLLAMA_URL) -> list[str] | None:
    try:
        resp = requests.get(f"{ollama_url}/api/tags", timeout=3)
        resp.raise_for_status()
    except requests.exceptions.RequestException:
        return None
    try:
        return [m.get("name", "") for m in resp.json().get("models", [])]
    except (ValueError, AttributeError, TypeError):
        return None


def _ollama_embed_model_ready(model: str = ingest_mod.DEFAULT_EMBED_MODEL) -> tuple[bool, str]:
    tags = _ollama_tags()
    if tags is None:
        return False, f"Ollama not reachable at {ingest_mod.DEFAULT_OLLAMA_URL}"
    base_names = {t.split(":")[0] for t in tags}
    if model not in base_names:
        return False, f"Ollama reachable but {model!r} is not pulled (models present: {tags!r})"
    return True, ""


def _qdrant_ready(
    host: str = ingest_mod.DEFAULT_QDRANT_HOST, port: int = ingest_mod.DEFAULT_QDRANT_PORT
) -> tuple[bool, str]:
    try:
        resp = requests.get(f"http://{host}:{port}/collections", timeout=3)
        resp.raise_for_status()
    except requests.exceptions.RequestException as exc:
        return False, f"Qdrant not reachable at {host}:{port} ({exc.__class__.__name__})"
    return True, ""


def test_live_embed_text_against_real_ollama():
    ready, reason = _ollama_embed_model_ready()
    if not ready:
        pytest.skip(reason)

    vector = ingest_mod.embed_text("search_document: sql injection UNION SELECT detection test")
    assert isinstance(vector, list)
    assert len(vector) > 0
    assert all(isinstance(x, float) for x in vector)


def test_live_ingest_and_retrieve_round_trip():
    ollama_ready, ollama_reason = _ollama_embed_model_ready()
    qdrant_ready, qdrant_reason = _qdrant_ready()
    if not (ollama_ready and qdrant_ready):
        pytest.skip(" ; ".join(r for r in (ollama_reason, qdrant_reason) if r))

    from qdrant_client import QdrantClient

    test_collection = "sentinelgate_rag_corpus_pytest_tmp"
    client = QdrantClient(host=ingest_mod.DEFAULT_QDRANT_HOST, port=ingest_mod.DEFAULT_QDRANT_PORT)
    try:
        summary1 = ingest_mod.ingest_all(collection_name=test_collection)
        assert summary1["chunks"] > 0
        assert summary1["points_upserted"] == summary1["chunks"]
        count_after_first = client.count(collection_name=test_collection, exact=True).count
        assert count_after_first == summary1["chunks"]

        # Re-run: must be idempotent -- same point count, no duplicates.
        summary2 = ingest_mod.ingest_all(collection_name=test_collection)
        count_after_second = client.count(collection_name=test_collection, exact=True).count
        assert count_after_second == count_after_first
        assert summary2["points_upserted"] == summary1["points_upserted"]

        results = retrieve_mod.retrieve(
            "SQL injection UNION based exploitation technique",
            top_k=3,
            vuln_class="sqli",
            collection_name=test_collection,
        )
        assert len(results) > 0
        for r in results:
            assert "CWE-89" in r.cwe_ids
            assert r.source_file
            assert len(r.content_hash) == 64

        filtered_results = retrieve_mod.retrieve(
            "file upload web shell",
            top_k=5,
            vuln_class="upload_traversal",
            collection_name=test_collection,
        )
        for r in filtered_results:
            assert set(r.cwe_ids) & {"CWE-22", "CWE-434"}
    finally:
        try:
            client.delete_collection(test_collection)
        except Exception:
            pass
