"""verifier/flow_log.py -- parse the mitmproxy flow-log JSONL and prove (or disprove) coverage.

Ground truth this module implements, read in full before writing any of this, not assumed:
  - telemetry/mitmproxy/FLOW_LOG_FORMAT.md       (the exact flow-record field names/shapes,
                                                   the "error overrides policy_decision.allowed"
                                                   delivery rule, the coverage_ref convention)
  - telemetry/mitmproxy/addons/policy_core.py    (``coverage_ref_for()`` -- imported directly
                                                   from here, not reimplemented, so this
                                                   module's ``coverage_ref`` values and that
                                                   doc/addon's own convention cannot drift
                                                   apart; confirmed importable with zero
                                                   mitmproxy dependency, stdlib only)
  - agents/payloads/__init__.py                  (``get_payloads_for_target`` -- the expected
                                                   per-(vuln_class, target) baseline set)
  - agents/base.py                               (``X-SentinelGate-Payload-Id``/``-Vuln-Class``
                                                   control headers; ``generate_canary()``'s
                                                   default ``"sgcanary-"`` + 16 hex chars format,
                                                   used only for the best-effort canary
                                                   extraction below)

No mitmproxy/Docker import anywhere in this module -- it only ever reads already-written
JSONL text (real, on disk, or synthetic text built in a test) and plain Python values.

CANARY-PROVENANCE GAP THIS MODULE WORKS AROUND (read before trusting ``extract_canary``):
``agents.base.ExploitAgent.run()``'s phase-1 loop calls ``generate_canary()`` fresh for every
baseline payload template it sends (see its own module docstring and ``run()``'s
``for template in applicable: ... canary = generate_canary()`` loop) but the resulting
``AgentRunResult`` -- specifically its ``http_calls: list[HttpCallRecord]`` field -- does NOT
carry that per-attempt canary value forward at all (``HttpCallRecord`` has no ``canary``
field; confirmed by reading ``agents/base.py`` in full, not guessed). So a Verifier running as
a separate, later process genuinely cannot ask ``AgentRunResult`` "what canary did payload X
use?" -- that information only ever existed inside ``ExploitAgent.run()``'s own local stack
frame. This module's answer is to independently RECONSTRUCT the canary from the one place it
is guaranteed to still exist: the actual bytes mitmproxy recorded crossing the wire (the
``url``/``request_headers``/the referenced request-body file) -- which is, if anything, a
*more* Sec0-aligned source than trusting a value threaded back through the agent process
would have been. ``extract_canary()`` is a best-effort regex search for
``generate_canary()``'s own default format (``sgcanary-<16 lowercase hex>``); a caller that
already independently knows the real per-payload canary (e.g. a future orchestrator
enhancement, or a test) should prefer supplying it directly instead (see
``verifier.verify.verify_finding``'s ``canaries_by_payload_id`` override) -- this function is
the fallback, not the only path.

What has been verified, and how: every function below is pure (no file I/O except
``load_flow_log``/``read_body_text``, both of which only ever read, never write, and both
degrade to an empty/``None`` result rather than raising on a missing/malformed file) and is
exercised in ``verifier/tests/test_flow_log.py`` against hand-constructed JSONL fixtures that
match this doc's documented shape field-for-field -- no real mitmproxy container was
available to generate a live flow log in this environment.
"""
from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional, Union

from telemetry.mitmproxy.addons.policy_core import coverage_ref_for

logger = logging.getLogger("sentinelgate.verifier.flow_log")

#: agents/payloads/_shared.py's generate_canary(): f"{prefix}-{secrets.token_hex(8)}" with the
#: default prefix "sgcanary" -- 8 bytes of hex is exactly 16 lowercase hex characters. This is
#: the format every agents/base.py phase-1 (baseline/coverage) detonation actually uses; a
#: model-chosen custom prefix during the LLM-driven ad-hoc phase 2 (plant_canary tool,
#: agents/base.py's `_tool_plant_canary`) is NOT guaranteed to match this pattern -- out of
#: scope here, since coverage/baseline evidence (this module's and verify.py's focus) only
#: ever concerns phase-1 detonations.
DEFAULT_CANARY_PATTERN: re.Pattern[str] = re.compile(r"sgcanary-[0-9a-f]{16}")

FlowRecord = Mapping[str, Any]


# ---------------------------------------------------------------------------
# Loading + filtering
# ---------------------------------------------------------------------------


def load_flow_log(path: Union[str, Path]) -> list[dict[str, Any]]:
    """Read one ``<scan_id>.jsonl`` file into a list of parsed records, in file order.

    Tolerant, not fail-closed, on a per-LINE basis: a malformed JSON line is logged and
    skipped, never raised -- one corrupted line (e.g. a partial write mid-crash) must not take
    down the whole coverage check for every other, well-formed line in the same file. A
    missing FILE is a caller error (``FileNotFoundError`` propagates) -- unlike one bad line,
    "the whole file doesn't exist" is not something this function can safely paper over by
    returning an empty list, since that would be silently indistinguishable from "a real scan
    whose target happened to make zero requests."
    """
    text = Path(path).read_text(encoding="utf-8")
    records: list[dict[str, Any]] = []
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            logger.warning("flow log %s: skipping malformed JSON on line %d", path, lineno)
    return records


def filter_records(
    records: Iterable[FlowRecord],
    *,
    scan_id: Optional[str] = None,
    vuln_class: Optional[str] = None,
    payload_id: Optional[str] = None,
    agent_id: Optional[str] = None,
) -> list[FlowRecord]:
    """Filter flow records by any combination of the four
    ``X-SentinelGate-*`` control-header-derived fields (telemetry/mitmproxy/FLOW_LOG_FORMAT.md's
    ``scan_id``/``vuln_class``/``payload_id``/``agent_id``). ``None`` (the default) means "don't
    filter on this field" -- calling with no keyword arguments at all returns every record
    unchanged (as a new list, never mutating ``records``).
    """
    result = list(records)
    if scan_id is not None:
        result = [r for r in result if r.get("scan_id") == scan_id]
    if vuln_class is not None:
        result = [r for r in result if r.get("vuln_class") == vuln_class]
    if payload_id is not None:
        result = [r for r in result if r.get("payload_id") == payload_id]
    if agent_id is not None:
        result = [r for r in result if r.get("agent_id") == agent_id]
    return result


# ---------------------------------------------------------------------------
# Delivery / coverage
# ---------------------------------------------------------------------------


def is_delivered(record: FlowRecord) -> bool:
    """Was this one flow record actually delivered to the real target?

    Implements telemetry/mitmproxy/FLOW_LOG_FORMAT.md's documented rule exactly: "A consumer
    MUST treat a non-null ``error`` together with a null ``status_code`` as 'never delivered',
    overriding ``policy_decision.allowed`` if the two disagree" (the DNS-rebinding backstop-kill
    edge case, where ``policy_decision`` still reflects ``request()``'s now-superseded
    ``allowed: true``). Every other case -- a normal allow, a normal ``request()``-stage deny
    (which still gets a synthesized ``status_code`` for its "clean 403 body", per that same
    doc, but has ``policy_decision.allowed=False``) -- is decided by ``policy_decision.allowed``
    directly, which already agrees with ``error``/``status_code`` in those cases.
    """
    error = record.get("error")
    status_code = record.get("status_code")
    if error is not None and status_code is None:
        return False
    policy_decision = record.get("policy_decision") or {}
    return bool(policy_decision.get("allowed", False))


@dataclass(frozen=True)
class CoverageResult:
    """guardrails/POLICY.md Sec0/Sec2.5's coverage-proof mechanism: was this vuln class's full
    baseline payload set actually SENT (delivered) for this scan, against this target?
    Independent of whether any of them fired -- this is "did the agent even look," not
    "did it find anything." Feed ``.proven`` into
    ``guardrails.outcome.evaluate_finding(coverage_proven=...)``.
    """

    vuln_class: str
    target_id: str
    expected_payload_ids: frozenset[str]
    sent_payload_ids: frozenset[str]
    missing_payload_ids: frozenset[str]
    proven: bool
    coverage_ref: str


def check_coverage(
    records: Iterable[FlowRecord],
    vuln_class: str,
    target_id: str,
    *,
    scan_id_bucket: str,
    scan_id: Optional[str] = None,
) -> CoverageResult:
    """guardrails/POLICY.md Sec0/Sec2.5's coverage-proof mechanism, computed from independent
    telemetry alone: is the set of ``payload_id`` values actually *delivered* (``is_delivered``)
    for ``vuln_class`` a superset of ``agents.payloads.get_payloads_for_target(vuln_class,
    target_id)``'s own template names?

    ``records`` need not be pre-filtered to one scan -- pass ``scan_id`` to additionally scope
    this check to one scan's records if ``records`` might span more than one (e.g. a caller
    reading the ``_unscoped.jsonl`` fallback bucket, or a test with a mixed fixture); the normal
    case (one already-scan-scoped ``<scan_id>.jsonl`` file) does not need this, since every
    record in that file already shares the same ``scan_id``.

    A payload the policy layer itself blocked (``policy_decision.allowed=False``) is correctly
    NOT counted as "sent" here -- it was never actually delivered to the target
    (FLOW_LOG_FORMAT.md's own "this component intentionally does not make that judgment call
    itself, it only records the fact so the Verifier can" -- this function is that judgment
    call).
    """
    from agents.payloads import get_payloads_for_target

    expected = frozenset(t.name for t in get_payloads_for_target(vuln_class, target_id))

    scoped = filter_records(records, scan_id=scan_id, vuln_class=vuln_class)
    sent = frozenset(
        r["payload_id"] for r in scoped if r.get("payload_id") and is_delivered(r)
    )
    missing = expected - sent

    return CoverageResult(
        vuln_class=vuln_class,
        target_id=target_id,
        expected_payload_ids=expected,
        sent_payload_ids=sent,
        missing_payload_ids=missing,
        proven=bool(expected) and not missing,
        coverage_ref=coverage_ref_for(scan_id_bucket, vuln_class),
    )


# ---------------------------------------------------------------------------
# Body-ref resolution (shared by extract_canary and verifier.canary.http_response_observation)
# ---------------------------------------------------------------------------


def _safe_resolve_under_root(root: Path, ref: str) -> Optional[Path]:
    """Resolve ``ref`` (a relative path, e.g. ``"bodies/<flow_id>-resp.bin"``) against
    ``root`` (the directory containing ``<scan_id>.jsonl``), refusing to return a path that
    escapes ``root`` via ``../`` traversal. ``flow_id`` is mitmproxy's own UUID (low risk in
    practice), but every other path-from-a-record read in this project re-checks this
    defensively (see ``telemetry/mitmproxy/addons/policy_core.py``'s own
    ``is_dvwa_state_changing_path``/``is_dvwa_setup_path`` percent-decode-then-normalize
    pattern) and this module matches that posture rather than trusting the ref string blindly.
    """
    try:
        root_resolved = root.resolve()
        candidate = (root_resolved / ref).resolve()
    except (OSError, ValueError):
        return None
    try:
        candidate.relative_to(root_resolved)
    except ValueError:
        return None
    return candidate


def read_body_text(
    flows_root: Optional[Union[str, Path]],
    ref: Optional[str],
    *,
    max_bytes: int = 65536,
) -> Optional[str]:
    """Read a ``request_body_ref``/``response_body_ref`` value back as text, relative to
    ``flows_root`` (the directory containing ``<scan_id>.jsonl`` -- the root of the
    ``sentinelgate-mitmproxy-flows`` volume). Returns ``None`` -- never raises -- whenever:
    ``flows_root`` is not given, ``ref`` is ``None`` (per FLOW_LOG_FORMAT.md, a null ref means
    the body was genuinely empty, which callers should treat as ``""``, NOT as "unreadable" --
    see ``verifier/canary.py``'s ``http_response_observation`` for exactly that distinction),
    the resolved path escapes ``flows_root``, or the file cannot be read for any reason (missing,
    permission error, not a regular file). Capped at ``max_bytes`` (matching
    ``SENTINELGATE_FLOW_BODY_MAX_BYTES``'s own default of 65536 -- this function does not
    additionally need to know whether the *addon* already truncated the file; it caps its own
    read independently either way).
    """
    if flows_root is None or not ref:
        return None
    path = _safe_resolve_under_root(Path(flows_root), ref)
    if path is None or not path.is_file():
        return None
    try:
        data = path.read_bytes()
    except OSError:
        return None
    return data[:max_bytes].decode("utf-8", errors="replace")


# ---------------------------------------------------------------------------
# Best-effort canary recovery (see module docstring's "CANARY-PROVENANCE GAP" note)
# ---------------------------------------------------------------------------


def extract_canary(
    record: Optional[FlowRecord],
    *,
    flows_root: Optional[Union[str, Path]] = None,
    pattern: re.Pattern[str] = DEFAULT_CANARY_PATTERN,
) -> Optional[str]:
    """Best-effort recovery of the per-detonation canary a baseline payload actually used, by
    regex-searching the one record that MUST contain it somewhere (the canary design's own
    stated goal, per agents/payloads/_shared.py: "safe to embed, without any additional
    escaping" into a URL/body at all) -- the request ``url`` first (covers every
    query-param-based template), then ``request_headers`` values, then -- only if
    ``flows_root`` is given -- the referenced request-body file (covers JSON-body/form/
    multipart templates, whose canary never appears in the URL at all). Returns ``None`` (never
    raises) if ``record`` is ``None`` or no match is found anywhere searched.
    """
    if not record:
        return None

    haystacks: list[str] = [str(record.get("url") or "")]
    headers = record.get("request_headers") or {}
    haystacks.extend(str(v) for v in headers.values())

    if flows_root is not None:
        body_text = read_body_text(flows_root, record.get("request_body_ref"))
        if body_text:
            haystacks.append(body_text)

    for haystack in haystacks:
        match = pattern.search(haystack)
        if match:
            return match.group(0)
    return None
