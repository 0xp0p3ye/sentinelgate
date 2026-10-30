"""verifier/verify.py -- the orchestration point: telemetry in, one schema-valid Finding out.

Given one vuln_class's ``agents.base.AgentRunResult`` plus access to the scan's flow log
(already loaded/filtered by the caller -- see ``verifier.flow_log``), optional filesystem
roots, optional DOM-check results (``verifier.playwright_check``), and the guardrail
confidence bounds, :func:`verify_finding` runs every one of that vuln class's curated
``agents.payloads`` templates' ``success_criteria.evaluate()`` against REAL, independently
collected telemetry, determines coverage, calls ``guardrails.outcome.evaluate_finding`` for
the authoritative verdict/review_status, and assembles one ``Finding`` dict matching
``api/evidence_report.schema.json``'s ``$defs/Finding`` exactly (``additionalProperties:
false`` -- only the fields that schema declares ever appear).

Sec0, concretely, in this module: ``AgentRunResult.agent_self_report`` /
``AgentRunResult.summary`` are NEVER read for ``Finding.verdict``/``confidence``/
``summary`` -- see ``_build_summary``. The only ``AgentRunResult`` fields this module reads
at all are ``vuln_class``, ``target_id``, ``scan_id``, and ``agent_type`` (plain identity/
routing facts, not an opinion about exploitability) plus -- as a last-resort, documented
fallback, never a primary signal -- ``inconclusive_reason`` (see "AGENT-FAILURE PRECEDENCE"
below, which explains exactly why and when that one field is allowed to matter).

CONFIDENCE-SCORING RATIONALE (this module's own calibrated design -- not specified elsewhere
in this project; guardrails/POLICY.md Sec6.1's R1-R9 branching is only as meaningful as the
number fed into it):

  * **Confirmed-exploitable** (:func:`score_confirmed_confidence`): starts from a floor
    (``BASE_CONFIRMED_CONFIDENCE``) that already assumes a real ``success_criteria.evaluate()``
    fired, then adds a weight per *distinct* ``TelemetryEvidenceType`` that INDEPENDENTLY
    fired (not merely "had non-``None`` data available" -- see :func:`_fired_channels`'s own
    docstring for a real scoring bug this distinction fixes) across every
    independently-confirming template (``EVIDENCE_TYPE_WEIGHT`` -- a planted canary actually
    exfiltrated, an out-of-band callback actually received, a DOM script actually executed, or
    a file actually written are weighted roughly 2x a bare ``http_response`` pattern match,
    since the latter is the most coincidence-prone signal type in this library -- e.g. a
    boolean-blind content oracle), plus a diminishing bonus per additional,
    independently-confirming template (more agreement, from genuinely different techniques,
    raises confidence further, capped so a handful of weak templates cannot alone manufacture
    a very high score). This reliably spans both sides of the default 0.7 threshold -- exact
    single-template, single-run scores (verified directly against
    :func:`score_confirmed_confidence`, not hand-computed):

    ===========================================  =======  ======
    Single-template case                          Score    Rule
    ===========================================  =======  ======
    bare ``http_response`` pattern match alone     0.55     R2
    DOM-execution proof alone, no http corrob.      0.65     R2
    ``canary_in_http_response`` (http + exfil.)     0.77     R1
    ``filesystem_write_contains_canary`` + exfil.   0.87     R1
    ===========================================  =======  ======

    rising further with independent corroboration (a second channel or a second,
    independently-confirming template). Calibration call, stated plainly: a single-channel,
    single-template DOM-execution proof lands in the reviewable band, not auto-block, even
    though ``agents/payloads/xss.py``'s own docstring calls that proof "unambiguous" -- this
    module still requires either a second, independent channel or a second, independent
    template before treating ANY single signal as fully certain; R2 still blocks the build
    immediately either way, it is merely also flagged for a human to confirm.
  * **Not-exploitable** (:func:`score_not_exploitable_confidence`): NOT a constant. It is the
    fraction of applicable templates for which at least one of that template's OWN declared
    evidence types was actually *observed* (``checked``, per ``verifier.canary.ChannelResult``
    -- present data, whether positive or negative), excluding any response whose status code
    suggests the request never reached the vulnerable code path at all (see
    ``WEAK_SIGNAL_STATUS_CODES`` below), scaled into ``[0, 0.95]``. A clean result backed by
    real, checked evidence on every template scores near 0.95 (R4 auto-pass for a static
    agent); a clean result where most of the relevant evidence channels were never actually
    collected (e.g. every XSS template needed a DOM check that never ran) scores low enough to
    fall into the reviewable band (R6) or below the review floor entirely (R7) -- "we didn't
    find anything" and "we didn't really look" are scored differently on purpose. This is
    further halved when this vuln class's own baseline/environment sanity check (if it has
    one -- see ``BASELINE_CONTROL_TECHNIQUE``) did not itself pass, per
    ``agents/payloads/rce.py``'s own module docstring: a failed injection template is
    ambiguous between "not vulnerable" and "the baseline itself is broken" unless that
    control is known to have passed. A third case, found during an advisor review pass after
    the DOM-evidence rule above was added, is scored neither as checked NOR ignored: a
    template :func:`is_dom_rule_excluded` by that rule (``confirmed=True`` via an untrusted
    fallback channel, with no real DOM corroboration) showed REAL, if untrustworthy, positive
    signal -- treating it as an ordinary checked-negative would silently convert the
    false-BLOCK that rule prevents into a false-PASS instead. Such a template is dropped from
    the "meaningfully checked" count entirely, AND :func:`verify_finding` separately caps the
    overall confidence just below ``confidence_threshold`` whenever one is present, so this
    specific scenario can only ever land in R6 (reviewable), never R4/R5, no matter how clean
    every other template in the same scan looks.
  * ``coverage_not_proven`` (R8) and a genuine agent/system failure (R9) are NOT scored by
    either function above -- their confidence is fixed at ``0.0`` (matching
    ``tests/unit/test_api_contract.py``'s own fixture convention for these rows): there is
    either no claim being made that confidence could qualify (R8/R9), or the finding is about
    to be overridden by ``guardrails.outcome.evaluate_finding`` regardless of what confidence
    says (R8's coverage gate runs before confidence is ever consulted).

CORRECTNESS NOTES FOUND WHILE DESIGNING THIS MODULE (each verified against the real file
listed, not assumed):

  * ``agents/payloads/rce.py``'s ``dvwa_rce_baseline_ping_control`` (``technique=
    "baseline_control"``) is explicitly "NOT a vulnerability finding" per its own docstring --
    it firing must never, by itself, produce ``confirmed_exploitable``. Excluded from
    confirmation-counting by its ``technique`` value (a real field on the real
    ``PayloadTemplate``, not a hardcoded template name), but still required for coverage, and
    used (via its own confirmed/not-confirmed status) to down-weight not-exploitable
    confidence for its sibling templates -- see ``score_not_exploitable_confidence``.
  * ``agents/payloads/sqli.py``'s ``dvwa_blind_boolean_false_control`` is built from
    ``http_response_pattern(body_must_not_contain=("exists in the database",))`` with no
    positive-match requirement at all -- it is satisfied by almost any response lacking that
    one string (a redirect, a 404, an unrelated error page), not only by a genuine
    FALSE-condition content-oracle result. Per that template's own notes ("a real
    boolean-blind confirmation compares BOTH responses for the SAME id, not just one"), this
    module never counts it as confirming evidence unless its sibling
    ``dvwa_blind_boolean_true_condition`` ALSO fired in the same run -- see
    ``PAIRED_TEMPLATE_REQUIRES_SIBLING``.
  * A delivered-and-answered HTTP request has not necessarily reached the vulnerable code path
    at all -- e.g. every DVWA request coming back as a 302 to a login page because no session
    was ever established (``agents/base.py`` never logs in anywhere). Scoring such a response
    as "checked" would let an entirely unauthenticated run score a false, confident
    ``not_exploitable``/PASS. ``WEAK_SIGNAL_STATUS_CODES`` excludes exactly this shape of
    response from counting as a meaningfully-checked channel in
    :func:`score_not_exploitable_confidence` (it does NOT change what
    ``success_criteria.evaluate()`` itself returns -- only this module's own confidence
    input). **Not verified against a live DVWA container in this environment** (no Docker
    stack running) -- flagged, not silently assumed fixed.
  * ``guardrails.outcome.evaluate_finding``'s real keyword is ``inconclusive_reason``
    (required, and validated against ``guardrails.outcome.SYSTEM_FAILURE_REASONS``, whenever
    ``verdict="inconclusive"``) -- this task brief's own summary of that function omitted it;
    read directly from ``guardrails/outcome.py`` before writing the call below, not guessed.
  * ``guardrails.outcome.aggregate_scan_verdict`` returns a plain ``tuple[str,
    Optional[str]]`` (``(gate_verdict, inconclusive_reason)``), not an ``AggregateResult``
    object -- this task brief's summary of that function's return type was also wrong; this
    module does not call ``aggregate_scan_verdict`` at all (that is a whole-scan,
    multi-finding aggregation the orchestrator performs, not this per-finding module's job),
    but ``FindingVerification`` exposes ``.automatic_outcome``/``.inconclusive_reason`` as
    exactly the per-finding inputs that function needs, for whoever does call it later.
  * **A real scoring bug this module's own test suite caught, not a hypothetical:**
    ``verifier.canary.http_response_observation`` always returns a populated (non-``None``)
    dict once ANY response was received, matched or not -- so a cheaper "is
    ``observation[et]`` non-``None``" check (this module's first draft) credited
    ``http_response`` on every confirmed finding regardless of whether its data played any
    actual role. Concretely: an XSS template confirmed purely via a real DOM-execution proof
    was ALSO getting ``http_response`` weight added for an unrelated, non-matching response
    body, inflating its score past the auto-block threshold for the wrong reason. Fixed by
    :func:`_fired_channels`: single-channel-sufficiency testing (re-running the REAL
    ``evaluate()`` with each channel in isolation) rather than reimplementing any matching
    logic. See that function's own docstring for why this is sound for every template in this
    library specifically (none require two channels jointly).
  * **A real false-BLOCK path this module's own test suite caught, not a hypothetical:**
    ``agents.payloads._shared.dom_variable_equals_canary(..., also_http_substring=...)``
    (3 of this library's 6 XSS templates) is satisfied by a real DOM execution proof OR by the
    raw HTTP response merely CONTAINING both a fixed substring (e.g. ``"<script>"``) and the
    canary -- which a sanitized/escaped reflection can satisfy too (DVWA's own pages always
    include unrelated ``<script>`` tags elsewhere on the page; the canary's
    ``[a-z0-9-]``-only alphabet survives HTML-entity-escaping unchanged, so it can appear
    verbatim in a harmlessly-rendered page). Trusting ``confirmed=True`` from that fallback
    alone, with no real DOM confirmation, is exactly the "raw-HTML substring search" false
    positive this task brief's own item 3 explicitly warns against -- fixed in
    :func:`counts_as_confirmation`: any template that declares ``dom_script_executed`` at all
    must show it among its ``fired_channels``, independent of whatever ``confirmed`` already
    says. **Not verified against a live DVWA container at its "impossible" security level in
    this environment** (no Docker stack running) -- the false-positive mechanism itself was
    verified directly against the real ``evaluate()`` function with a synthetic body in this
    module's test suite, not against a live, sanitized DVWA response.

AGENT-FAILURE PRECEDENCE (why ``AgentRunResult.inconclusive_reason``/``stopped_reason`` are
read at all, despite Sec0, and exactly when): ``agents.base.ExploitAgent.run()``'s phase-1
(baseline/coverage) send loop is unconditional and always runs BEFORE phase 2 (the optional,
LLM-driven adaptive loop) -- so a phase-2-only failure (``stopped_reason="llm_error"``, which
is this environment's own, confirmed, every-single-run reality: zero Ollama models are
pulled, and ``inconclusive_reason="internal_error"`` is set alongside it) must never downgrade
a fully-covered, already-collected phase-1 result to a system-failure INCONCLUSIVE -- AND,
separately, must never be trusted to EXPLAIN an incomplete phase-1 coverage gap either, since
it is present on every run in this environment regardless of whether phase 1 itself had any
problem at all. This module therefore evaluates independent telemetry FIRST, in this order,
and consults self-report only in the one remaining case, narrowly:

  1. Did any independently-confirming, non-baseline-control template fire (with DOM evidence
     present whenever a template declares it at all -- see ``counts_as_confirmation``)? ->
     ``confirmed_exploitable``, full stop -- regardless of agent status, regardless of
     coverage (a confirmed exploit always blocks; ``guardrails.outcome.evaluate_finding`` does
     not consult ``coverage_proven`` for this verdict at all).
  2. Else, is coverage NOT proven (independently, from the flow log)? Surface
     ``AgentRunResult.inconclusive_reason`` as the specific reason (R9) ONLY when
     ``AgentRunResult.stopped_reason == "budget_exhausted"`` -- the one self-reported failure
     mode that CAN genuinely originate mid-phase-1 (unlike ``llm_error``/``internal_error``,
     which per the paragraph above are always phase-2-only in this agent's own design, and are
     therefore never evidence about phase-1 coverage specifically). This is still an imperfect
     signal (``budget_exhausted`` can also occur purely within phase 2, after phase 1 already
     finished), but it is a far less misleading one than accepting every
     ``guardrails.outcome.SYSTEM_FAILURE_REASONS`` value unconditionally, which would make
     ``coverage_not_proven`` (R8) practically unreachable in this environment. In every other
     case, let ``evaluate_finding`` itself derive ``coverage_not_proven`` (R8) from
     ``coverage_proven=False`` -- this module does not trust self-report to decide THIS case at
     all; it only uses self-report, narrowly, to pick a better label for a conclusion telemetry
     already reached on its own.
  3. Else (coverage fully proven, nothing fired): a genuine, scored ``not_exploitable``
     candidate -- self-report is not consulted at all here.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence, Union
from urllib.parse import urlsplit

from agents.base import AgentRunResult
from agents.payloads import PayloadTemplate, get_payloads_for_target
from guardrails import outcome as O

from verifier import canary as canary_mod
from verifier import flow_log
from verifier.playwright_check import PlaywrightCheckResult

logger = logging.getLogger("sentinelgate.verifier.verify")

# ---------------------------------------------------------------------------
# Confidence-scoring constants -- see module docstring's "CONFIDENCE-SCORING RATIONALE".
# ---------------------------------------------------------------------------

#: agents/payloads/rce.py's dvwa_rce_baseline_ping_control -- the only template in this
#: library with this technique value. See module docstring.
BASELINE_CONTROL_TECHNIQUE = "baseline_control"

#: agents/payloads/sqli.py's documented boolean-blind pair -- see module docstring.
PAIRED_TEMPLATE_REQUIRES_SIBLING: dict[str, str] = {
    "dvwa_blind_boolean_false_control": "dvwa_blind_boolean_true_condition",
}

#: Response status codes that typically mean a request never reached the vulnerable code
#: path at all (auth redirect / not found / forbidden / method-not-allowed) rather than a
#: meaningfully-tested negative result -- see module docstring's "A delivered-and-answered
#: HTTP request has not necessarily reached the vulnerable code path" note. This heuristic
#: ONLY affects this module's own not-exploitable confidence scoring; it never changes what
#: a template's real success_criteria.evaluate() returns.
WEAK_SIGNAL_STATUS_CODES = frozenset({301, 302, 303, 307, 308, 401, 403, 404, 405})

EVIDENCE_TYPE_WEIGHT: dict[str, float] = {
    "canary_exfiltrated": 0.22,
    "out_of_band_callback": 0.22,
    "dom_script_executed": 0.20,
    "filesystem_write": 0.20,
    "http_response": 0.10,
}
BASE_CONFIRMED_CONFIDENCE = 0.45
INDEPENDENT_TEMPLATE_BONUS = 0.12
MAX_BONUS_TEMPLATES = 3
MAX_CONFIRMED_CONFIDENCE = 0.99
MAX_NOT_EXPLOITABLE_CONFIDENCE = 0.95
BASELINE_FAILURE_PENALTY = 0.5
#: How far below confidence_threshold an is_dom_rule_excluded template's presence forces the
#: overall not-exploitable confidence -- enough to guarantee the reviewable band (R6), never
#: R4/R5, regardless of the configured threshold's exact value.
DOM_RULE_EXCLUDED_SAFETY_MARGIN = 0.01


# ---------------------------------------------------------------------------
# Result shapes
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TemplateVerification:
    """What happened when one payload template's ``success_criteria.evaluate()`` was run
    against this template's actual, collected ``observation``.

    ``evidence_types_present`` and ``channels_checked`` look similar but answer two
    deliberately different questions, and must NOT be collapsed into one (see
    ``verifier.canary``'s module docstring's "DESIGN NOTE"):

    ``evidence_types_present``:
        Which of this template's declared ``evidence_types`` INDEPENDENTLY fired, per
        :func:`_fired_channels`'s single-channel-sufficiency testing (plus a synthetic
        ``canary_exfiltrated`` credit when applicable) -- deliberately NOT "``observation[et]``
        is non-``None``": that cheaper check was this module's own first-draft bug (fixed
        during an advisor review pass), since ``http_response_observation`` always returns a
        populated dict once checked, matched or not, which would credit ``http_response`` on
        every confirmed finding regardless of whether its data played any real role. Used to
        weight :func:`score_confirmed_confidence` -- only relevant once ``confirmed=True``.
    ``channels_checked``:
        Which of this template's declared ``evidence_types`` had their CORRESPONDING CHANNEL
        actually exercised at all, positive or negative (``ChannelResult.checked``) -- computed
        from the three ``ChannelResult`` objects directly, NEVER from the merged ``observation``
        dict, because a checked-but-negative channel and a never-checked one are, by design,
        both ``None`` in ``observation`` (that collapse is correct for ``evaluate()``'s sake,
        but would silently zero out :func:`score_not_exploitable_confidence` for every clean
        result if read from ``observation`` instead -- this was caught by this module's own
        test suite, not assumed correct). Used to weight :func:`score_not_exploitable_confidence`
        -- only relevant once coverage is proven and nothing fired.
    ``fired_channels``:
        Which of ``http_response``/``filesystem_write``/``dom_script_executed`` INDEPENDENTLY
        satisfy ``success_criteria.evaluate()`` on their own (single-channel sufficiency --
        see ``_fired_channels``). This is the attribution ``evidence_types_present`` is built
        from; kept separately because ``evidence_types_present`` additionally folds in a
        synthetic ``canary_exfiltrated`` credit this field deliberately does not carry (needed
        un-folded for per-channel ``raw_data_ref`` attribution and for
        :func:`counts_as_confirmation`'s DOM-evidence requirement).
    ``declared_evidence_types``:
        ``success_criteria.evidence_types`` verbatim, as a frozenset -- what this template
        CLAIMS it could prove, independent of what actually fired this run.
    """

    payload_id: str
    technique: str
    confirmed: bool
    counts_as_confirmation: bool
    observation: dict[str, Any]
    evidence_types_present: frozenset[str]
    channels_checked: frozenset[str]
    fired_channels: frozenset[str]
    declared_evidence_types: frozenset[str]
    flow_record: Optional[Mapping[str, Any]]


@dataclass(frozen=True)
class FindingVerification:
    """The full result of :func:`verify_finding`.

    ``finding`` is the schema-valid ``Finding`` dict (``api/evidence_report.schema.json``
    ``$defs/Finding``) -- the only piece that belongs in an evidence report's ``findings[]``.
    Everything else here is per-finding bookkeeping an ORCHESTRATOR needs to later call
    ``guardrails.outcome.aggregate_scan_verdict`` across every vuln class in a scan (that
    function takes a ``list[FindingOutcome]``, not a ``list[Finding]`` -- see
    ``guardrails/outcome.py``) and to build the report-level ``inconclusive_reason``; none of
    it is itself part of any schema-defined shape, and none of it should be merged into
    ``finding`` (``additionalProperties: false``).
    """

    finding: dict[str, Any]
    rule_id: str
    automatic_outcome: str
    reviewable: bool
    inconclusive_reason: Optional[str]
    coverage: flow_log.CoverageResult
    confidence: float
    template_results: tuple[TemplateVerification, ...]


# ---------------------------------------------------------------------------
# Confidence scoring (public, directly unit-testable)
# ---------------------------------------------------------------------------


def counts_as_confirmation(result: TemplateVerification, confirmed_payload_ids: frozenset[str]) -> bool:
    """Whether ``result`` firing counts as independent confirming evidence at all -- see
    module docstring's "CORRECTNESS NOTES" bullets.

    The DOM-evidence check below closes a real false-BLOCK path, not a hypothetical one:
    ``agents.payloads._shared.dom_variable_equals_canary(..., also_http_substring=...)`` (used
    by 3 of this library's 6 XSS templates) is satisfied EITHER by a real DOM execution proof
    OR by the raw HTTP response merely containing both the literal substring (e.g.
    ``"<script>"``) and the canary -- which a sanitized/escaped reflection can satisfy too
    (DVWA's own pages always include unrelated ``<script>`` tags; the canary's
    ``[a-z0-9-]``-only alphabet survives HTML-entity-escaping unchanged). Trusting that http
    fallback alone, with no real DOM confirmation, would let an XSS payload that was actually
    neutralized still resolve to ``confirmed_exploitable`` -- the exact false-BLOCK this task
    brief's own emphasis on "actually executed... not a raw-HTML substring search" exists to
    prevent. So for any template that DECLARES ``dom_script_executed`` at all, a real DOM check
    must independently have fired (be in ``fired_channels``) for this to count, regardless of
    whether ``confirmed`` is already ``True`` via the weaker http path.
    """
    if not result.confirmed:
        return False
    if result.technique == BASELINE_CONTROL_TECHNIQUE:
        return False
    if "dom_script_executed" in result.declared_evidence_types and "dom_script_executed" not in result.fired_channels:
        return False
    required_sibling = PAIRED_TEMPLATE_REQUIRES_SIBLING.get(result.payload_id)
    if required_sibling is not None and required_sibling not in confirmed_payload_ids:
        return False
    return True


def score_confirmed_confidence(confirming: Sequence[TemplateVerification]) -> float:
    """See module docstring's "CONFIDENCE-SCORING RATIONALE" -- confirmed-exploitable."""
    if not confirming:
        raise ValueError("score_confirmed_confidence() requires at least one confirming TemplateVerification")
    fired_evidence_types: set[str] = set()
    for result in confirming:
        fired_evidence_types |= result.evidence_types_present
    base = BASE_CONFIRMED_CONFIDENCE + sum(EVIDENCE_TYPE_WEIGHT.get(et, 0.0) for et in fired_evidence_types)
    bonus = INDEPENDENT_TEMPLATE_BONUS * min(len(confirming) - 1, MAX_BONUS_TEMPLATES)
    return round(min(base + bonus, MAX_CONFIRMED_CONFIDENCE), 4)


def _is_weak_http_signal(observation: Mapping[str, Any]) -> bool:
    response = observation.get("http_response")
    return bool(response) and response.get("status_code") in WEAK_SIGNAL_STATUS_CODES


def is_dom_rule_excluded(result: TemplateVerification) -> bool:
    """``True`` iff ``result`` is EXACTLY the case :func:`counts_as_confirmation`'s DOM rule
    rejects: ``confirmed=True`` (a real ``success_criteria.evaluate()`` match -- e.g. a raw
    HTTP reflection containing both ``"<script>"`` and the canary) via a channel OTHER than a
    genuinely-fired ``dom_script_executed``, for a template that DECLARES
    ``dom_script_executed`` at all. Deliberately narrower than "not
    ``counts_as_confirmation``" -- a baseline-control template or an unpaired
    ``false_control`` firing are both genuinely inert/expected-on-a-clean-run exclusions, NOT
    this one, and must never be capped the way this function's caller
    (:func:`score_not_exploitable_confidence`) treats this specific case.

    Why this function has to exist at all, separate from ``counts_as_confirmation`` itself:
    a template this excludes showed REAL, if untrustworthy, positive signal (something
    reflected the canary alongside a script marker) -- scoring it as an ordinary
    checked-negative, the same as a template that genuinely found nothing, would silently
    convert a prevented false-BLOCK into a false-PASS instead. Caught by this module's own
    test suite during an advisor review pass, not assumed safe just because the BLOCK side was
    already fixed.
    """
    return (
        result.confirmed
        and "dom_script_executed" in result.declared_evidence_types
        and "dom_script_executed" not in result.fired_channels
    )


def score_not_exploitable_confidence(results: Sequence[TemplateVerification]) -> float:
    """See module docstring's "CONFIDENCE-SCORING RATIONALE" -- not-exploitable.

    Any :func:`is_dom_rule_excluded` template is excluded from ``meaningfully_checked``
    entirely (it is neither a trustworthy checked-negative nor ignorable -- see that
    function's own docstring); :func:`verify_finding` separately, additionally caps the
    overall confidence below ``confidence_threshold`` whenever at least one is present, so this
    scenario can land in R6 (reviewable) but never R4/R5 (auto-pass / auto-held-but-trusted),
    regardless of how clean every OTHER template in the same scan looks.
    """
    non_baseline = [r for r in results if r.technique != BASELINE_CONTROL_TECHNIQUE]
    if not non_baseline:
        return 0.0

    meaningfully_checked = 0
    for result in non_baseline:
        if is_dom_rule_excluded(result):
            continue
        if _is_weak_http_signal(result.observation):
            continue
        if result.channels_checked:
            meaningfully_checked += 1

    quality = meaningfully_checked / len(non_baseline)
    confidence = MAX_NOT_EXPLOITABLE_CONFIDENCE * quality

    baseline_results = [r for r in results if r.technique == BASELINE_CONTROL_TECHNIQUE]
    if baseline_results and not any(r.confirmed for r in baseline_results):
        confidence *= BASELINE_FAILURE_PENALTY

    return round(min(confidence, MAX_NOT_EXPLOITABLE_CONFIDENCE), 4)


# ---------------------------------------------------------------------------
# Observation assembly
# ---------------------------------------------------------------------------


def _best_record_for_payload(records: Sequence[Mapping[str, Any]]) -> Optional[Mapping[str, Any]]:
    delivered = [r for r in records if flow_log.is_delivered(r)]
    pool = delivered or records
    return pool[-1] if pool else None


def _scan_filesystem_roots(
    canary: Optional[str], roots: Sequence[Union[str, Path]]
) -> canary_mod.ChannelResult:
    if not canary:
        return canary_mod.ChannelResult("filesystem_write", None, False, "no canary available to search for")
    any_checked = False
    for root in roots:
        result = canary_mod.filesystem_observation(canary, root)
        if result.checked:
            any_checked = True
            if result.value is not None:
                return result
    if any_checked:
        return canary_mod.ChannelResult("filesystem_write", None, True, "scanned given root(s); canary not found")
    return canary_mod.ChannelResult("filesystem_write", None, False, "no accessible filesystem root given")


def _dom_channel_from_result(
    pw_result: Optional[PlaywrightCheckResult], canary: Optional[str], window_var: str
) -> canary_mod.ChannelResult:
    if pw_result is None or pw_result.status == "unavailable":
        screenshot_ref = pw_result.screenshot_ref if pw_result else None
        return canary_mod.dom_observation(None, window_var=window_var, canary=canary, screenshot_ref=screenshot_ref)
    executed = pw_result.status == "executed"
    return canary_mod.dom_observation(
        executed, window_var=window_var, canary=canary, screenshot_ref=pw_result.screenshot_ref
    )


_CHANNEL_KEYS: tuple[str, ...] = ("http_response", "filesystem_write", "dom_script_executed")


def _fired_channels(
    template: PayloadTemplate, canary: str, channels_by_key: Mapping[str, canary_mod.ChannelResult]
) -> frozenset[str]:
    """Which of the three real channels INDEPENDENTLY satisfy ``success_criteria.evaluate()``
    on their own -- never reimplements ``evaluate()``'s own matching logic; it calls the real
    function, repeatedly, with a narrower ``observation`` each time (one real channel, the
    other two absent).

    This answers a different, narrower question than "is ``observation[key]`` non-``None``":
    ``http_response_observation`` always returns a populated dict once ANY response was
    received, matched or not, so that cheaper check would credit ``http_response`` on every
    confirmed finding regardless of whether its data played any actual role -- confirmed by
    this module's own test suite to be a real, not hypothetical, scoring bug (a DOM-confirmed
    XSS template was over-scoring an unrelated, non-matching http body as corroborating
    evidence). Single-channel-sufficiency testing is sound here specifically because every
    template in ``agents/payloads/*.py`` is satisfied by AT MOST one of these three channels
    at a time (checked directly against every template's own ``evaluate()`` logic while
    building this module, not assumed) -- so if the merged observation confirms, exactly the
    channel(s) that independently would have confirmed it alone are found here, nothing is
    missed and nothing is double-counted.
    """
    fired: set[str] = set()
    for key in _CHANNEL_KEYS:
        channel = channels_by_key[key]
        if channel.value is None:
            continue
        solo_observation = canary_mod.build_observation(canary, channel)
        try:
            if template.success_criteria.evaluate(solo_observation):
                fired.add(key)
        except Exception:  # noqa: BLE001 -- diagnostic-only; must never crash the Verifier
            logger.exception(
                "payload template %s: success_criteria.evaluate() raised during single-channel "
                "evidence attribution for channel=%s", template.name, key,
            )
    return frozenset(fired)


def _verify_one_template(
    template: PayloadTemplate,
    *,
    scan_records: Sequence[Mapping[str, Any]],
    flows_root: Optional[Union[str, Path]],
    filesystem_roots: Sequence[Union[str, Path]],
    dom_results: Mapping[str, PlaywrightCheckResult],
    canaries_by_payload_id: Mapping[str, str],
    dom_window_var: str,
) -> TemplateVerification:
    matching = flow_log.filter_records(scan_records, payload_id=template.name)
    record = _best_record_for_payload(matching)

    canary = canaries_by_payload_id.get(template.name)
    if not canary:
        for candidate_record in matching:
            canary = flow_log.extract_canary(candidate_record, flows_root=flows_root)
            if canary:
                break

    http_channel = canary_mod.http_response_observation(record, flows_root=flows_root)
    fs_channel = _scan_filesystem_roots(canary, filesystem_roots)
    dom_channel = _dom_channel_from_result(dom_results.get(template.name), canary, dom_window_var)

    observation = canary_mod.build_observation(canary or "", http_channel, fs_channel, dom_channel)

    try:
        confirmed = bool(template.success_criteria.evaluate(observation))
    except Exception:  # noqa: BLE001 -- a buggy evaluate() must never crash the Verifier
        logger.exception("payload template %s: success_criteria.evaluate() raised", template.name)
        confirmed = False

    declared = frozenset(template.success_criteria.evidence_types)

    channels_by_key = {"http_response": http_channel, "filesystem_write": fs_channel, "dom_script_executed": dom_channel}
    fired_channels = _fired_channels(template, canary or "", channels_by_key) if confirmed else frozenset()

    # evidence_types_present: fired_channels (intersected with what this template actually
    # declares) PLUS a synthetic canary_exfiltrated credit when a channel that found the
    # canary fired AND the template declares canary_exfiltrated at all -- see
    # verifier/canary.py's own documented SCOPE BOUNDARY (no dedicated canary_exfiltrated
    # channel is ever built; this is where that semantic is folded back in, deliberately kept
    # separate from fired_channels itself so counts_as_confirmation's DOM check and
    # per-channel raw_data_ref attribution below both see the real, un-folded channel set).
    evidence_types_present = fired_channels & declared
    if fired_channels and "canary_exfiltrated" in declared:
        evidence_types_present = evidence_types_present | {"canary_exfiltrated"}

    channel_checked_by_key = {
        "http_response": http_channel.checked,
        "filesystem_write": fs_channel.checked,
        "dom_script_executed": dom_channel.checked,
    }
    channels_checked = frozenset(et for et in declared if channel_checked_by_key.get(et, False))

    return TemplateVerification(
        payload_id=template.name,
        technique=template.technique,
        confirmed=confirmed,
        counts_as_confirmation=False,  # filled in by the caller once every template is known
        observation=observation,
        evidence_types_present=evidence_types_present,
        channels_checked=channels_checked,
        fired_channels=fired_channels,
        declared_evidence_types=declared,
        flow_record=record,
    )


# ---------------------------------------------------------------------------
# Finding assembly
# ---------------------------------------------------------------------------

_CONFIRMED_RULES = frozenset({"R1", "R2", "R3"})
_NOT_EXPLOITABLE_RULES = frozenset({"R4", "R5", "R6", "R7"})
_INCONCLUSIVE_RULES = frozenset({"R8", "R9"})


def _iso_utc(timestamp: Optional[float]) -> str:
    if timestamp is None:
        timestamp = datetime.now(tz=timezone.utc).timestamp()
    dt = datetime.fromtimestamp(float(timestamp), tz=timezone.utc)
    return dt.isoformat().replace("+00:00", "Z")


def _raw_data_ref(flow_record: Optional[Mapping[str, Any]], scan_id_bucket: str) -> str:
    """A schema-valid (``format: uri-reference``) pointer to the raw artifact backing one
    piece of telemetry evidence -- NEVER the flow's own ``url`` (which may contain raw attack
    payload characters -- quotes, spaces, angle brackets -- that are not safe/valid
    uri-reference content). Prefers the real captured response-body file; falls back to a
    ``#flow_id=`` fragment on the scan's own flow-log file, which is always URI-safe (mitmproxy
    flow ids are plain UUIDs).
    """
    if flow_record:
        body_ref = flow_record.get("response_body_ref")
        if body_ref:
            return body_ref
        flow_id = flow_record.get("flow_id")
        if flow_id:
            return f"{scan_id_bucket}.jsonl#flow_id={flow_id}"
    return f"{scan_id_bucket}.jsonl"


def _channel_for_evidence_type(evidence_type: str, fired_channels: frozenset[str]) -> str:
    """Which real channel key an evidence_type's ``raw_data_ref`` should be attributed to.
    ``canary_exfiltrated`` has no channel of its own (verifier/canary.py's documented SCOPE
    BOUNDARY) -- it piggybacks on whichever real channel actually fired, preferring
    ``http_response`` then ``filesystem_write`` (no template in this library pairs
    ``canary_exfiltrated`` with a DOM-only confirmation).
    """
    if evidence_type in fired_channels:
        return evidence_type
    for candidate in ("http_response", "filesystem_write"):
        if candidate in fired_channels:
            return candidate
    return "http_response"  # pragma: no cover -- defensive; canary_exfiltrated is only ever added alongside a fired channel


def _raw_data_ref_for_channel(channel_key: str, result: TemplateVerification, scan_id_bucket: str) -> str:
    """Per-channel ``raw_data_ref``: a screenshot reference for DOM evidence when one was
    captured, a flow-log-relative pointer for everything else. NEVER a raw host filesystem
    path (``verifier.canary.filesystem_observation``'s own ``ChannelResult.value["path"]``) --
    that would leak local host filesystem structure into a report meant to be portable, and is
    not guaranteed to even be a well-formed ``uri-reference`` (a path containing a space would
    be rejected by format validation -- see verifier/requirements.txt's own note on confirming
    that check is actually active).
    """
    if channel_key == "dom_script_executed":
        dom_value = result.observation.get("dom_script_executed") or {}
        screenshot_ref = dom_value.get("screenshot_ref")
        if screenshot_ref:
            return screenshot_ref
    return _raw_data_ref(result.flow_record, scan_id_bucket)


def _build_telemetry_evidence(
    confirming: Sequence[TemplateVerification], scan_id_bucket: str
) -> list[dict[str, Any]]:
    evidence: list[dict[str, Any]] = []
    for result in confirming:
        timestamp = None
        if result.flow_record:
            timestamp = result.flow_record.get("timestamp_end") or result.flow_record.get("timestamp_start")
        for evidence_type in sorted(result.evidence_types_present):
            channel_key = _channel_for_evidence_type(evidence_type, result.fired_channels)
            evidence.append(
                {
                    "type": evidence_type,
                    "timestamp": _iso_utc(timestamp),
                    "raw_data_ref": _raw_data_ref_for_channel(channel_key, result, scan_id_bucket),
                    "description": f"{result.payload_id} ({result.technique}): {evidence_type} evidence observed",
                }
            )
    return evidence


def _affected_endpoint(confirming: Sequence[TemplateVerification]) -> Optional[str]:
    for result in sorted(confirming, key=lambda r: r.payload_id):
        record = result.flow_record
        if record and record.get("method") and record.get("url"):
            path = urlsplit(str(record["url"])).path or "/"
            return f"{record['method']} {path}"
    return None


def _build_summary(
    *,
    vuln_class: str,
    target_id: str,
    rule_id: str,
    stored_verdict: str,
    confirming: Sequence[TemplateVerification],
    template_results: Sequence[TemplateVerification],
    coverage: flow_log.CoverageResult,
    inconclusive_reason: Optional[str],
) -> str:
    if stored_verdict == "confirmed_exploitable":
        names = ", ".join(sorted(r.payload_id for r in confirming))
        return (
            f"{vuln_class} CONFIRMED exploitable against target={target_id}: "
            f"{len(confirming)} payload template(s) independently confirmed via telemetry "
            f"({names})."
        )
    if stored_verdict == "not_exploitable":
        dom_excluded = sorted(r.payload_id for r in template_results if is_dom_rule_excluded(r))
        if dom_excluded:
            return (
                f"{vuln_class} not exploitable against target={target_id}, but NOT fully clean: "
                f"{len(coverage.expected_payload_ids)} baseline payload(s) confirmed sent "
                f"(coverage_ref={coverage.coverage_ref}); {len(dom_excluded)} template(s) matched "
                f"on an untrusted channel only, with no corroborating DOM execution proof, and "
                f"are held for human review rather than trusted as a clean negative: "
                f"{', '.join(dom_excluded)}."
            )
        return (
            f"{vuln_class} not exploitable against target={target_id}: all "
            f"{len(coverage.expected_payload_ids)} baseline payload(s) confirmed sent "
            f"(coverage_ref={coverage.coverage_ref}); no success_criteria matched."
        )
    # inconclusive (R8 or R9)
    if inconclusive_reason == "coverage_not_proven":
        missing = ", ".join(sorted(coverage.missing_payload_ids))
        return (
            f"{vuln_class} coverage not proven against target={target_id}: baseline payload "
            f"set incomplete (missing: {missing})."
        )
    return f"{vuln_class} inconclusive against target={target_id}: agent run failed ({inconclusive_reason})."


def _build_finding_dict(
    *,
    finding_id: str,
    vuln_class: str,
    outcome: O.FindingOutcome,
    confidence: float,
    confirming: Sequence[TemplateVerification],
    template_results: Sequence[TemplateVerification],
    coverage: flow_log.CoverageResult,
    agent_type: str,
    scan_id_bucket: str,
    inconclusive_reason: Optional[str],
) -> dict[str, Any]:
    rule_id = outcome.rule_id
    if rule_id in _CONFIRMED_RULES:
        stored_verdict = "confirmed_exploitable"
    elif rule_id in _NOT_EXPLOITABLE_RULES:
        stored_verdict = "not_exploitable"
    elif rule_id in _INCONCLUSIVE_RULES:
        stored_verdict = "inconclusive"
    else:  # pragma: no cover -- defensive; guardrails.outcome only ever emits R1-R9
        raise AssertionError(f"unrecognized rule_id {rule_id!r} from guardrails.outcome.evaluate_finding")

    finding: dict[str, Any] = {
        "id": finding_id,
        "vuln_class": vuln_class,
        "verdict": stored_verdict,
        "confidence": confidence,
        "summary": _build_summary(
            vuln_class=vuln_class,
            target_id=coverage.target_id,
            rule_id=rule_id,
            stored_verdict=stored_verdict,
            confirming=confirming,
            template_results=template_results,
            coverage=coverage,
            inconclusive_reason=inconclusive_reason,
        ),
        "telemetry_evidence": [],
        "agent_type": agent_type,
        "review_status": "reviewable" if outcome.reviewable else "not_applicable",
    }

    if stored_verdict == "confirmed_exploitable":
        finding["telemetry_evidence"] = _build_telemetry_evidence(confirming, scan_id_bucket)
        endpoint = _affected_endpoint(confirming)
        if endpoint:
            finding["affected_endpoint"] = endpoint
        if coverage.proven:
            finding["coverage_ref"] = coverage.coverage_ref
    elif stored_verdict == "not_exploitable":
        # R4-R7 all require coverage_proven=True as a precondition of reaching them at all
        # (guardrails/outcome.py's step 3 runs before step 5's R4-R7 branching) -- asserted,
        # not just assumed, since an R8 rewrite relies on this never being reached otherwise.
        assert coverage.proven, "internal error: not_exploitable stored verdict with coverage not proven"
        finding["coverage_ref"] = coverage.coverage_ref

    return finding


# ---------------------------------------------------------------------------
# The public entry point
# ---------------------------------------------------------------------------


def verify_finding(
    agent_run_result: AgentRunResult,
    *,
    flow_records: Sequence[Mapping[str, Any]],
    confidence_threshold: float,
    confidence_review_lower_bound: float,
    finding_id: str,
    scan_id_bucket: Optional[str] = None,
    flows_root: Optional[Union[str, Path]] = None,
    filesystem_roots: Sequence[Union[str, Path]] = (),
    dom_results: Optional[Mapping[str, PlaywrightCheckResult]] = None,
    canaries_by_payload_id: Optional[Mapping[str, str]] = None,
    dom_window_var: str = canary_mod.DEFAULT_XSS_DOM_MARKER,
    agent_type: Optional[str] = None,
) -> FindingVerification:
    """Produce ONE real, schema-valid ``Finding`` for ``agent_run_result.vuln_class``.

    Parameters
    ----------
    agent_run_result:
        The result of one ``agents.base.ExploitAgent.run()`` call. Only
        ``vuln_class``/``target_id``/``scan_id``/``agent_type``/``inconclusive_reason`` are
        read -- see module docstring's "AGENT-FAILURE PRECEDENCE" for exactly how/when the
        last of those is used. ``agent_self_report``/``summary`` are never read (Sec0).
    flow_records:
        This scan's already-loaded mitmproxy flow-log records (e.g.
        ``verifier.flow_log.load_flow_log(path)``'s return value) -- loading/locating the
        right file is the caller's job, not this function's; passing an empty list is valid
        and simply means no coverage can be proven (correctly routing to R8/R9, never to a
        false PASS).
    confidence_threshold / confidence_review_lower_bound:
        Forwarded directly to ``guardrails.outcome.evaluate_finding`` (the caller's resolved
        guardrail config -- ``hitl.confidence_review_upper_bound`` /
        ``confidence_review_lower_bound``).
    finding_id:
        This finding's own stable id (``Finding.id``) -- minted by the caller (e.g. a fresh
        short UUID), not by this function.
    scan_id_bucket:
        The flow-log filename bucket for this scan (``<scan_id_bucket>.jsonl`` --
        see telemetry/mitmproxy/FLOW_LOG_FORMAT.md). Defaults to
        ``agent_run_result.scan_id`` (the normal case: a valid scan_id is always its own safe
        filename bucket).
    flows_root:
        Directory containing ``<scan_id>.jsonl`` and its sibling ``bodies/`` directory --
        needed to read back a response/request body referenced by ``*_body_ref``. Optional;
        when omitted, only `url`/header-visible evidence is usable (see
        ``verifier.canary.http_response_observation`` / ``verifier.flow_log.extract_canary``).
    filesystem_roots:
        Zero or more host-reachable paths (files or directories) to scan for a planted
        canary -- e.g. a mounted ``dvwa-uploads``/``juice-shop-data`` volume. A missing path
        is "no signal," never an error.
    dom_results:
        Optional ``{payload_id: PlaywrightCheckResult}`` for any templates whose
        confirmation needs a real DOM check (``verifier.playwright_check``) -- driving the
        actual browser is the caller's job; this function only consumes already-computed
        results. A template with no entry here simply has no DOM evidence available.
    canaries_by_payload_id:
        Optional ``{payload_id: canary}`` override. ``agents.base.AgentRunResult`` does not
        retain this mapping itself (see ``verifier/flow_log.py``'s module docstring, "CANARY-
        PROVENANCE GAP"); when a payload_id is absent here, this function falls back to
        ``verifier.flow_log.extract_canary`` against that payload's own flow records.
    agent_type:
        Overrides ``agent_run_result.agent_type`` (default: use it as-is -- always
        ``"static"`` for a real ``ExploitAgent.run()`` result today). Exists so a future
        caller verifying a dynamic (new-CVE) agent's result can supply ``"dynamic"`` without
        this function needing to know how such an agent is built.

    Deliberately NOT accepted: a ``human_review`` parameter. A ``Finding`` built by this
    function is always freshly produced from this scan's own telemetry, before any human
    decision can exist for it -- a later recheck (``docs/api-contract.md`` Sec3a) is its own,
    differently-shaped, separately-computed thing, never a re-call of this function.
    """
    vuln_class = agent_run_result.vuln_class
    target_id = agent_run_result.target_id
    resolved_agent_type = agent_type or agent_run_result.agent_type
    if resolved_agent_type not in O.VALID_AGENT_TYPES:
        raise ValueError(f"agent_type must be one of {sorted(O.VALID_AGENT_TYPES)}, got {resolved_agent_type!r}")

    scan_id_bucket = scan_id_bucket or agent_run_result.scan_id
    dom_results = dom_results or {}
    canaries_by_payload_id = canaries_by_payload_id or {}

    templates = get_payloads_for_target(vuln_class, target_id)
    if not templates:  # pragma: no cover -- defensive; every real (vuln_class, target) pair has templates
        logger.warning("no payload templates found for vuln_class=%s target_id=%s", vuln_class, target_id)

    scan_records = flow_log.filter_records(flow_records, scan_id=agent_run_result.scan_id, vuln_class=vuln_class)

    coverage = flow_log.check_coverage(
        flow_records, vuln_class, target_id,
        scan_id_bucket=scan_id_bucket, scan_id=agent_run_result.scan_id,
    )

    template_results = [
        _verify_one_template(
            template,
            scan_records=scan_records,
            flows_root=flows_root,
            filesystem_roots=filesystem_roots,
            dom_results=dom_results,
            canaries_by_payload_id=canaries_by_payload_id,
            dom_window_var=dom_window_var,
        )
        for template in templates
    ]

    confirmed_payload_ids = frozenset(r.payload_id for r in template_results if r.confirmed)
    template_results = [
        TemplateVerification(
            payload_id=r.payload_id, technique=r.technique, confirmed=r.confirmed,
            counts_as_confirmation=counts_as_confirmation(r, confirmed_payload_ids),
            observation=r.observation, evidence_types_present=r.evidence_types_present,
            channels_checked=r.channels_checked, fired_channels=r.fired_channels,
            declared_evidence_types=r.declared_evidence_types, flow_record=r.flow_record,
        )
        for r in template_results
    ]
    confirming = [r for r in template_results if r.counts_as_confirmation]

    inconclusive_reason_candidate: Optional[str] = None
    if confirming:
        verdict = "confirmed_exploitable"
        confidence = score_confirmed_confidence(confirming)
    elif not coverage.proven:
        # Narrowed to stopped_reason == "budget_exhausted" specifically, NOT "any recognized
        # system-failure reason" -- see module docstring's "AGENT-FAILURE PRECEDENCE". In this
        # task's own environment, EVERY real ExploitAgent.run() ends with
        # stopped_reason="llm_error"/inconclusive_reason="internal_error" (zero Ollama models
        # pulled), and that failure is always phase-2-only (phase 1's unconditional baseline
        # send loop has already fully run by the time phase 2 even starts) -- so it is
        # NEVER informative about why phase-1 coverage might be incomplete. Accepting it here
        # would relabel every single real coverage gap "internal_error", making
        # coverage_not_proven (R8) practically unreachable despite being the correct label.
        # "budget_exhausted" specifically CAN occur mid-phase-1 (a direct, genuine cause of an
        # incomplete baseline send) -- not a perfect signal either (it can also occur purely
        # within phase 2, after phase 1 already finished), but a much less misleading one than
        # treating every SYSTEM_FAILURE_REASONS value as equally trustworthy here.
        failure_reason = agent_run_result.inconclusive_reason
        if agent_run_result.stopped_reason == "budget_exhausted" and failure_reason in O.SYSTEM_FAILURE_REASONS:
            verdict = "inconclusive"
            confidence = 0.0
            inconclusive_reason_candidate = failure_reason
        else:
            # Let evaluate_finding itself derive R8/coverage_not_proven -- never guessed here.
            verdict = "not_exploitable"
            confidence = 0.0
    else:
        verdict = "not_exploitable"
        confidence = score_not_exploitable_confidence(template_results)
        if any(is_dom_rule_excluded(r) for r in template_results):
            # A suspicious, untrusted-channel-only match exists among otherwise-clean
            # templates -- never let the rest of the scan's good signal push this past
            # auto-pass/auto-held-but-trusted (R4/R5); force the reviewable band (R6) instead,
            # regardless of what score_not_exploitable_confidence's quality fraction computed.
            # See is_dom_rule_excluded's own docstring for the false-PASS this closes.
            confidence = min(confidence, confidence_threshold - DOM_RULE_EXCLUDED_SAFETY_MARGIN)

    outcome = O.evaluate_finding(
        verdict=verdict,
        confidence=confidence,
        coverage_proven=coverage.proven,
        agent_type=resolved_agent_type,
        confidence_threshold=confidence_threshold,
        confidence_review_lower_bound=confidence_review_lower_bound,
        human_review=None,
        inconclusive_reason=inconclusive_reason_candidate if verdict == "inconclusive" else None,
    )

    finding = _build_finding_dict(
        finding_id=finding_id,
        vuln_class=vuln_class,
        outcome=outcome,
        confidence=confidence,
        confirming=confirming,
        template_results=template_results,
        coverage=coverage,
        agent_type=resolved_agent_type,
        scan_id_bucket=scan_id_bucket,
        inconclusive_reason=outcome.inconclusive_reason,
    )

    return FindingVerification(
        finding=finding,
        rule_id=outcome.rule_id,
        automatic_outcome=outcome.automatic_outcome,
        reviewable=outcome.reviewable,
        inconclusive_reason=outcome.inconclusive_reason,
        coverage=coverage,
        confidence=confidence,
        template_results=tuple(template_results),
    )
