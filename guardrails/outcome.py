"""guardrails/outcome.py

THE core piece of the guardrails runtime: a pure-function implementation
of guardrails/POLICY.md Sec6.1's full R1-R9 evaluation procedure (steps
1-5, in the order written there), plus Sec2.5's scan-level aggregation.

Both functions here are pure: no I/O, no clock, no randomness, no mutable
module state. Given the same inputs they always produce the same output,
which is exactly what POLICY.md Sec6.2.3 requires of a "recheck" ("a pure
re-derivation, not a re-run ... it does not shortcut straight to a
particular outcome, and it does not re-run any agent").

Gap (1) below was found by this module and is now fixed at the schema level (2026-10-31).
Gap (2) remains, by design -- see its note for why that's the right call, not a deferral:

  1. **R7's InconclusiveReason -- RESOLVED.** R7 (not_exploitable, confidence below
     confidence_review_lower_bound, coverage proven) is INCONCLUSIVE and needs a
     report-level inconclusive_reason. api/evidence_report.schema.json now has a dedicated
     value for exactly this case: "confidence_below_review_floor". See
     R7_INCONCLUSIVE_REASON below. A follow-on gap in this same area -- two downstream agents
     (verifier/, orchestrator/) independently found that INCONCLUSIVE_REASON_PRIORITY still
     omitted this value, so aggregate_scan_verdict() raised instead of returning cleanly
     whenever every inconclusive outcome in a scan was R7 -- is also now fixed (2026-10-31),
     by adding it to that tuple below.

  2. **A dismissed dynamic-agent clean result (R5 -> PASS) is correctly computed here, but
     deliberately never re-serialized into a new evidence_report.schema.json document.**
     Per POLICY.md Sec6.1 step 4, a `confirm_not_exploitable` decision on an R5 finding
     resolves to PASS -- this function correctly returns automatic_outcome="pass" for that
     case. The ORIGINAL stored evidence report for that scan correctly keeps
     gate_verdict="inconclusive" forever (that was the true, correct automatic outcome at
     scan time, before any review existed) -- a "recheck" is not a mutation of that
     document and does not need to re-validate a new Finding/Report shape against this
     same schema at all. It is a separate, smaller computed result (original gate_verdict +
     the matched human_review decision(s) + this function's re-derived effective outcome),
     consumed directly by whatever asks for it (e.g. a dashboard "effective verdict"
     endpoint or a CI recheck command) -- see docs/api-contract.md Sec3a. This module's
     output (FindingOutcome/the aggregate verdict) IS that computed result; nothing
     downstream should try to force it back through evidence_report.schema.json's
     Finding-level review_status/gate_verdict rules, which describe the ORIGINAL report's
     invariants, not a recheck's.

Run: python3 -m pytest guardrails/tests/test_outcome.py -v
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

VALID_VERDICTS = frozenset({"confirmed_exploitable", "not_exploitable", "inconclusive"})
VALID_AGENT_TYPES = frozenset({"static", "dynamic"})
VALID_DECISIONS = frozenset({"confirm_exploitable", "confirm_not_exploitable"})

#: api/evidence_report.schema.json InconclusiveReason values that
#: represent a genuine system failure (used at step 1 / R9). The other
#: three enum values (coverage_not_proven, awaiting_human_review,
#: confidence_below_review_floor) are assigned internally by this module
#: at steps 3/5/R7 -- a caller never supplies them for an R9 case.
SYSTEM_FAILURE_REASONS = frozenset(
    {"sandbox_failure", "telemetry_failure", "timeout", "budget_exhausted", "internal_error"}
)

#: R7: coverage was proven but confidence fell below confidence_review_lower_bound --
#: too little signal to usefully review. Dedicated schema value as of 2026-10-31.
R7_INCONCLUSIVE_REASON = "confidence_below_review_floor"


@dataclass(frozen=True)
class FindingOutcome:
    """Result of :func:`evaluate_finding`.

    automatic_outcome : "block" | "inconclusive" | "pass"
    reviewable        : whether a human_review decision may (R2/R5/R6) --
                         or already did (terminal step-4 resolutions keep
                         the ORIGINATING row's id but are never
                         reviewable again) -- apply to this finding.
    inconclusive_reason: set iff automatic_outcome == "inconclusive";
                         None otherwise.
    rule_id           : "R1".."R9" -- for a step-4 terminal resolution,
                         this is the row the finding ORIGINATED from
                         (R2, R5, or R6 -- POLICY.md Sec6.1's closing
                         note: "a review record only ever gets created
                         for one of those three"), not a new id, so a
                         later audit can still see which row a decision
                         was applied to.
    effective_verdict : the verdict actually used by this evaluation,
                         after step 2's human_review substitution (if
                         any) -- "confirmed_exploitable" |
                         "not_exploitable" | "inconclusive". Not required
                         by this task's spec; included because it is
                         useful for callers/tests and costs nothing to
                         carry.
    """

    rule_id: str
    automatic_outcome: str
    reviewable: bool
    inconclusive_reason: Optional[str]
    effective_verdict: str


def _validate_inputs(
    verdict: str,
    confidence: float,
    agent_type: str,
    confidence_threshold: float,
    confidence_review_lower_bound: float,
    human_review: Optional[dict[str, Any]],
) -> None:
    if verdict not in VALID_VERDICTS:
        raise ValueError(f"verdict must be one of {sorted(VALID_VERDICTS)}, got {verdict!r}")
    if agent_type not in VALID_AGENT_TYPES:
        raise ValueError(f"agent_type must be one of {sorted(VALID_AGENT_TYPES)}, got {agent_type!r}")
    for name, value in (
        ("confidence", confidence),
        ("confidence_threshold", confidence_threshold),
        ("confidence_review_lower_bound", confidence_review_lower_bound),
    ):
        if not (0.0 <= value <= 1.0):
            raise ValueError(f"{name} must be in [0, 1], got {value!r}")
    if not (confidence_review_lower_bound < confidence_threshold):
        raise ValueError(
            "confidence_review_lower_bound must be strictly less than confidence_threshold "
            f"(got lower={confidence_review_lower_bound!r}, threshold={confidence_threshold!r}) "
            "-- guardrails/POLICY.md Sec8"
        )
    if human_review is not None:
        if "decision" not in human_review:
            raise ValueError("human_review dict must have a 'decision' key when provided")
        decision = human_review["decision"]
        if decision not in VALID_DECISIONS:
            raise ValueError(
                f"human_review['decision'] must be one of {sorted(VALID_DECISIONS)}, got {decision!r}"
            )
        if not human_review.get("reviewer_identity"):
            raise ValueError(
                "human_review['reviewer_identity'] must be a non-empty string (POLICY.md Sec6.2)"
            )
        if decision == "confirm_not_exploitable" and not human_review.get("reason"):
            raise ValueError(
                "human_review['reason'] must be a non-empty string when decision="
                "'confirm_not_exploitable' -- it is the only decision that can turn a "
                "BLOCK/INCONCLUSIVE outcome into PASS, so it is the only one that needs "
                "justification (POLICY.md Sec6.2.5)"
            )


def _origin_row(
    verdict: str,
    confidence: float,
    coverage_proven: bool,
    agent_type: str,
    confidence_threshold: float,
    confidence_review_lower_bound: float,
) -> str:
    """Given the ORIGINAL (pre-decision) verdict/confidence/coverage/
    agent_type, determine which reviewable row (R2, R5, or R6) a recorded
    human_review decision must have originated from -- POLICY.md Sec6.1's
    closing note: "Only R2, R5, and R6 are ever reviewable; a review
    record only ever gets created for one of those three." Raises
    ValueError if the given combination is not actually one of those
    three rows: a decision attached to a non-reviewable finding is a
    caller/data bug this function refuses to silently paper over.
    """
    if verdict == "confirmed_exploitable":
        if confidence_review_lower_bound <= confidence < confidence_threshold:
            return "R2"
        raise ValueError(
            f"human_review decision present but the original (verdict={verdict!r}, "
            f"confidence={confidence!r}) is not in R2's reviewable band "
            f"[{confidence_review_lower_bound}, {confidence_threshold}) -- POLICY.md Sec6.1 "
            "states a decision can only ever be recorded for R2, R5, or R6"
        )
    if verdict == "not_exploitable":
        if not coverage_proven:
            raise ValueError(
                f"human_review decision present but the original (verdict={verdict!r}, "
                "coverage_proven=False) was never a legitimate R5/R6 in the first place -- "
                "R5 and R6 both require coverage to already be proven as a precondition of "
                "being reviewable at all (POLICY.md Sec6.1); a finding whose coverage was "
                "never proven should never have had a review record created for it"
            )
        if agent_type == "dynamic" and confidence >= confidence_threshold:
            return "R5"
        if confidence_review_lower_bound <= confidence < confidence_threshold:
            return "R6"
        raise ValueError(
            f"human_review decision present but the original (verdict={verdict!r}, "
            f"confidence={confidence!r}, agent_type={agent_type!r}) is not in R5's or R6's "
            "reviewable band -- POLICY.md Sec6.1 states a decision can only ever be recorded "
            "for R2, R5, or R6"
        )
    raise ValueError(  # pragma: no cover - verdict == "inconclusive" is handled at step 1
        f"human_review decision present but original verdict={verdict!r} is neither "
        "confirmed_exploitable nor not_exploitable"
    )


def evaluate_finding(
    verdict: str,
    confidence: float,
    coverage_proven: bool,
    agent_type: str,
    confidence_threshold: float,
    confidence_review_lower_bound: float,
    human_review: Optional[dict[str, Any]] = None,
    inconclusive_reason: Optional[str] = None,
) -> FindingOutcome:
    """Implements guardrails/POLICY.md Sec6.1's steps 1-5, in order,
    exactly as written there.

    Parameters
    ----------
    verdict:
        The finding's ORIGINAL, pre-human-review verdict: one of
        "confirmed_exploitable", "not_exploitable", "inconclusive". This
        is the agent/Verifier's own claim -- it is the job of THIS
        function, not the caller, to decide whether that claim is
        trustworthy enough to resolve automatically (how
        ``evaluate_finding``'s result then gets serialized into a stored
        Finding object -- e.g. R8 rewriting a "not_exploitable" claim
        with no coverage proof into a persisted "inconclusive" verdict --
        is the Verifier's downstream responsibility, not this function's;
        this function only computes the decision).
    confidence:
        The Verifier's confidence in the evidence, in [0, 1]. Irrelevant
        to confirmed_exploitable's blocking (R1-R3 all block; confidence
        only decides reviewability there), consulted for non-confirmed
        verdicts.
    coverage_proven:
        Whether the vuln class's baseline payload set was independently
        shown (e.g. via the mitmproxy coverage log) to have actually been
        sent. Independent of ``verdict`` -- not derived from it.
    agent_type:
        "static" | "dynamic".
    confidence_threshold:
        The upper confidence bound (``confidence_review_upper_bound`` /
        ``confidence_threshold_applied``).
    confidence_review_lower_bound:
        The lower confidence bound.
    human_review:
        None, or a dict shaped like
        api/evidence_report.schema.json's ``Finding.human_review``:
        ``{"decision": "confirm_exploitable"|"confirm_not_exploitable",
        "reviewer_identity": "...", "reason": "..."}`` (``reason``
        required only for ``confirm_not_exploitable``).
    inconclusive_reason:
        Required, and consulted, only when ``verdict == "inconclusive"``
        (step 1 / R9): which system failure this was. Must be one of
        ``SYSTEM_FAILURE_REASONS``. Ignored for every other verdict.

    Returns
    -------
    FindingOutcome
    """
    _validate_inputs(
        verdict, confidence, agent_type, confidence_threshold, confidence_review_lower_bound, human_review
    )

    # --- Step 1 ------------------------------------------------------
    if verdict == "inconclusive":
        if inconclusive_reason is None:
            raise ValueError(
                "evaluate_finding(verdict='inconclusive', ...) requires an explicit "
                f"inconclusive_reason (one of {sorted(SYSTEM_FAILURE_REASONS)}) -- the caller "
                "must say which system failure this was; this function never silently defaults it"
            )
        if inconclusive_reason not in SYSTEM_FAILURE_REASONS:
            raise ValueError(
                f"inconclusive_reason={inconclusive_reason!r} is not a system-failure reason "
                f"(expected one of {sorted(SYSTEM_FAILURE_REASONS)}); R8's/R5-R6's reasons "
                "(coverage_not_proven / awaiting_human_review) are assigned internally by this "
                "function, never passed in for an R9 (verdict='inconclusive') case"
            )
        return FindingOutcome(
            rule_id="R9",
            automatic_outcome="inconclusive",
            reviewable=False,
            inconclusive_reason=inconclusive_reason,
            effective_verdict="inconclusive",
        )

    decision = human_review.get("decision") if human_review else None

    # Validate which row a recorded decision originated from NOW, against
    # the ORIGINAL verdict/confidence/agent_type/coverage_proven --
    # BEFORE step 2's effective-verdict substitution and step 3's
    # coverage check run. This matters: step 2 can turn an originally
    # confirmed_exploitable (R1/R3, non-reviewable) finding's effective
    # verdict into "not_exploitable" via a confirm_not_exploitable
    # decision, which would otherwise let step 3's coverage check
    # short-circuit straight to R8 WITHOUT ever validating that a
    # decision was never allowed on R1/R3 in the first place (a decision
    # attached to a non-reviewable row must raise regardless of
    # coverage_proven, not silently resolve to R8).
    origin = None
    if decision is not None:
        origin = _origin_row(
            verdict, confidence, coverage_proven, agent_type, confidence_threshold, confidence_review_lower_bound
        )

    # --- Step 2: compute the effective verdict ------------------------
    if decision == "confirm_exploitable":
        effective_verdict = "confirmed_exploitable"
    elif decision == "confirm_not_exploitable":
        effective_verdict = "not_exploitable"
    else:
        effective_verdict = verdict

    # --- Step 3 --------------------------------------------------------
    if effective_verdict == "not_exploitable" and not coverage_proven:
        return FindingOutcome(
            rule_id="R8",
            automatic_outcome="inconclusive",
            reviewable=False,
            inconclusive_reason="coverage_not_proven",
            effective_verdict=effective_verdict,
        )

    # --- Step 4: a recorded decision is terminal -----------------------
    if decision is not None:
        if decision == "confirm_exploitable":
            return FindingOutcome(
                rule_id=origin,
                automatic_outcome="block",
                reviewable=False,
                inconclusive_reason=None,
                effective_verdict="confirmed_exploitable",
            )
        # confirm_not_exploitable, having survived step 3 => coverage_proven is True here.
        return FindingOutcome(
            rule_id=origin,
            automatic_outcome="pass",
            reviewable=False,
            inconclusive_reason=None,
            effective_verdict="not_exploitable",
        )

    # --- Step 5: no decision recorded -- branch on verdict/confidence/agent_type ---
    if effective_verdict == "confirmed_exploitable":
        if confidence >= confidence_threshold:
            return FindingOutcome("R1", "block", False, None, effective_verdict)
        if confidence >= confidence_review_lower_bound:
            return FindingOutcome("R2", "block", True, None, effective_verdict)
        return FindingOutcome("R3", "block", False, None, effective_verdict)

    # effective_verdict == "not_exploitable", coverage already proven
    # (otherwise step 3 would already have returned R8 above).
    if confidence >= confidence_threshold:
        if agent_type == "static":
            return FindingOutcome("R4", "pass", False, None, effective_verdict)
        return FindingOutcome("R5", "inconclusive", True, "awaiting_human_review", effective_verdict)
    if confidence >= confidence_review_lower_bound:
        return FindingOutcome("R6", "inconclusive", True, "awaiting_human_review", effective_verdict)
    return FindingOutcome("R7", "inconclusive", False, R7_INCONCLUSIVE_REASON, effective_verdict)


#: This project's own documented tie-breaking convention for picking ONE
#: scan-level inconclusive_reason when multiple findings in the same scan
#: disagree on why -- POLICY.md Sec2.5 does not specify an order (it
#: mostly discusses single-cause scenarios). Genuine system failures
#: (R9) outrank the "softer" R8/R5-R6 reasons, since a system failure
#: calls the whole scan's reliability into question, not just one
#: finding's. This ordering changes only WHICH single reason string is
#: reported when there happen to be two or more different ones at once;
#: it never changes WHETHER the scan resolves to inconclusive.
INCONCLUSIVE_REASON_PRIORITY: tuple[str, ...] = (
    "internal_error",
    "sandbox_failure",
    "telemetry_failure",
    "timeout",
    "budget_exhausted",
    "coverage_not_proven",
    "awaiting_human_review",
    "confidence_below_review_floor",
)


def aggregate_scan_verdict(finding_outcomes: list[FindingOutcome]) -> tuple[str, Optional[str]]:
    """guardrails/POLICY.md Sec2.5: scan-level verdict aggregation over
    Sec6.1's per-finding OUTCOMES (not over any raw stored
    ``Finding.verdict`` field).

    Precondition (by design, matching this task's given signature, and
    documented rather than re-checked here): the caller has already
    ensured there is exactly one ``FindingOutcome`` per
    ``vuln_classes_requested``/required agent -- including a synthesized
    R9 outcome for any agent that breached its budget, errored, or was
    skipped outright, exactly as
    api/evidence_report.schema.json's own structural rule requires every
    requested class to have at least one finding, even on total failure.
    Given that precondition, "any required agent breached its budget,
    errored, or was skipped" is already represented as an R9
    ``FindingOutcome`` in this list, so this function does not take a
    separate, redundant per-agent-status input.

      * **BLOCK** if any outcome is BLOCK (R1/R2/R3, or a decision that
        resolved to BLOCK at step 4) -- regardless of what any other
        finding did. A confirmed exploit is never diluted by clean
        results elsewhere.
      * Else **INCONCLUSIVE** if any outcome is INCONCLUSIVE (R5-R9,
        including a dynamic agent's clean result still held at R5
        pending its mandatory review).
      * Else **PASS** -- by construction, every outcome is R4 (or a
        decision that resolved to PASS at step 4).

    This is exactly the four-disjunct pass-exclusion rule encoded
    structurally in api/evidence_report.schema.json's report-level
    ``allOf`` (no ``inconclusive_reason``; no finding with
    ``verdict=inconclusive``; no finding with
    ``verdict=confirmed_exploitable``; no finding with
    ``review_status=reviewable``) -- see this module's docstring, gap
    (2), for the one case (a dismissed R5) where this function's
    correct-per-policy PASS result cannot actually be re-expressed as a
    schema-valid report today.
    """
    if not finding_outcomes:
        raise ValueError(
            "aggregate_scan_verdict() called with an empty finding_outcomes list -- every "
            "requested vuln class must have at least one finding "
            "(api/evidence_report.schema.json); an empty scan can never resolve to pass"
        )

    if any(fo.automatic_outcome == "block" for fo in finding_outcomes):
        return "block", None

    inconclusive = [fo for fo in finding_outcomes if fo.automatic_outcome == "inconclusive"]
    if inconclusive:
        reasons = {fo.inconclusive_reason for fo in inconclusive}
        if None in reasons:
            raise ValueError(
                "internal error: a FindingOutcome with automatic_outcome='inconclusive' has "
                "inconclusive_reason=None -- every inconclusive row (R5-R9) must carry a reason"
            )
        for candidate in INCONCLUSIVE_REASON_PRIORITY:
            if candidate in reasons:
                return "inconclusive", candidate
        raise ValueError(  # pragma: no cover - defensive; every reason this module emits is listed above
            f"unrecognized inconclusive_reason(s) {sorted(reasons)!r}; update INCONCLUSIVE_REASON_PRIORITY"
        )

    non_pass = [fo for fo in finding_outcomes if fo.automatic_outcome != "pass"]
    if non_pass:  # pragma: no cover - defensive; block/inconclusive already exhausted above
        raise ValueError(f"internal error: unexpected automatic_outcome value(s) in {non_pass!r}")

    return "pass", None
