"""evaluation -- SentinelGate's Juice Shop challenge-scoring package.

Plain Python data + pure functions, no network calls except the one
clearly-isolated helper that makes one (``scorer.fetch_challenges``).
Built as this project's real evaluation harness against the owner-set
success criterion ("detect at least 90% of OWASP Juice Shop's own
SQLi/XSS/upload-traversal-tagged challenges, checked via Juice Shop's
own challenge-tracking API") -- not a one-off script.

See ``scorer``'s own module docstring for the full write-up: what was
built, what was verified empirically against the real, running
pinned-version container and the real upstream source at the same tag,
and every honest gap found along the way.

Quick start for a later ``evaluation/run_benchmark.py``::

    from evaluation.scorer import fetch_challenges, score_run, static_coverage_summary

    before = fetch_challenges("http://juice-shop:3000")
    # ... run the orchestrator/agents (owned by other agents this round) ...
    after = fetch_challenges("http://juice-shop:3000")
    run_result = score_run(before, after)
    print(run_result.as_dict())
    print(static_coverage_summary().as_dict())
"""

from .scorer import (
    ChallengeMapping,
    CoverageSummary,
    DENOMINATOR_DISCREPANCIES_FOUND,
    IN_SCOPE_CHALLENGES,
    IN_SCOPE_DENOMINATOR,
    MappingStatus,
    RCE_TRACKED_SEPARATELY,
    RunScore,
    VulnClass,
    diff_solved,
    fetch_challenges,
    get_mapping,
    score_run,
    static_coverage_summary,
)

__all__ = [
    "ChallengeMapping",
    "CoverageSummary",
    "DENOMINATOR_DISCREPANCIES_FOUND",
    "IN_SCOPE_CHALLENGES",
    "IN_SCOPE_DENOMINATOR",
    "MappingStatus",
    "RCE_TRACKED_SEPARATELY",
    "RunScore",
    "VulnClass",
    "diff_solved",
    "fetch_challenges",
    "get_mapping",
    "score_run",
    "static_coverage_summary",
]
