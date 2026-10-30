"""guardrails -- SentinelGate's guardrail runtime package.

The most safety-critical code in the project. Implements, in Python,
exactly what guardrails/POLICY.md specifies (the frozen design document)
against guardrails/config.schema.json (the frozen config shape). Neither
of those two files, nor guardrails/risk_table.md, is modified by this
package -- this package is additive code living alongside them.

Submodules
----------
config_loader
    Loads and validates a runtime config file against
    ``config.schema.json``, and resolves every annotation-only
    ``default`` the schema itself does not substitute (POLICY.md Sec8).
budgets
    ``BudgetTracker`` -- per-agent/per-scan step/token/wall-clock/spend
    ceilings, bounded retries, and the Sec2.2 three-layer override
    precedence (for both budgets and the two confidence bounds).
allowlist
    The target allowlist: ``resolve_target`` (Sec3.1, by ``target_id``)
    and ``check_target`` (Sec3.2/3.3, network-layer re-enforcement by
    resolved IP).
outcome
    ``evaluate_finding`` -- the full R1-R9 procedure from POLICY.md
    Sec6.1 -- and ``aggregate_scan_verdict`` (Sec2.5).
prompt_injection
    ``wrap_observation`` / ``neutralize_delimiter_injection`` (Sec1.1-1.2)
    and the currently-disabled Sec1.3 ML-classifier hook point.
llm_routing
    ``route_content`` -- the two-tier BYOK cloud-routing model
    (Sec5.1-5.2) -- and ``to_llm_routing_used``.

Run the full test suite: python3 -m pytest guardrails/tests -v
"""
from __future__ import annotations

from .allowlist import (
    AllowlistDecision,
    AllowlistEntry,
    check_target,
    load_allowlist,
    parse_allowlist_entries,
    resolve_target,
    validate_allowlist_entries,
)
from .budgets import (
    OPENAPI_TO_POLICY_BUDGET_FIELD,
    BudgetBreach,
    BudgetError,
    BudgetExceededError,
    BudgetTracker,
    PolicyPrecedenceViolation,
    StepRetriesExhaustedError,
    resolve_budget_override,
    resolve_confidence_bounds,
)
from .config_loader import (
    DEFAULT_CONFIG_PATH,
    SCHEMA_PATH,
    ConfigValidationError,
    image_ceiling,
    load_config,
    load_config_from_dict,
    load_schema,
    validate_config,
)
from .llm_routing import (
    VALID_PROVIDERS,
    VALID_SCOPES,
    VALID_TIERS,
    RoutingDecision,
    RoutingPolicyViolation,
    route_content,
    to_llm_routing_used,
)
from .outcome import (
    INCONCLUSIVE_REASON_PRIORITY,
    R7_INCONCLUSIVE_REASON,
    SYSTEM_FAILURE_REASONS,
    FindingOutcome,
    aggregate_scan_verdict,
    evaluate_finding,
)
from .prompt_injection import (
    DEFAULT_MAX_OBSERVATION_CHARS,
    ESCAPE_MARKER,
    ObservationEnvelope,
    ScreeningResult,
    neutralize_delimiter_injection,
    screen_for_prompt_injection,
    wrap_observation,
)

__all__ = [
    # config_loader
    "ConfigValidationError",
    "load_schema",
    "image_ceiling",
    "validate_config",
    "load_config_from_dict",
    "load_config",
    "SCHEMA_PATH",
    "DEFAULT_CONFIG_PATH",
    # budgets
    "PolicyPrecedenceViolation",
    "BudgetBreach",
    "BudgetError",
    "BudgetExceededError",
    "StepRetriesExhaustedError",
    "resolve_budget_override",
    "resolve_confidence_bounds",
    "BudgetTracker",
    "OPENAPI_TO_POLICY_BUDGET_FIELD",
    # allowlist
    "AllowlistEntry",
    "AllowlistDecision",
    "validate_allowlist_entries",
    "parse_allowlist_entries",
    "load_allowlist",
    "resolve_target",
    "check_target",
    # outcome
    "FindingOutcome",
    "evaluate_finding",
    "aggregate_scan_verdict",
    "SYSTEM_FAILURE_REASONS",
    "R7_INCONCLUSIVE_REASON",
    "INCONCLUSIVE_REASON_PRIORITY",
    # prompt_injection
    "ObservationEnvelope",
    "ScreeningResult",
    "wrap_observation",
    "neutralize_delimiter_injection",
    "screen_for_prompt_injection",
    "DEFAULT_MAX_OBSERVATION_CHARS",
    "ESCAPE_MARKER",
    # llm_routing
    "RoutingDecision",
    "RoutingPolicyViolation",
    "route_content",
    "to_llm_routing_used",
    "VALID_TIERS",
    "VALID_PROVIDERS",
    "VALID_SCOPES",
]
