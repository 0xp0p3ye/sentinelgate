"""guardrails/llm_routing.py

Enforces guardrails/POLICY.md Sec5's two-tier BYOK cloud-routing model at
a single chokepoint (per Sec5's own "Enforcement point" note: the LLM
provider abstraction in ``llm/`` -- individual agents never choose their
own provider).

Two independently-gated tiers (Sec5.2):

  1. **Planning/control tier** -- locally-extracted, redacted, structured
     fields only (status codes, booleans, agent names, elapsed time);
     never raw response bodies. May route to a BYOK cloud provider if
     the deployed guardrail-policy's ``llm_routing.cloud_opt_in.enabled``
     is true.
  2. **Raw/hostile-content tier** -- raw target HTTP response bodies,
     raw RAG-retrieved documents. May ONLY route to cloud when BOTH the
     general cloud opt-in AND a separate raw-content acknowledgment are
     true -- and, implemented here as five independent conditions, not
     three, because there are genuinely two layers (the operator's
     deployed policy ceiling, and the caller's per-request ask) each
     independently carrying the same two sub-switches (scope,
     acknowledgment): policy.enabled, policy.scope ==
     "planning_and_raw_content", policy.raw_content_tradeoff_acknowledged,
     request.scope == "planning_and_raw_content", and
     request.raw_content_tradeoff_acknowledged must ALL be true. An
     absent/unconfigured policy is treated as "cloud not enabled at all"
     (fail-safe default, Sec5.1), never as silent permission to honor
     whatever the request asks for.

Run: python3 -m pytest guardrails/tests/test_llm_routing.py -v
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

VALID_TIERS = frozenset({"planning", "raw_hostile_content"})
VALID_PROVIDERS = frozenset({"local", "openai", "anthropic"})
VALID_SCOPES = frozenset({"planning_only", "planning_and_raw_content"})


class RoutingPolicyViolation(ValueError):
    """A request asked to route content somewhere guardrails/POLICY.md
    Sec5's rules -- as configured by the operator's own deployed
    guardrail-policy ``llm_routing.cloud_opt_in`` -- do not allow. Always
    a reject, never a silent downgrade: a caller that wants
    graceful-fallback-to-local behavior instead of an exception should
    catch this and re-route to local itself; this function does not
    guess that is what is wanted.
    """


def _field(obj: Any, name: str, default: Any = None) -> Any:
    """Read `name` off `obj`, which may be a plain dict (as parsed from a
    JSON request/config body) or any object exposing it as an attribute
    -- "an LlmConfig-like object", per this module's brief, deliberately
    not pinned to one concrete type.
    """
    if obj is None:
        return default
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


@dataclass(frozen=True)
class RoutingDecision:
    """Result of :func:`route_content`."""

    content_tier: str  # "planning" | "raw_hostile_content"
    provider_used: str  # "local" | "openai" | "anthropic" -- the ACTUAL provider this content is sent to
    cloud_opt_in_scope: str  # "planning_only" | "planning_and_raw_content" -- ceiling in effect for this decision
    acknowledged_at: Optional[str]  # set only when raw content actually routed to cloud


def route_content(
    llm_config: Any,
    content_tier: str,
    policy_cloud_opt_in: Optional[Any] = None,
    acknowledged_at: Optional[str] = None,
) -> RoutingDecision:
    """Decide which actual provider `content_tier`-tagged content is
    allowed to route to, per POLICY.md Sec5.1-5.2's exact rules.

    Parameters
    ----------
    llm_config:
        The per-request ask: an object or dict with ``provider``
        (default "local"), ``scope`` (default "planning_only"), and
        ``raw_content_tradeoff_acknowledged`` (default False) fields --
        matching api/openapi.yaml's ``LlmConfig``.
    content_tier:
        "planning" | "raw_hostile_content".
    policy_cloud_opt_in:
        The DEPLOYED guardrail-policy's own ceiling: an object or dict
        with ``enabled`` (default False), ``provider``, ``scope``
        (default "planning_only"), and
        ``raw_content_tradeoff_acknowledged`` (default False) fields --
        matching ``config.schema.json``'s
        ``llm_routing.cloud_opt_in``. Required input, not
        optional-and-ignored: ``None`` means "cloud not configured at
        all" (``enabled=False``), the same fail-safe default as
        POLICY.md Sec5.1 ("zero-config, zero-cost, zero-leak"), never
        "permit whatever the request asks for."
    acknowledged_at:
        The real timestamp the raw-content tradeoff acknowledgment was
        actually recorded, if routing raw content to cloud is about to
        happen. NOT synthesized from the current time by this function
        -- see POLICY.md Sec5.3: the evidence report must record when
        the acknowledgment was actually made, not when this routing
        decision happened to be evaluated.

    Raises
    ------
    RoutingPolicyViolation
        If the request asks for a non-local provider the deployed
        policy does not allow at all (``policy.enabled=False``, or a
        provider mismatch against ``policy.provider``) -- rejected,
        never silently honored.
    ValueError
        On a malformed ``content_tier``/``provider``, or if raw content
        would route to cloud but no ``acknowledged_at`` was supplied.
    """
    if content_tier not in VALID_TIERS:
        raise ValueError(f"content_tier must be one of {sorted(VALID_TIERS)}, got {content_tier!r}")

    requested_provider = _field(llm_config, "provider", "local") or "local"
    if requested_provider not in VALID_PROVIDERS:
        raise ValueError(
            f"llm_config.provider must be one of {sorted(VALID_PROVIDERS)}, got {requested_provider!r}"
        )
    request_scope = _field(llm_config, "scope", "planning_only") or "planning_only"
    request_ack = bool(_field(llm_config, "raw_content_tradeoff_acknowledged", False))

    policy_enabled = bool(_field(policy_cloud_opt_in, "enabled", False))
    policy_provider = _field(policy_cloud_opt_in, "provider", None)
    policy_scope = _field(policy_cloud_opt_in, "scope", "planning_only") or "planning_only"
    policy_ack = bool(_field(policy_cloud_opt_in, "raw_content_tradeoff_acknowledged", False))

    wants_cloud = requested_provider != "local"

    if wants_cloud:
        if not policy_enabled:
            raise RoutingPolicyViolation(
                f"llm_config.provider={requested_provider!r} requested but the deployed "
                "guardrail-policy has llm_routing.cloud_opt_in.enabled=false -- POLICY.md "
                "Sec5.1's default (local-only, zero-config) cannot be overridden by a "
                "per-request ask alone"
            )
        if policy_provider is not None and requested_provider != policy_provider:
            raise RoutingPolicyViolation(
                f"llm_config.provider={requested_provider!r} does not match the deployed "
                f"guardrail-policy's configured llm_routing.cloud_opt_in.provider={policy_provider!r}"
            )

    if content_tier == "planning":
        if wants_cloud and policy_enabled:
            return RoutingDecision(
                content_tier=content_tier,
                provider_used=requested_provider,
                cloud_opt_in_scope=request_scope,
                acknowledged_at=None,
            )
        return RoutingDecision(
            content_tier=content_tier, provider_used="local", cloud_opt_in_scope="planning_only", acknowledged_at=None
        )

    # content_tier == "raw_hostile_content": per Sec5.2, FIVE independent
    # switches must all be true -- the policy's own enabled/scope/ack
    # ceiling, AND the request's own scope/ack ask. Any one being false
    # means local-only for this content, full stop.
    raw_allowed = (
        wants_cloud
        and policy_enabled
        and policy_scope == "planning_and_raw_content"
        and policy_ack
        and request_scope == "planning_and_raw_content"
        and request_ack
    )
    if raw_allowed:
        if not acknowledged_at:
            raise ValueError(
                "routing raw_hostile_content to a non-local provider requires a non-empty "
                "acknowledged_at timestamp (POLICY.md Sec5.3) -- this function does not "
                "synthesize one from the current time; the caller must supply the real time "
                "the raw_content_tradeoff_acknowledged flag was actually set"
            )
        return RoutingDecision(
            content_tier=content_tier,
            provider_used=requested_provider,
            cloud_opt_in_scope="planning_and_raw_content",
            acknowledged_at=acknowledged_at,
        )
    return RoutingDecision(
        content_tier=content_tier, provider_used="local", cloud_opt_in_scope="planning_only", acknowledged_at=None
    )


def to_llm_routing_used(decision: RoutingDecision) -> dict[str, Any]:
    """Shape a ``raw_hostile_content``-tier :class:`RoutingDecision` into
    exactly api/evidence_report.schema.json's ``LlmRun.llm_routing_used``
    object: ``{"raw_content_provider": ..., "cloud_opt_in_scope": ...,
    "acknowledged_at": ...?}``.

    ``acknowledged_at`` is OMITTED entirely (never set to ``null``) when
    the decision did not route to cloud: the schema's
    ``additionalProperties: false`` rejects unexpected keys, and its
    ``acknowledged_at`` field is a ``string``/``date-time``, which a
    ``null`` value fails -- "omit when not applicable" is the only
    schema-valid representation, not "include and set to None".
    """
    if decision.content_tier != "raw_hostile_content":
        raise ValueError(
            "to_llm_routing_used() only makes sense for a raw_hostile_content-tier "
            "RoutingDecision (api/evidence_report.schema.json's llm_routing_used is "
            f"specifically about which provider received RAW content); got "
            f"content_tier={decision.content_tier!r}"
        )
    result: dict[str, Any] = {
        "raw_content_provider": decision.provider_used,
        "cloud_opt_in_scope": decision.cloud_opt_in_scope,
    }
    if decision.acknowledged_at is not None:
        result["acknowledged_at"] = decision.acknowledged_at
    return result
