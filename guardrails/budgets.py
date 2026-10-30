"""guardrails/budgets.py

Enforces guardrails/POLICY.md Sec2 (step / token / wall-clock / spend
budgets and the circuit breaker):

  * per-agent and per-scan ceilings for steps, tokens, wall-clock seconds,
    and (scan-only) USD spend;
  * bounded retries (``max_retries_per_step``, default 2), counted fully
    against the same budgets a fresh step would consume -- never a free
    pass (Sec2.1: "retries count against the same step's budget, not
    free");
  * the three-layer precedence chain from Sec2.2: image ceiling >=
    guardrail-policy config >= per-request override. A per-request value
    above the loaded policy's ceiling is REJECTED, never clamped. Note:
    several ``config.schema.json`` field *descriptions* say "clamped" --
    that wording is stale/contradicts POLICY.md Sec2.2's explicit
    "rejecting it surfaces the problem instead [of clamping]" rule and
    this module's own instructions; this module implements reject, and
    the stale wording is flagged in this project's to-do.md rather than
    silently "fixed" inside the frozen schema file.
  * Sec2.2's mirror-image chain for the two confidence bounds
    (``confidence_threshold`` / ``confidence_review_floor``), where the
    inequality direction is reversed: raising is stricter and always
    allowed; a request may not lower either bound below the
    guardrail-policy value.

On ANY breach (steps, tokens, wall-clock, spend; per-agent or per-scan;
including a step exhausting its retries) this tracker's state resolves to
exactly ``inconclusive_reason = "budget_exhausted"``, matching the
``InconclusiveReason`` enum in ``api/evidence_report.schema.json`` -- see
``BudgetBreach.inconclusive_reason`` and the note on wall-clock breaches
below. Never a silent retry-forever: once breached, every further call
for the breached scope keeps raising.

Known, plainly-stated CONFLICT, not a reconciled reading: a per-agent or
per-scan WALL-CLOCK breach is reported as ``budget_exhausted`` here, per
this module's own brief ("per-agent and per-scan step/token/wall-clock
ceilings ... the tracker's state must resolve to exactly
inconclusive_reason = budget_exhausted ... never a silent retry-forever").
But ``api/evidence_report.schema.json``'s own ``InconclusiveReason`` enum
description says plainly: ``timeout = max_wall_clock_seconds was exceeded
before a verdict was reached`` -- i.e. the schema's own words say a
wall-clock breach should be ``timeout``, not ``budget_exhausted``. This
module follows the brief given to it (``budget_exhausted``, uniformly,
for every ceiling it owns including wall-clock) rather than the schema's
text for this one value, and does not claim the two readings agree --
they do not. Both choices are fail-closed (every value in that enum maps
to CLI exit code 2/block either way), so this conflict does not change
what a consumer DOES, only which string it logs/reports as why. Flagged
as its own item in this project's to-do.md for an owner decision on which
document's wording should actually change, not silently decided here.

Run: python3 -m pytest guardrails/tests/test_budgets.py -v
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from . import config_loader

# ---------------------------------------------------------------------------
# openapi.yaml's ScanCreateRequest.Budget field names -> this policy's
# config.schema.json budgets field names. Budget is scan-aggregate only --
# it has no per-agent concept at all (POLICY.md Sec2.2/4.3(d)).
# ---------------------------------------------------------------------------
OPENAPI_TO_POLICY_BUDGET_FIELD: dict[str, str] = {
    "max_steps": "max_steps_per_scan",
    "max_tokens": "max_tokens_per_scan",
    "max_wall_clock_seconds": "max_wallclock_seconds_per_scan",
    "max_spend_usd": "max_spend_usd_per_scan",
}

_SYSTEM_FAILURE_INCONCLUSIVE_REASON = "budget_exhausted"


class PolicyPrecedenceViolation(ValueError):
    """A value at one layer of POLICY.md Sec2.2's three-layer precedence
    chain (image ceiling >= guardrail-policy config >= per-request
    override, or the reversed-direction chain for the two confidence
    bounds) asked for something looser than the layer above it allows.
    Always a reject, never a clamp.
    """


@dataclass(frozen=True)
class BudgetBreach:
    """Describes exactly which ceiling was exceeded. ``inconclusive_reason``
    is always ``"budget_exhausted"`` (POLICY.md Sec2.4/4; see module
    docstring for the wall-clock/``timeout`` naming note) -- kept as an
    explicit field, rather than a bare string literal scattered through
    calling code, specifically so a caller constructing an
    ``api/evidence_report.schema.json`` Finding/report can read it
    straight off this object.
    """

    scope: str  # "agent" | "scan"
    agent_id: Optional[str]
    dimension: str  # "steps" | "tokens" | "wallclock_seconds" | "spend_usd" | "retries"
    limit: float
    used: float
    inconclusive_reason: str = _SYSTEM_FAILURE_INCONCLUSIVE_REASON


class BudgetError(RuntimeError):
    """Base class for every error this module raises for an actual budget
    breach (as opposed to a config-shape problem, which raises
    ``PolicyPrecedenceViolation``/``ValueError`` instead).
    """


class BudgetExceededError(BudgetError):
    """A ceiling this tracker owns was exceeded. ``.breach`` carries the
    full detail; ``.breach.inconclusive_reason`` is always
    ``"budget_exhausted"``.
    """

    def __init__(self, breach: BudgetBreach):
        self.breach = breach
        super().__init__(
            f"budget exceeded: scope={breach.scope} agent_id={breach.agent_id} "
            f"dimension={breach.dimension} used={breach.used} limit={breach.limit} "
            f"-> inconclusive_reason={breach.inconclusive_reason}"
        )


class StepRetriesExhaustedError(BudgetExceededError):
    """A single step exhausted its ``max_retries_per_step`` allotment
    without succeeding. POLICY.md Sec2.1: "a step that still fails after
    2 retries ends the agent's turn for that step and moves to
    budget-breach handling" -- modeled as a ``BudgetExceededError``
    subclass so a caller that only catches the base class still catches
    this, while a caller that wants to distinguish "ran out of retries on
    one step" from "hit a numeric ceiling" can catch this subclass
    specifically. ``.breach.inconclusive_reason`` is still
    ``"budget_exhausted"`` either way -- the task's own instruction groups
    bounded retries under "budget", not as a separate outcome.
    """


# ---------------------------------------------------------------------------
# Sec2.2 precedence resolution (pure functions, no tracker state needed)
# ---------------------------------------------------------------------------
def resolve_budget_override(
    policy_budgets: dict[str, Any],
    request_override: Optional[dict[str, Any]],
) -> dict[str, Any]:
    """POLICY.md Sec2.2/4.3(d): ``api/openapi.yaml``'s
    ``ScanCreateRequest.budget`` fields (``max_steps``, ``max_tokens``,
    ``max_wall_clock_seconds``, ``max_spend_usd`` -- all scan-aggregate)
    are a caller-supplied, per-request override one layer *below* the
    loaded guardrail-policy config. A request value above the policy's
    own ceiling for that field is REJECTED (raises
    ``PolicyPrecedenceViolation``), never silently clamped down to the
    ceiling.

    Returns the EFFECTIVE scan-aggregate ceilings dict, keyed by this
    policy's own field names (``max_steps_per_scan``, ``max_tokens_per_scan``,
    ``max_wallclock_seconds_per_scan``, ``max_spend_usd_per_scan``): the
    request's value where supplied and valid, else the policy's own
    value.
    """
    effective = {
        "max_steps_per_scan": policy_budgets["max_steps_per_scan"],
        "max_tokens_per_scan": policy_budgets["max_tokens_per_scan"],
        "max_wallclock_seconds_per_scan": policy_budgets["max_wallclock_seconds_per_scan"],
        "max_spend_usd_per_scan": policy_budgets.get("max_spend_usd_per_scan", 1.00),
    }
    if not request_override:
        return effective

    unknown = set(request_override) - set(OPENAPI_TO_POLICY_BUDGET_FIELD)
    if unknown:
        raise ValueError(
            f"unknown Budget override field(s) {sorted(unknown)!r}; "
            f"valid fields are {sorted(OPENAPI_TO_POLICY_BUDGET_FIELD)!r}"
        )

    for openapi_field, policy_field in OPENAPI_TO_POLICY_BUDGET_FIELD.items():
        if openapi_field not in request_override or request_override[openapi_field] is None:
            continue
        requested = request_override[openapi_field]
        ceiling = effective[policy_field]
        if requested > ceiling:
            raise PolicyPrecedenceViolation(
                f"request budget.{openapi_field}={requested!r} exceeds the loaded "
                f"guardrail-policy ceiling {policy_field}={ceiling!r} "
                "(guardrails/POLICY.md Sec2.2/4.3(d): reject, never clamp)"
            )
        effective[policy_field] = requested
    return effective


def resolve_confidence_bounds(
    policy_hitl: dict[str, Any],
    request_confidence_threshold: Optional[float] = None,
    request_confidence_review_floor: Optional[float] = None,
) -> dict[str, float]:
    """POLICY.md Sec2.2's chain, mirrored for confidence: the inequality
    is reversed vs. budgets. A request may only set
    ``confidence_threshold`` / ``confidence_review_floor`` AT OR ABOVE the
    guardrail-policy value -- raising is stricter and always allowed;
    lowering is the tamper direction and is REJECTED, never clamped
    (POLICY.md Sec4.3(d)).

    Returns ``{"confidence_threshold": ..., "confidence_review_lower_bound": ...}``,
    the resolved pair ``outcome.evaluate_finding`` should be called with.
    """
    policy_threshold = policy_hitl["confidence_review_upper_bound"]
    policy_floor = policy_hitl["confidence_review_lower_bound"]

    effective_threshold = policy_threshold
    if request_confidence_threshold is not None:
        if request_confidence_threshold < policy_threshold:
            raise PolicyPrecedenceViolation(
                f"request confidence_threshold={request_confidence_threshold!r} is below the "
                f"guardrail-policy floor hitl.confidence_review_upper_bound={policy_threshold!r} "
                "-- lowering it is the tamper direction (POLICY.md Sec2.2/4.3(d)); reject, never clamp"
            )
        effective_threshold = request_confidence_threshold

    effective_floor = policy_floor
    if request_confidence_review_floor is not None:
        if request_confidence_review_floor < policy_floor:
            raise PolicyPrecedenceViolation(
                f"request confidence_review_floor={request_confidence_review_floor!r} is below the "
                f"guardrail-policy value hitl.confidence_review_lower_bound={policy_floor!r} "
                "-- lowering it is the tamper direction (POLICY.md Sec2.2/4.3(d)); reject, never clamp"
            )
        effective_floor = request_confidence_review_floor

    if not (effective_floor < effective_threshold):
        raise ValueError(
            f"resolved confidence_review_floor={effective_floor!r} must be strictly less than "
            f"resolved confidence_threshold={effective_threshold!r} (POLICY.md Sec8)"
        )
    return {
        "confidence_threshold": effective_threshold,
        "confidence_review_lower_bound": effective_floor,
    }


_IMAGE_CEILING_FIELDS = (
    "max_steps_per_agent",
    "max_steps_per_scan",
    "max_retries_per_step",
    "max_tokens_per_agent",
    "max_tokens_per_scan",
    "max_wallclock_seconds_per_agent",
    "max_wallclock_seconds_per_scan",
)


def _assert_within_image_ceilings(policy_budgets: dict[str, Any]) -> None:
    """Defense in depth, independent of config_loader's schema-level
    check: verify the loaded policy itself does not exceed the
    image-level ceiling baked into config.schema.json's own ``maximum``
    keywords, in case a ``BudgetTracker`` is ever constructed from a
    hand-built dict that skipped ``config_loader.load_config``.
    """
    for field_name in _IMAGE_CEILING_FIELDS:
        if field_name not in policy_budgets:
            continue
        ceiling = config_loader.image_ceiling(
            "properties", "budgets", "properties", field_name, "maximum"
        )
        value = policy_budgets[field_name]
        if value > ceiling:
            raise PolicyPrecedenceViolation(
                f"guardrail-policy budgets.{field_name}={value!r} exceeds the image-level "
                f"ceiling {ceiling!r} from config.schema.json (POLICY.md Sec2.2) -- this should "
                "already have been rejected by config_loader.load_config; this check is a "
                "defense-in-depth backstop, not the primary enforcement point"
            )


@dataclass
class _AgentUsage:
    steps: int = 0
    tokens: int = 0
    start_time: Optional[float] = None
    retries_for_current_step: int = 0
    breached: bool = False
    last_breach: Optional[BudgetBreach] = None


class BudgetTracker:
    """Enforces guardrails/POLICY.md Sec2 for one scan. See module
    docstring for the full behavior contract.
    """

    def __init__(
        self,
        policy_budgets: dict[str, Any],
        request_override: Optional[dict[str, Any]] = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        _assert_within_image_ceilings(policy_budgets)
        self._policy = policy_budgets
        self._effective_scan = resolve_budget_override(policy_budgets, request_override)
        self._clock = clock
        # Started eagerly here, not left None until a caller remembers to
        # call start_scan(): a scan-level wall-clock ceiling that silently
        # never engages because start_scan() was never called is exactly
        # the fail-OPEN failure mode this module exists to prevent.
        # start_scan() remains available to explicitly (re)anchor the
        # clock at a more precise moment (e.g. after async setup).
        self._scan_start: Optional[float] = self._clock()
        self._scan_steps = 0
        self._scan_tokens = 0
        self._scan_spend = 0.0
        self._agents: dict[str, _AgentUsage] = {}
        self._scan_breach: Optional[BudgetBreach] = None

    # -- lifecycle --------------------------------------------------------
    def start_scan(self) -> None:
        self._scan_start = self._clock()

    def start_agent(self, agent_id: str) -> None:
        self._agents[agent_id] = _AgentUsage(start_time=self._clock())

    # -- usage --------------------------------------------------------------
    def record_step(
        self,
        agent_id: str,
        tokens: int = 0,
        spend_usd: float = 0.0,
        is_retry: bool = False,
    ) -> None:
        """Record one step attempt (or retry of the current logical step)
        for ``agent_id``.

        Raises ``StepRetriesExhaustedError`` if ``is_retry`` and this
        logical step has already used its ``max_retries_per_step``
        allotment. Raises ``BudgetExceededError`` if recording this
        attempt would breach any ceiling this tracker tracks. Every
        attempt -- including retries -- is counted fully against
        steps/tokens (POLICY.md Sec2.1: "not free"); call with
        ``is_retry=False`` to start a new logical step, which resets the
        per-step retry counter.
        """
        self._raise_if_already_breached(agent_id)
        agent = self._agents.setdefault(agent_id, _AgentUsage(start_time=self._clock()))

        if is_retry:
            agent.retries_for_current_step += 1
            max_retries = self._policy["max_retries_per_step"]
            if agent.retries_for_current_step > max_retries:
                breach = BudgetBreach(
                    scope="agent",
                    agent_id=agent_id,
                    dimension="retries",
                    limit=max_retries,
                    used=agent.retries_for_current_step,
                )
                self._mark_breach(agent_id, breach)
                raise StepRetriesExhaustedError(breach)
        else:
            agent.retries_for_current_step = 0

        agent.steps += 1
        agent.tokens += tokens
        self._scan_steps += 1
        self._scan_tokens += tokens
        self._scan_spend += spend_usd

        self._check_all_ceilings(agent_id)

    def check_wallclock(self, agent_id: Optional[str] = None) -> None:
        """Explicit wall-clock check, callable at any time (e.g. an
        orchestrator polling loop) without waiting for the next
        ``record_step`` call. Raises ``BudgetExceededError`` if over.
        """
        self._raise_if_already_breached(agent_id)
        if agent_id is not None and agent_id not in self._agents:
            self.start_agent(agent_id)
        self._check_all_ceilings(agent_id)

    # -- introspection ------------------------------------------------------
    def is_breached(self, agent_id: Optional[str] = None) -> bool:
        if self._scan_breach is not None:
            return True
        if agent_id is not None:
            agent = self._agents.get(agent_id)
            return bool(agent and agent.breached)
        return False

    def breach(self, agent_id: Optional[str] = None) -> Optional[BudgetBreach]:
        if self._scan_breach is not None:
            return self._scan_breach
        if agent_id is not None:
            agent = self._agents.get(agent_id)
            if agent is not None and agent.breached:
                return agent.last_breach
        return None

    def usage(self) -> dict[str, Any]:
        """Scan-aggregate usage, shaped exactly like
        ``api/evidence_report.schema.json``'s ``BudgetUsage`` object.
        """
        now = self._clock()
        wallclock = (now - self._scan_start) if self._scan_start is not None else 0.0
        return {
            "steps_used": self._scan_steps,
            "tokens_used": self._scan_tokens,
            "wall_clock_seconds_used": wallclock,
            "spend_usd_used": self._scan_spend,
        }

    # -- internals ------------------------------------------------------
    def _check_all_ceilings(self, agent_id: Optional[str]) -> None:
        """Check every ceiling this tracker can evaluate right now.

        ``agent_id=None`` means "scan-level only" -- the shape
        ``check_wallclock(None)`` needs for an orchestrator polling loop
        with no specific agent in mind (e.g. detecting that the whole
        scan has been silently hung/paused -- ISOLATION.md Sec5:
        ``docker pause`` never hands the caller an error, only a silent
        timeout, so something has to poll). Does NOT look up
        ``self._agents[agent_id]`` unconditionally -- doing so used to
        raise ``KeyError`` for ``agent_id=None`` or an agent that was
        never started.
        """
        now = self._clock()

        checks: list[tuple[str, Optional[str], str, float, float]] = [
            ("scan", None, "steps", self._scan_steps, self._effective_scan["max_steps_per_scan"]),
            ("scan", None, "tokens", self._scan_tokens, self._effective_scan["max_tokens_per_scan"]),
            ("scan", None, "spend_usd", self._scan_spend, self._effective_scan["max_spend_usd_per_scan"]),
        ]
        if self._scan_start is not None:
            checks.append(
                (
                    "scan",
                    None,
                    "wallclock_seconds",
                    now - self._scan_start,
                    self._effective_scan["max_wallclock_seconds_per_scan"],
                )
            )

        agent = self._agents.get(agent_id) if agent_id is not None else None
        if agent is not None:
            checks.append(("agent", agent_id, "steps", agent.steps, self._policy["max_steps_per_agent"]))
            checks.append(("agent", agent_id, "tokens", agent.tokens, self._policy["max_tokens_per_agent"]))
            if agent.start_time is not None:
                checks.append(
                    (
                        "agent",
                        agent_id,
                        "wallclock_seconds",
                        now - agent.start_time,
                        self._policy["max_wallclock_seconds_per_agent"],
                    )
                )

        for scope, a_id, dimension, used, limit in checks:
            if used > limit:
                breach = BudgetBreach(scope=scope, agent_id=a_id, dimension=dimension, limit=limit, used=used)
                self._mark_breach(agent_id, breach)
                raise BudgetExceededError(breach)

    def _mark_breach(self, triggering_agent_id: Optional[str], breach: BudgetBreach) -> None:
        agent = self._agents.get(triggering_agent_id) if triggering_agent_id is not None else None
        if agent is not None:
            agent.breached = True
            agent.last_breach = breach
        if breach.scope == "scan":
            # A scan-level breach trips the circuit breaker for the whole
            # scan (POLICY.md Sec2.5), not just the agent that tipped it
            # over -- every other agent's next call will also raise.
            self._scan_breach = breach

    def _raise_if_already_breached(self, agent_id: Optional[str]) -> None:
        if self._scan_breach is not None:
            raise BudgetExceededError(self._scan_breach)
        if agent_id is not None:
            agent = self._agents.get(agent_id)
            if agent is not None and agent.breached and agent.last_breach is not None:
                raise BudgetExceededError(agent.last_breach)
