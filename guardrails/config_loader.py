"""guardrails/config_loader.py

Loads and validates a SentinelGate guardrail-policy runtime config file
against ``guardrails/config.schema.json`` (Draft 2020-12), using the
``jsonschema`` package exactly like the existing contract tests at
``tests/unit/test_api_contract.py`` (``Draft202012Validator`` +
``FORMAT_CHECKER`` enabled explicitly -- see ``docs/api-contract.md``
Sec7's "enable format assertion explicitly" note; format assertion is
annotation-only by default under 2020-12 and a validator that doesn't opt
in will silently accept a malformed value).

Schema validation alone is not enough. Per ``guardrails/POLICY.md`` Sec8,
plain JSON Schema cannot express, and this loader must additionally
enforce at runtime:

  * that ``hitl.confidence_review_lower_bound <
    hitl.confidence_review_upper_bound`` (a cross-field numeric
    comparison);
  * that every field a schema ``default`` keyword merely *documents* (but
    does not substitute -- JSON Schema's ``default`` is annotation-only)
    is actually resolved to that documented value before any other
    guardrails module sees the config.

What this loader deliberately does NOT re-implement, because
``config.schema.json`` already does, structurally:

  * the image-level ceiling on every budget field (the schema's own
    ``maximum`` keywords are exactly POLICY.md Sec2.2's image ceiling --
    a value above it is a schema ``ValidationError``, i.e. already
    rejected, not silently clamped);
  * the image-level floor on ``hitl.confidence_review_upper_bound``
    (schema ``minimum: 0.7``);
  * pinning ``fail_safe.enabled``/``hitl.enabled`` to ``true`` whenever
    ``mode == "gate"`` (the schema's own conditional ``allOf``).

Run: python3 -m pytest guardrails/tests/test_config_loader.py -v
"""
from __future__ import annotations

import json
import pathlib
from typing import Any

from jsonschema import Draft202012Validator

_GUARDRAILS_DIR = pathlib.Path(__file__).resolve().parent
SCHEMA_PATH = _GUARDRAILS_DIR / "config.schema.json"
DEFAULT_CONFIG_PATH = _GUARDRAILS_DIR / "default_config.json"

FORMAT_CHECKER = Draft202012Validator.FORMAT_CHECKER


class ConfigValidationError(ValueError):
    """Raised when a guardrail-policy config fails schema or runtime
    validation. Carries every problem found, not just the first, so a
    misconfiguration is reported completely in one shot -- consistent
    with POLICY.md Sec2.2's fail-closed-and-surface-the-problem stance
    ("rejecting it surfaces the problem instead" of silently clamping).
    """

    def __init__(self, messages: list[str]):
        self.messages = list(messages)
        super().__init__(
            "invalid guardrail config:\n  - " + "\n  - ".join(self.messages)
            if self.messages
            else "invalid guardrail config"
        )


_schema_cache: dict[str, Any] | None = None


def load_schema() -> dict[str, Any]:
    """Load, meta-schema-check, and return ``config.schema.json`` (cached
    after the first call -- the file never changes during a process's
    lifetime).
    """
    global _schema_cache
    if _schema_cache is None:
        schema = json.loads(SCHEMA_PATH.read_text())
        Draft202012Validator.check_schema(schema)
        _schema_cache = schema
    return _schema_cache


def image_ceiling(*path: str) -> Any:
    """Read a single image-level ceiling (or any other node) straight out
    of ``config.schema.json`` by key path, so Python code never carries a
    second, hand-copied source of truth for a number the schema already
    states authoritatively (POLICY.md Sec2.2).

    Example:
        >>> image_ceiling("properties", "budgets", "properties",
        ...                "max_steps_per_agent", "maximum")
        50
    """
    node: Any = load_schema()
    for key in path:
        node = node[key]
    return node


def _resolve_defaults(instance: dict[str, Any]) -> dict[str, Any]:
    """Fill in every omitted-but-schema-"default"-annotated field per
    POLICY.md Sec8's closing bullet: "Phase 2's loader must explicitly
    resolve every omitted field to its documented default before use, not
    assume the schema did it." Every value substituted here is read
    straight from the schema's own ``default`` annotation via
    :func:`image_ceiling`, not re-typed by hand, so this function and the
    schema cannot silently drift apart.

    Returns a new dict; never mutates the caller's ``instance``.
    """
    cfg: dict[str, Any] = json.loads(json.dumps(instance))  # dependency-free deep copy

    budgets = cfg.setdefault("budgets", {})
    budgets.setdefault(
        "max_spend_usd_per_scan",
        image_ceiling("properties", "budgets", "properties", "max_spend_usd_per_scan", "default"),
    )

    llm_routing = cfg.setdefault("llm_routing", {})
    cloud_opt_in = llm_routing.setdefault("cloud_opt_in", {})
    cloud_opt_in.setdefault(
        "scope",
        image_ceiling(
            "properties", "llm_routing", "properties", "cloud_opt_in", "properties", "scope", "default"
        ),
    )
    cloud_opt_in.setdefault(
        "raw_content_tradeoff_acknowledged",
        image_ceiling(
            "properties",
            "llm_routing",
            "properties",
            "cloud_opt_in",
            "properties",
            "raw_content_tradeoff_acknowledged",
            "default",
        ),
    )

    hitl = cfg.setdefault("hitl", {})
    hitl.setdefault(
        "stale_after_seconds",
        image_ceiling("properties", "hitl", "properties", "stale_after_seconds", "default"),
    )
    hitl.setdefault(
        "mandatory_for_dynamic_agent_pass",
        image_ceiling(
            "properties", "hitl", "properties", "mandatory_for_dynamic_agent_pass", "default"
        ),
    )

    # prompt_injection_defense is entirely optional at the top level (not
    # in config.schema.json's top-level "required" list) -- an omitted
    # object still means every one of ITS fields' documented defaults
    # applies (POLICY.md Sec1.2/1.3), so resolve the whole object, not
    # just its fields, when absent.
    pid = cfg.setdefault("prompt_injection_defense", {})
    pid.setdefault(
        "max_observation_chars",
        image_ceiling("properties", "prompt_injection_defense", "properties", "max_observation_chars", "default"),
    )
    pid.setdefault(
        "ml_classifier_enabled",
        image_ceiling("properties", "prompt_injection_defense", "properties", "ml_classifier_enabled", "default"),
    )

    return cfg


def _check_runtime_invariants(cfg: dict[str, Any]) -> list[str]:
    """POLICY.md Sec8's cross-field checks that plain JSON Schema cannot
    portably express (no non-portable ``$data`` extension is relied on
    here). Returns a list of problem strings; an empty list means every
    runtime invariant this function knows about holds.
    """
    problems: list[str] = []
    hitl = cfg.get("hitl", {})
    lower = hitl.get("confidence_review_lower_bound")
    upper = hitl.get("confidence_review_upper_bound")
    if lower is not None and upper is not None and not (lower < upper):
        problems.append(
            "hitl.confidence_review_lower_bound must be strictly less than "
            f"hitl.confidence_review_upper_bound (got lower={lower!r}, upper={upper!r}) "
            "-- guardrails/POLICY.md Sec8"
        )
    return problems


def validate_config(instance: dict[str, Any]) -> list[str]:
    """Validate ``instance`` against ``config.schema.json`` plus the Sec8
    runtime invariants this loader additionally enforces. Returns a list
    of human-readable problem strings (empty == valid). Does not raise
    and does not resolve defaults -- see :func:`load_config_from_dict` /
    :func:`load_config` for the fail-closed, default-resolving entry
    points most callers want.
    """
    schema = load_schema()
    validator = Draft202012Validator(schema, format_checker=FORMAT_CHECKER)
    problems = [
        f"{err.message} (at {'/'.join(str(p) for p in err.absolute_path) or '<root>'})"
        for err in validator.iter_errors(instance)
    ]
    problems.extend(_check_runtime_invariants(instance))
    return problems


def load_config_from_dict(raw: dict[str, Any]) -> dict[str, Any]:
    """Validate (schema + Sec8 runtime invariants) and default-resolve an
    already-parsed config dict. Raises :class:`ConfigValidationError`
    (fail-closed) on any problem; never returns a partially-valid or
    partially-defaulted config.
    """
    problems = validate_config(raw)
    if problems:
        raise ConfigValidationError(problems)

    resolved = _resolve_defaults(raw)

    # Re-validate the resolved config: default-resolution must never
    # itself produce something schema- or runtime-invalid. This should be
    # unreachable in practice (it would mean a bug in _resolve_defaults,
    # not a real-world misconfiguration) -- kept as a defensive, fail-loud
    # safety net rather than a silently-trusted invariant, consistent with
    # this module's role as the most safety-critical code in the project.
    post_problems = validate_config(resolved)
    if post_problems:  # pragma: no cover - defensive; should be unreachable
        raise ConfigValidationError(
            [f"internal error: default-resolved config became invalid: {p}" for p in post_problems]
        )
    return resolved


def load_config(path: str | pathlib.Path = DEFAULT_CONFIG_PATH) -> dict[str, Any]:
    """Load, validate, and default-resolve a guardrail-policy config file
    from disk. Defaults to ``guardrails/default_config.json`` when no
    path is given.
    """
    raw = json.loads(pathlib.Path(path).read_text())
    return load_config_from_dict(raw)
