"""SentinelGate payload/technique library -- uniform entry point.

Plain Python data + pure functions. Nothing in this package makes a
network call, opens a socket, or imports an LLM/HTTP client library; it
exists to be imported by the (separately-built) LLM-driven agent runtime,
which renders a chosen ``PayloadTemplate`` against a real canary and
actually sends it.

Quick start for that runtime::

    from agents.payloads import get_payloads, render_payload, generate_canary

    canary = generate_canary()
    for template in get_payloads("sqli"):
        if "dvwa" not in template.applicable_targets:
            continue
        request = render_payload(template, canary)
        # request.method / .path / .query_params / .form_fields / .body / ...
        # -- send it, collect telemetry, then:
        confirmed = template.success_criteria.evaluate(observation)

Every vuln-class module (``sqli``, ``xss``, ``rce``, ``upload_traversal``)
exposes exactly one module-level symbol, ``PAYLOADS: list[PayloadTemplate]``
-- this is the "one clean entry point rather than four different shapes"
the data model in ``_shared.py`` is built around. See that module's
docstring for the full design rationale (canary design, the telemetry
observation contract every ``success_criteria.evaluate`` reads, and why
rendering is a validated operation rather than a bare string substitution).
"""

from . import rce, sqli, upload_traversal, xss
from ._shared import (
    CANARY_PLACEHOLDER,
    PayloadTemplate,
    RenderedRequest,
    SuccessCriteria,
    TARGETS,
    Target,
    TELEMETRY_EVIDENCE_TYPES,
    TelemetryEvidenceType,
    VULN_CLASSES,
    VulnClass,
    boolean_blind_pattern,
    canary_appears_in_rendered,
    canary_in_http_response,
    dom_variable_equals_canary,
    filesystem_write_contains_canary,
    generate_canary,
    http_response_pattern,
    out_of_band_callback_received,
    render_payload,
    time_based_blind,
)

__all__ = [
    "PayloadTemplate",
    "SuccessCriteria",
    "RenderedRequest",
    "Target",
    "TARGETS",
    "VulnClass",
    "VULN_CLASSES",
    "TelemetryEvidenceType",
    "TELEMETRY_EVIDENCE_TYPES",
    "CANARY_PLACEHOLDER",
    "generate_canary",
    "render_payload",
    "canary_appears_in_rendered",
    "canary_in_http_response",
    "http_response_pattern",
    "boolean_blind_pattern",
    "time_based_blind",
    "dom_variable_equals_canary",
    "filesystem_write_contains_canary",
    "out_of_band_callback_received",
    "get_payloads",
    "get_payloads_for_target",
    "sqli",
    "xss",
    "rce",
    "upload_traversal",
]

_REGISTRY: dict[VulnClass, tuple[PayloadTemplate, ...]] = {}


def _register(vuln_class: VulnClass, templates: list[PayloadTemplate]) -> None:
    mismatched = [t.name for t in templates if t.vuln_class != vuln_class]
    if mismatched:
        raise ValueError(
            f"templates registered under vuln_class={vuln_class!r} but declare a "
            f"different vuln_class themselves: {mismatched!r}"
        )
    names = [t.name for t in templates]
    if len(names) != len(set(names)):
        dupes = sorted({n for n in names if names.count(n) > 1})
        raise ValueError(f"duplicate template name(s) within vuln_class={vuln_class!r}: {dupes!r}")
    _REGISTRY[vuln_class] = tuple(templates)


_register("sqli", sqli.PAYLOADS)
_register("xss", xss.PAYLOADS)
_register("rce", rce.PAYLOADS)
_register("upload_traversal", upload_traversal.PAYLOADS)


def get_payloads(vuln_class: str) -> list[PayloadTemplate]:
    """Return every curated payload template for one vuln class.

    Raises ``ValueError`` for anything not in ``VULN_CLASSES``. Always
    returns a non-empty list for each of the four classes that ship with
    this package -- the one entry point the agent-runtime layer is
    expected to call, instead of importing ``sqli``/``xss``/``rce``/
    ``upload_traversal`` directly.
    """
    try:
        return list(_REGISTRY[vuln_class])  # type: ignore[index]
    except KeyError:
        raise ValueError(
            f"unknown vuln_class {vuln_class!r}; expected one of {VULN_CLASSES}"
        ) from None


def get_payloads_for_target(vuln_class: str, target: str) -> list[PayloadTemplate]:
    """Convenience filter: only templates applicable to one sandbox target."""
    if target not in TARGETS:
        raise ValueError(f"unknown target {target!r}; expected one of {TARGETS}")
    return [t for t in get_payloads(vuln_class) if target in t.applicable_targets]
