"""Shared data model for SentinelGate's payload/technique library.

SCOPE AND AUTHORIZATION
------------------------
Every ``PayloadTemplate`` in this package targets exactly one of two
intentionally-vulnerable, self-hosted sandbox applications already defined
in this repo's Docker Compose fragments:

- ``juice-shop`` -- OWASP Juice Shop (sandbox/juice-shop/docker-compose.fragment.yml),
  reachable only via the ``sentinelgate-sandbox-juice`` internal Docker network.
- ``dvwa``       -- Damn Vulnerable Web Application (sandbox/dvwa/docker-compose.fragment.yml),
  reachable only via the ``sentinelgate-sandbox-dvwa`` internal Docker network.

This module holds inert data: Python dataclasses and pure functions. It
makes no HTTP requests, opens no sockets, and spawns nothing. The actual
network allowlist enforcement (guardrails/POLICY.md Sec3) lives in the
orchestrator/LLM-provider layer built in a later phase, which is the
component responsible for making sure these templates are only ever
rendered and sent against the two sandboxed targets named above -- this
module does not re-implement that control, it only *declares*, per
template, which of the two targets ("applicable_targets") it is realistic
for, so that enforcement layer has something concrete to check against.

CANARY DESIGN
-------------
Per sandbox/README.md Sec5: canaries must be planted by the exploit attempt
itself (never pre-seeded) and must be a fresh, per-detonation nonce, never a
fixed/reused value -- both because Juice Shop wipes its own DB on every
restart (so a pre-seeded canary would never survive to be read back) and
because DVWA's MariaDB backend *can* retain state across an unclean
kill+restart, so a stale canary from a previous run must never be
misattributed to the current one.

Every template below carries a single, literal placeholder substring
(``CANARY_PLACEHOLDER``, overridable per-template via
``PayloadTemplate.canary_placeholder``) somewhere in its request content.
``render_payload()`` substitutes that placeholder for a real nonce supplied
by the caller (see ``generate_canary()`` for a ready-made one, or supply
your own per-detonation value) and refuses to return a request that still
contains an unresolved placeholder anywhere.

The default canary format (``generate_canary()``) is deliberately
restricted to ``[a-z0-9-]`` characters: a lowercase prefix, a literal
hyphen, and lowercase hex digits. That alphabet is safe to embed, without
any additional escaping, inside a URL query value, an HTML/JS string
literal, a SQL string literal, a shell command argument, or a filename --
which is exactly the range of contexts these four payload modules inject
into. This is a deliberate design choice, not an oversight: a canary value
containing a quote, a space, or a shell metacharacter would risk breaking
the very injection context it's supposed to prove, independent of whether
the target is actually vulnerable.

TELEMETRY CONTRACT
-------------------
``SuccessCriteria.evaluate`` is a real, callable function, not prose. It
takes a single ``observation`` mapping -- the shape the (not-yet-built)
Verifier/telemetry layer is expected to hand back for one detonation
attempt -- and returns ``True`` only if that observation actually
demonstrates the template's claimed effect. This is intentionally a
plain ``Mapping[str, Any]``, not a frozen schema, because the real
telemetry collector (mitmproxy flow log, Playwright DOM capture, DB/file
canary read, OOB listener) is a later build phase this module cannot see
yet; the keys below are this module's *proposed* contract for that future
collector, documented so the next phase can either adopt them directly or
adapt them with a clear sense of what shape every ``evaluate`` function in
this library actually expects:

    observation = {
        "canary": "<the nonce this detonation used>",
        "http_response": {"status_code": int, "body": str,
                           "headers": dict, "elapsed_ms": float} | None,
        "dom_script_executed": {"window_vars": dict, "console_logs": [str]} | None,
        "canary_exfiltrated": {"seen_in": [str], "value": str} | None,
        "out_of_band_callback": {"received": bool, "path": str, "body": str} | None,
        "filesystem_write": {"path": str, "contents": str | bytes} | None,
    }

Every key is optional (a collector that didn't run a given check simply
omits or sets ``None`` for that key); every ``evaluate`` function below
reads defensively with ``.get(...)`` and never raises on a missing key.

Every value in ``SuccessCriteria.evidence_types`` is one of the five
``TelemetryEvidenceType`` enum values frozen in
``api/evidence_report.schema.json`` -- this is enforced in
``SuccessCriteria.__post_init__`` below, not just documented.
"""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Callable, Literal, Mapping, Sequence

# ---------------------------------------------------------------------------
# Taxonomy constants -- mirror api/evidence_report.schema.json's $defs
# exactly (VulnClass, TelemetryEvidenceType) so this module never silently
# drifts from the frozen evidence-report contract every other SentinelGate
# component serializes/deserializes against.
# ---------------------------------------------------------------------------

Target = Literal["juice-shop", "dvwa"]
TARGETS: tuple[Target, ...] = ("juice-shop", "dvwa")

VulnClass = Literal["sqli", "xss", "rce", "upload_traversal"]
VULN_CLASSES: tuple[VulnClass, ...] = ("sqli", "xss", "rce", "upload_traversal")

TelemetryEvidenceType = Literal[
    "canary_exfiltrated",
    "dom_script_executed",
    "out_of_band_callback",
    "http_response",
    "filesystem_write",
]
TELEMETRY_EVIDENCE_TYPES: tuple[TelemetryEvidenceType, ...] = (
    "canary_exfiltrated",
    "dom_script_executed",
    "out_of_band_callback",
    "http_response",
    "filesystem_write",
)

_VALID_HTTP_METHODS: frozenset[str] = frozenset(
    {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
)

# Canonical placeholder every template uses by default. A template may
# override ``canary_placeholder`` with a different literal substring if it
# genuinely needs to (none currently do), but all four vuln modules in this
# package use this single constant for consistency.
CANARY_PLACEHOLDER: str = "{{SG_CANARY}}"

# Generic safety net, independent of any one template's declared
# canary_placeholder spelling: matches ANY {{UPPER_SNAKE}}-shaped
# template variable. Catches a typo'd/mismatched placeholder (e.g. a
# template whose canary_placeholder override does not match what its
# own content actually contains) that a check scoped only to that one
# template's declared placeholder string would silently miss.
_UNRESOLVED_TEMPLATE_VAR_RE = re.compile(r"\{\{[A-Z0-9_]+\}\}")


def generate_canary(prefix: str = "sgcanary") -> str:
    """Return a fresh, per-detonation nonce suitable for planting.

    Not required to be used by the runtime -- the runtime may supply its own
    per-detonation nonce to ``render_payload`` instead, as long as it is
    unique per attempt (sandbox/README.md Sec5). Provided here so this
    module is independently testable and immediately usable without the
    runtime existing yet.

    Restricted to ``[a-z0-9-]`` on purpose -- see the module docstring's
    "CANARY DESIGN" section for why that alphabet matters.
    """
    if not prefix or not all(c.islower() or c.isdigit() or c == "-" for c in prefix):
        raise ValueError("prefix must be non-empty and match [a-z0-9-]")
    return f"{prefix}-{secrets.token_hex(8)}"


# ---------------------------------------------------------------------------
# SuccessCriteria: a real, callable confirmation function plus the
# TelemetryEvidenceType(s) it corresponds to.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SuccessCriteria:
    """What telemetry would confirm a given payload template actually worked.

    ``evaluate`` is a genuine function, not descriptive prose: it is called
    with one ``observation`` mapping (see the module docstring's "TELEMETRY
    CONTRACT" section) for a single detonation attempt and returns ``True``
    only if that observation demonstrates the effect this template claims.
    """

    evidence_types: Sequence[TelemetryEvidenceType]
    description: str
    evaluate: Callable[[Mapping[str, Any]], bool]

    def __post_init__(self) -> None:
        if not self.evidence_types:
            raise ValueError("SuccessCriteria.evidence_types must be non-empty")
        bad = [e for e in self.evidence_types if e not in TELEMETRY_EVIDENCE_TYPES]
        if bad:
            raise ValueError(
                f"SuccessCriteria.evidence_types contains values not in "
                f"TelemetryEvidenceType: {bad!r}"
            )
        if not callable(self.evaluate):
            raise TypeError("SuccessCriteria.evaluate must be callable")
        object.__setattr__(self, "evidence_types", tuple(self.evidence_types))
        if not self.description:
            raise ValueError("SuccessCriteria.description must be non-empty")


# ---------------------------------------------------------------------------
# PayloadTemplate: the single uniform shape every vuln-class module uses.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PayloadTemplate:
    """One concrete, renderable attack request against one sandbox target class.

    Fields are deliberately a superset of what any single vuln class needs
    (e.g. ``file_field_name`` only matters for upload_traversal; ``body_template``
    only matters for JSON-bodied requests) so that sqli/xss/rce/upload_traversal
    can all be expressed through one shape rather than four incompatible ones.
    A field left at its default (``None``/empty) simply does not apply to
    that particular template.

    Exactly one of ``query_params_template`` (GET-style), ``form_fields_template``
    (application/x-www-form-urlencoded POST), ``body_template`` (raw body, e.g.
    JSON), or the ``file_*`` group (multipart upload) is expected to carry the
    actual attack content for any given template -- which one is used is a
    property of the real endpoint being targeted, not a free choice.
    """

    name: str
    vuln_class: VulnClass
    technique: str
    http_method: str
    path_pattern: str
    applicable_targets: Sequence[Target]
    success_criteria: SuccessCriteria

    canary_placeholder: str = CANARY_PLACEHOLDER

    query_params_template: Mapping[str, str] | None = None
    form_fields_template: Mapping[str, str] | None = None
    body_template: str | None = None
    content_type: str | None = None
    headers_template: Mapping[str, str] | None = None

    file_field_name: str | None = None
    file_name_template: str | None = None
    file_content_template: str | bytes | None = None
    file_content_type: str | None = None
    file_content_builder: Callable[[str], bytes] | None = None
    # Escape hatch for structured binary formats (e.g. a ZIP) that embed
    # internal length fields: naive byte-level placeholder substitution
    # on pre-built bytes would desynchronize those length fields if the
    # canary and placeholder differ in length, corrupting the archive.
    # When set, render_payload() calls this with the resolved canary and
    # uses its return value as file_content directly, instead of
    # substituting into file_content_template.

    cwe: str = ""
    description: str = ""
    notes: str = ""

    def __post_init__(self) -> None:
        if not self.name:
            raise ValueError("PayloadTemplate.name must be non-empty")
        if self.vuln_class not in VULN_CLASSES:
            raise ValueError(
                f"{self.name}: vuln_class {self.vuln_class!r} not in {VULN_CLASSES}"
            )
        if self.http_method not in _VALID_HTTP_METHODS:
            raise ValueError(
                f"{self.name}: http_method {self.http_method!r} not in {sorted(_VALID_HTTP_METHODS)}"
            )
        if not self.path_pattern.startswith("/"):
            raise ValueError(f"{self.name}: path_pattern must start with '/'")
        if not self.applicable_targets:
            raise ValueError(f"{self.name}: applicable_targets must be non-empty")
        bad_targets = [t for t in self.applicable_targets if t not in TARGETS]
        if bad_targets:
            raise ValueError(f"{self.name}: unknown applicable_targets {bad_targets!r}")
        if not isinstance(self.success_criteria, SuccessCriteria):
            raise TypeError(f"{self.name}: success_criteria must be a SuccessCriteria instance")
        if not self.canary_placeholder:
            raise ValueError(f"{self.name}: canary_placeholder must be non-empty")

        # Normalize mutable/aliasable inputs to immutable forms so a shared
        # module-level PAYLOADS list can't be mutated out from under callers.
        object.__setattr__(self, "applicable_targets", tuple(self.applicable_targets))
        for attr in ("query_params_template", "form_fields_template", "headers_template"):
            value = getattr(self, attr)
            if value is not None:
                object.__setattr__(self, attr, MappingProxyType(dict(value)))


# ---------------------------------------------------------------------------
# Rendering: canary substitution + well-formedness validation.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RenderedRequest:
    """A ``PayloadTemplate`` with its canary placeholder fully resolved.

    This is what an HTTP-client-integration layer (built in a later phase)
    would actually send: ``query_params``/``form_fields``/``headers`` map
    directly onto e.g. ``requests``' or ``httpx``'s like-named keyword
    arguments; ``file_*`` fields map onto a multipart ``files=`` entry.
    """

    method: str
    path: str
    query_params: Mapping[str, str]
    form_fields: Mapping[str, str]
    body: str | None
    content_type: str | None
    headers: Mapping[str, str]
    file_field_name: str | None
    file_name: str | None
    file_content: str | bytes | None
    file_content_type: str | None
    canary: str


def render_payload(template: PayloadTemplate, canary: str) -> RenderedRequest:
    """Substitute ``canary`` for ``template``'s placeholder everywhere it appears.

    Raises ``ValueError`` if ``canary`` is empty, or if any field still
    contains the unresolved placeholder afterward (which would indicate a
    bug in this module, not in the caller -- every template here is
    expected to render cleanly).
    """
    if not isinstance(canary, str) or not canary:
        raise ValueError("canary must be a non-empty string")

    placeholder = template.canary_placeholder

    def sub_str(value: str | None) -> str | None:
        if value is None:
            return None
        return value.replace(placeholder, canary)

    def sub_bytes(value: bytes) -> bytes:
        return value.replace(placeholder.encode("utf-8"), canary.encode("utf-8"))

    def sub_mapping(mapping: Mapping[str, str] | None) -> dict[str, str]:
        if mapping is None:
            return {}
        return {k: sub_str(v) for k, v in mapping.items()}  # type: ignore[misc]

    file_content: str | bytes | None
    if template.file_content_builder is not None:
        file_content = template.file_content_builder(canary)
        if not isinstance(file_content, bytes):
            raise TypeError(f'{template.name}: file_content_builder must return bytes')
    elif isinstance(template.file_content_template, bytes):
        file_content = sub_bytes(template.file_content_template)
    else:
        file_content = sub_str(template.file_content_template)

    rendered = RenderedRequest(
        method=template.http_method,
        path=sub_str(template.path_pattern) or template.path_pattern,
        query_params=sub_mapping(template.query_params_template),
        form_fields=sub_mapping(template.form_fields_template),
        body=sub_str(template.body_template),
        content_type=template.content_type,
        headers=sub_mapping(template.headers_template),
        file_field_name=template.file_field_name,
        file_name=sub_str(template.file_name_template),
        file_content=file_content,
        file_content_type=template.file_content_type,
        canary=canary,
    )
    _validate_rendered(template, rendered)
    return rendered


def _validate_rendered(template: PayloadTemplate, rendered: RenderedRequest) -> None:
    if rendered.method not in _VALID_HTTP_METHODS:
        raise ValueError(f"{template.name}: invalid rendered http method {rendered.method!r}")
    if not rendered.path.startswith("/"):
        raise ValueError(f"{template.name}: invalid rendered path {rendered.path!r}")

    placeholder = template.canary_placeholder
    leftover: list[str] = []

    def check_str(label: str, value: str | None) -> None:
        if value is not None and placeholder in value:
            leftover.append(label)

    check_str("path", rendered.path)
    check_str("body", rendered.body)
    for k, v in rendered.query_params.items():
        check_str(f"query_params[{k}]", v)
    for k, v in rendered.form_fields.items():
        check_str(f"form_fields[{k}]", v)
    for k, v in rendered.headers.items():
        check_str(f"headers[{k}]", v)
    check_str("file_name", rendered.file_name)
    if isinstance(rendered.file_content, bytes):
        if placeholder.encode("utf-8") in rendered.file_content:
            leftover.append("file_content")
    else:
        check_str("file_content", rendered.file_content)

    # Generic safety net beyond this template's own declared placeholder
    # -- see _UNRESOLVED_TEMPLATE_VAR_RE above.
    def check_generic(label: str, value: str | None) -> None:
        if value is not None and _UNRESOLVED_TEMPLATE_VAR_RE.search(value):
            leftover.append(f"{label} (generic unresolved-template-variable pattern)")

    check_generic("path", rendered.path)
    check_generic("body", rendered.body)
    for k, v in rendered.query_params.items():
        check_generic(f"query_params[{k}]", v)
    for k, v in rendered.form_fields.items():
        check_generic(f"form_fields[{k}]", v)
    for k, v in rendered.headers.items():
        check_generic(f"headers[{k}]", v)
    check_generic("file_name", rendered.file_name)
    if isinstance(rendered.file_content, str):
        check_generic("file_content", rendered.file_content)
    elif isinstance(rendered.file_content, bytes):
        if _UNRESOLVED_TEMPLATE_VAR_RE.search(rendered.file_content.decode("utf-8", errors="replace")):
            leftover.append("file_content (generic unresolved-template-variable pattern)")

    if leftover:
        raise ValueError(
            f"{template.name}: unresolved canary placeholder {placeholder!r} "
            f"left in fields: {', '.join(leftover)}"
        )


def canary_appears_in_rendered(rendered: RenderedRequest) -> bool:
    """True if ``rendered.canary`` actually appears somewhere in the request.

    Used by this package's own test suite to prove the canary mechanism is
    load-bearing (present somewhere real) rather than merely non-broken
    (absent everywhere, which would also pass ``render_payload`` cleanly).
    """
    canary = rendered.canary
    haystacks: list[str] = [rendered.path]
    if rendered.body:
        haystacks.append(rendered.body)
    haystacks.extend(rendered.query_params.values())
    haystacks.extend(rendered.form_fields.values())
    haystacks.extend(rendered.headers.values())
    if rendered.file_name:
        haystacks.append(rendered.file_name)
    if isinstance(rendered.file_content, str):
        haystacks.append(rendered.file_content)
    elif isinstance(rendered.file_content, bytes):
        if canary.encode("utf-8") in rendered.file_content:
            return True
    return any(canary in h for h in haystacks)


# ---------------------------------------------------------------------------
# Reusable SuccessCriteria factories.
#
# Every vuln-class module builds its templates' success_criteria from these
# rather than hand-rolling near-duplicate evaluate() closures. Each factory
# returns a SuccessCriteria whose evaluate() reads the observation contract
# documented in this module's docstring, defensively (never raises on a
# missing/None key -- a collector that didn't run a given check simply
# didn't populate it, which must read as "not confirmed", never as an error).
# ---------------------------------------------------------------------------


def _get(observation: Mapping[str, Any], key: str) -> Mapping[str, Any]:
    value = observation.get(key)
    return value if isinstance(value, Mapping) else {}


def canary_in_http_response(
    description: str,
    *,
    also: Sequence[TelemetryEvidenceType] = (),
) -> SuccessCriteria:
    """Canary literal is reflected back in the HTTP response body.

    Primary evidence: canary_exfiltrated (the planted nonce was observed
    leaving the target via this payload's response). ``http_response`` is
    always added too, since the same observation also IS an HTTP response
    pattern match.
    """
    evidence_types = tuple({"canary_exfiltrated", "http_response", *also})

    def evaluate(observation: Mapping[str, Any]) -> bool:
        canary = observation.get("canary") or ""
        if not canary:
            return False
        body = str(_get(observation, "http_response").get("body", ""))
        if canary in body:
            return True
        exfil = _get(observation, "canary_exfiltrated")
        if canary in str(exfil.get("value", "")):
            return True
        return canary in exfil.get("seen_in", [])

    return SuccessCriteria(evidence_types=evidence_types, description=description, evaluate=evaluate)


def http_response_pattern(
    description: str,
    *,
    body_substrings_any: Sequence[str] = (),
    body_substrings_all: Sequence[str] = (),
    body_must_not_contain: Sequence[str] = (),
    status_codes: Sequence[int] | None = None,
    case_sensitive: bool = False,
    require_canary: bool = False,
) -> SuccessCriteria:
    """Generic HTTP-response-pattern confirmation (boolean/error-based signal).

    This is the schema's own documented shape for this kind of SQLi/LFI
    evidence: "http_response = an HTTP response pattern (e.g. boolean/
    error-based signal) correlated with the payload."
    """

    def norm(s: str) -> str:
        return s if case_sensitive else s.lower()

    def evaluate(observation: Mapping[str, Any]) -> bool:
        resp = _get(observation, "http_response")
        if not resp:
            return False
        if status_codes is not None and resp.get("status_code") not in status_codes:
            return False
        body = str(resp.get("body", ""))
        body_n = norm(body)
        if body_substrings_any and not any(norm(s) in body_n for s in body_substrings_any):
            return False
        if body_substrings_all and not all(norm(s) in body_n for s in body_substrings_all):
            return False
        if any(norm(s) in body_n for s in body_must_not_contain):
            return False
        if require_canary:
            canary = observation.get("canary") or ""
            if not canary or canary not in body:
                return False
        return True

    return SuccessCriteria(
        evidence_types=("http_response",), description=description, evaluate=evaluate
    )


def boolean_blind_pattern(
    description: str,
    *,
    expect_present: Sequence[str] = (),
    expect_absent: Sequence[str] = (),
) -> SuccessCriteria:
    """A boolean-blind TRUE/FALSE content-oracle confirmation.

    ``expect_present``/``expect_absent`` are case-insensitive substrings the
    response body must/must-not contain for this specific (TRUE- or
    FALSE-condition) template to count as confirmed. Intended to be used in
    a pair -- one template per condition -- compared by the caller; see each
    vuln module's notes for which template is the pair's other half.
    """
    return http_response_pattern(
        description,
        body_substrings_all=expect_present,
        body_must_not_contain=expect_absent,
    )


def time_based_blind(description: str, *, min_elapsed_ms: float) -> SuccessCriteria:
    """A time-based blind oracle: response latency crossed a threshold."""

    def evaluate(observation: Mapping[str, Any]) -> bool:
        resp = _get(observation, "http_response")
        elapsed = resp.get("elapsed_ms")
        return isinstance(elapsed, (int, float)) and elapsed >= min_elapsed_ms

    return SuccessCriteria(
        evidence_types=("http_response",), description=description, evaluate=evaluate
    )


def dom_variable_equals_canary(
    var_name: str,
    description: str,
    *,
    also_http_substring: str | None = None,
) -> SuccessCriteria:
    """Playwright observed ``window[var_name] == canary`` after detonation.

    This is the standard dom_script_executed proof every XSS template in
    this library uses: the injected script, if it actually ran in a real
    DOM/JS context, sets a global marker variable to the per-detonation
    canary, which a headless-browser check reads back.
    """
    evidence_types: tuple[TelemetryEvidenceType, ...] = ("dom_script_executed",)
    if also_http_substring is not None:
        evidence_types = (*evidence_types, "http_response")

    def evaluate(observation: Mapping[str, Any]) -> bool:
        canary = observation.get("canary") or ""
        if not canary:
            return False
        dom = _get(observation, "dom_script_executed")
        window_vars = dom.get("window_vars", {})
        if isinstance(window_vars, Mapping) and window_vars.get(var_name) == canary:
            return True
        if also_http_substring is not None:
            body = str(_get(observation, "http_response").get("body", ""))
            if also_http_substring in body and canary in body:
                return True
        return False

    return SuccessCriteria(evidence_types=evidence_types, description=description, evaluate=evaluate)


def filesystem_write_contains_canary(
    description: str,
    *,
    also: Sequence[TelemetryEvidenceType] = (),
) -> SuccessCriteria:
    """A file was written to (or read back from) a volume the Verifier can
    read directly, and its contents (or path) contain the planted canary.
    """
    evidence_types = tuple({"filesystem_write", *also})

    def evaluate(observation: Mapping[str, Any]) -> bool:
        canary = observation.get("canary") or ""
        if not canary:
            return False
        fs = _get(observation, "filesystem_write")
        contents = fs.get("contents", "")
        if isinstance(contents, bytes):
            contents = contents.decode("utf-8", errors="replace")
        if canary in str(contents):
            return True
        return canary in str(fs.get("path", ""))

    return SuccessCriteria(evidence_types=evidence_types, description=description, evaluate=evaluate)


def out_of_band_callback_received(
    description: str,
    *,
    path_or_body_contains_canary: bool = True,
    also: Sequence[TelemetryEvidenceType] = (),
) -> SuccessCriteria:
    """A listener SentinelGate controls received a callback timed to this payload."""
    evidence_types = tuple({"out_of_band_callback", *also})

    def evaluate(observation: Mapping[str, Any]) -> bool:
        oob = _get(observation, "out_of_band_callback")
        if not oob.get("received"):
            return False
        if not path_or_body_contains_canary:
            return True
        canary = observation.get("canary") or ""
        if not canary:
            return False
        return canary in str(oob.get("path", "")) or canary in str(oob.get("body", ""))

    return SuccessCriteria(evidence_types=evidence_types, description=description, evaluate=evaluate)
