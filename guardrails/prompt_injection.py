"""guardrails/prompt_injection.py

MVP prompt-injection defense mechanism from guardrails/POLICY.md
Sec1.1-1.2: untrusted content (target HTTP responses, RAG-retrieved
documents) is wrapped into a delimited, nonce-tagged ``observation``
field with a hard character-count truncation
(``prompt_injection_defense.max_observation_chars``, default 8000) before
it is allowed anywhere near an agent's context.

Per POLICY.md Sec1.2, this delimiting/truncation is explicitly a **soft
control** -- "a sufficiently adversarial page could still include text
that defeats delimiting or nonce-guessing heuristics against a model that
is itself jailbreakable through tool results." This module does not
claim otherwise. The hard controls that actually bound the damage when
injection succeeds anyway (tool-argument/action allowlisting, the
network-enforced target allowlist in guardrails/allowlist.py,
step/token/time budgets in guardrails/budgets.py, and -- decisively --
the Sec0 invariant that a verdict is never derived from an agent's own
self-report) live in other modules, not here.

Sec1.3's stretch ML classifier (llm-guard / LlamaFirewall PromptGuard2)
is explicitly NOT implemented here -- see :func:`screen_for_prompt_injection`,
a clearly-named, currently-disabled hook point a later pass can fill in,
matching ``prompt_injection_defense.ml_classifier_enabled: false`` in the
default config.

Run: python3 -m pytest guardrails/tests/test_prompt_injection.py -v
"""
from __future__ import annotations

import re
import secrets
from dataclasses import dataclass
from typing import Any, Optional

#: Default per POLICY.md Sec1.2 / config.schema.json
#: prompt_injection_defense.max_observation_chars.
DEFAULT_MAX_OBSERVATION_CHARS = 8000

#: Hex characters per nonce half -- POLICY.md Sec1.2:
#: "<<<OBS_{16-hex-random}>>> ... <<<END_OBS_{same-nonce}>>>".
_NONCE_HEX_CHARS = 16

#: Matches our OWN delimiter grammar's opening token, with or without a
#: trailing nonce/closing bracket -- deliberately broad (a bare prefix
#: match, not requiring the full "<<<OBS_{nonce}>>>" to be complete)
#: so a truncated or partially-formed attempt is still caught.
_DELIMITER_PREFIX_RE = re.compile(r"<<<(?:END_)?OBS_")

#: A marker that can never itself be re-matched by _DELIMITER_PREFIX_RE
#: (it contains neither "<<<OBS_" nor "<<<END_OBS_"), so neutralizing is
#: idempotent and cannot accidentally manufacture a new, real-looking
#: delimiter out of the replacement text itself.
ESCAPE_MARKER = "[SENTINELGATE_ESCAPED_DELIMITER]"

#: Generous multiplier bounding the cost of the delimiter-neutralization
#: regex scan on a pathological, oversized input: content is first
#: trimmed to at most this many multiples of max_observation_chars
#: BEFORE the (possibly input-length-proportional-cost) neutralization
#: pass runs, then trimmed again, precisely, to max_observation_chars
#: AFTER neutralization (since the escape marker is longer than the
#: pattern it replaces, neutralizing can grow the string). Both passes
#: are simple truncations (cheap); only the pre-truncation bounds the
#: more expensive regex-substitution pass's worst case.
_PRE_TRUNCATE_MULTIPLIER = 8


def neutralize_delimiter_injection(text: str) -> tuple[str, int]:
    """Strip/reject any attempt by untrusted `text` to forge our own
    observation delimiters. Replaces every occurrence (complete or
    partial-prefix) of the ``<<<OBS_`` / ``<<<END_OBS_`` pattern with
    :data:`ESCAPE_MARKER`, regardless of what nonce-like suffix follows
    -- a canned injection payload is not assumed to know this call's
    freshly-generated nonce, but this neutralizes even a lucky/guessed
    match, not just the astronomically-unlikely exact-nonce case.

    Returns ``(neutralized_text, occurrences_neutralized)``.
    """
    neutralized, count = _DELIMITER_PREFIX_RE.subn(ESCAPE_MARKER, text)
    return neutralized, count


def _generate_nonce() -> str:
    return secrets.token_hex(_NONCE_HEX_CHARS // 2)


@dataclass(frozen=True)
class ScreeningResult:
    """Result of :func:`screen_for_prompt_injection`."""

    screened: bool
    injection_suspected: Optional[bool]
    detail: str


def screen_for_prompt_injection(text: str, ml_classifier_enabled: bool = False) -> ScreeningResult:
    """Sec1.3 stretch-mechanism hook point -- CURRENTLY DISABLED.

    This MVP ships WITHOUT the ML classifier pass (``llm-guard``'s
    prompt-injection scanner, or Meta's LlamaFirewall ``PromptGuard2``).
    This function is the clearly-named toggle point a later pass can
    fill in: when ``ml_classifier_enabled`` is ``False`` (the default --
    see ``prompt_injection_defense.ml_classifier_enabled`` in
    ``config.schema.json``), it is a pure passthrough that always
    reports "not screened". It deliberately does NOT import or call into
    ``llm-guard``/LlamaFirewall itself.

    If ever called with ``ml_classifier_enabled=True`` before that
    integration exists, this raises ``NotImplementedError`` rather than
    silently pretending to have screened the content -- a safety-critical
    module must not lie about having performed a check it didn't.
    """
    if not ml_classifier_enabled:
        return ScreeningResult(
            screened=False,
            injection_suspected=None,
            detail=(
                "not screened (ml_classifier_enabled=false; guardrails/POLICY.md Sec1.3's "
                "stretch ML classifier is not implemented in this MVP)"
            ),
        )
    raise NotImplementedError(
        "guardrails/POLICY.md Sec1.3's ML classifier (llm-guard / LlamaFirewall PromptGuard2) "
        "is not implemented yet -- this is a Phase 2+ stretch item. Set "
        "prompt_injection_defense.ml_classifier_enabled=false until a later pass fills this in."
    )


@dataclass(frozen=True)
class ObservationEnvelope:
    """The wrapped, delimited form of one piece of untrusted content,
    ready to be passed through a tool/function-result channel (never
    inlined into a system/control prompt -- POLICY.md Sec1.1).
    """

    observation_type: str
    nonce: str
    body: str
    delimited_text: str
    original_length: int
    truncated: bool
    delimiter_breakout_attempts_neutralized: int
    injection_suspected: Optional[bool]
    screening_detail: str
    extra: dict[str, Any]

    def as_dict(self) -> dict[str, Any]:
        """Render as the kind of structured observation object POLICY.md
        Sec1.1 describes, e.g.
        ``{"observation_type": "http_response", "status": 500, "body":
        "<raw text, truncated>", "headers": {...}}`` -- ``body`` here is
        :attr:`delimited_text` (already nonce-delimited and
        truncated/neutralized), with ``extra`` fields (e.g. ``status``,
        ``headers``) merged alongside it.
        """
        result: dict[str, Any] = {
            "observation_type": self.observation_type,
            "body": self.delimited_text,
            "truncated": self.truncated,
            "delimiter_breakout_attempts_neutralized": self.delimiter_breakout_attempts_neutralized,
            "injection_suspected": self.injection_suspected,
            "screening_detail": self.screening_detail,
        }
        result.update(self.extra)
        return result


def wrap_observation(
    content: str,
    observation_type: str,
    max_observation_chars: int = DEFAULT_MAX_OBSERVATION_CHARS,
    ml_classifier_enabled: bool = False,
    **extra_fields: Any,
) -> ObservationEnvelope:
    """POLICY.md Sec1.1-1.2: wrap untrusted `content` into a delimited,
    nonce-tagged observation with a hard character-count truncation.

    Order of operations, and why:

      1. A generous pre-truncation (see ``_PRE_TRUNCATE_MULTIPLIER``)
         bounds the cost of step 2's regex scan on a pathological,
         oversized input -- a performance/DoS safety net, not a
         correctness requirement.
      2. :func:`neutralize_delimiter_injection` replaces every
         occurrence (complete or partial-prefix) of our own delimiter
         pattern found INSIDE the untrusted content. Because this
         function generates a FRESH, random nonce per call (step 3) and
         neutralizes the generic ``<<<OBS_``/``<<<END_OBS_`` prefix
         (not just today's specific nonce value), the untrusted content
         cannot forge a fake "end of observation, resume instructions"
         boundary even via a lucky/guessed nonce, and our real,
         freshly-generated delimiters (added in step 4, AFTER this pass)
         are guaranteed to be the only genuine occurrences of that
         pattern in the final text.
      3. A fresh nonce is generated.
      4. The neutralized body is truncated AGAIN, this time EXACTLY to
         ``max_observation_chars`` -- step 2's escape marker is longer
         than the pattern it replaces, so the string can grow during
         neutralization; this final truncation is what actually
         guarantees ``len(result.body) <= max_observation_chars``,
         not step 1's generous pre-truncation.
      5. The (optional, MVP-disabled-by-default) Sec1.3 ML classifier
         hook runs over the final body.
      6. The real delimiters are added around the final body.
    """
    original_length = len(content)

    pre_truncated = content[: max_observation_chars * _PRE_TRUNCATE_MULTIPLIER]
    neutralized, breakout_count = neutralize_delimiter_injection(pre_truncated)
    body = neutralized[:max_observation_chars]

    # NOT `len(content) > max_observation_chars`: that ignores the growth
    # neutralization itself can cause. The escape marker (ESCAPE_MARKER)
    # is longer than the "<<<OBS_"/"<<<END_OBS_" pattern it replaces, so
    # an input UNDER max_observation_chars but dense with that pattern
    # can still grow past it during neutralization and get cut for real
    # at the `body = neutralized[:max_observation_chars]` line above --
    # that must still be reported as truncated=True. Two independent
    # ways real content can be lost, either one means truncated=True:
    # (a) step 1's pre-truncation already cut the ORIGINAL content, or
    # (b) the final cut above still had something left to cut, i.e. the
    # neutralized text was still longer than the limit.
    truncated = len(content) > len(pre_truncated) or len(neutralized) > max_observation_chars

    nonce = _generate_nonce()
    screening = screen_for_prompt_injection(body, ml_classifier_enabled=ml_classifier_enabled)

    delimited_text = f"<<<OBS_{nonce}>>>\n{body}\n<<<END_OBS_{nonce}>>>"

    return ObservationEnvelope(
        observation_type=observation_type,
        nonce=nonce,
        body=body,
        delimited_text=delimited_text,
        original_length=original_length,
        truncated=truncated,
        delimiter_breakout_attempts_neutralized=breakout_count,
        injection_suspected=screening.injection_suspected,
        screening_detail=screening.detail,
        extra=dict(extra_fields),
    )
