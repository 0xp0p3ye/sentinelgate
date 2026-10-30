"""verifier/canary.py -- build the ``observation`` dict each ``SuccessCriteria.evaluate()`` expects.

Ground truth this module implements, read in full before writing any of this, not assumed:
  - agents/payloads/_shared.py's module docstring, "TELEMETRY CONTRACT" section -- the exact
    ``observation`` shape every ``evaluate()`` function reads, defensively, via ``.get(...)``:

        observation = {
            "canary": "<the nonce this detonation used>",
            "http_response": {"status_code": int, "body": str,
                               "headers": dict, "elapsed_ms": float} | None,
            "dom_script_executed": {"window_vars": dict, "console_logs": [str]} | None,
            "canary_exfiltrated": {"seen_in": [str], "value": str} | None,
            "out_of_band_callback": {"received": bool, "path": str, "body": str} | None,
            "filesystem_write": {"path": str, "contents": str | bytes} | None,
        }

  - agents/payloads/xss.py's module docstring -- the ``window.__sentinelgate_xss__`` DOM-marker
    convention every XSS template shares (the Python constant itself, ``_DOM_MARKER``, is
    module-private there; this module defines its own ``DEFAULT_XSS_DOM_MARKER`` matching that
    *documented* convention rather than importing a private name).
  - telemetry/mitmproxy/FLOW_LOG_FORMAT.md -- consumed indirectly, via ``verifier.flow_log``'s
    ``is_delivered``/``read_body_text``, not re-read here.

SCOPE BOUNDARY (read before assuming every template is confirmable here): this task names
exactly three builder functions -- ``http_response_observation``, ``filesystem_observation``,
``dom_observation`` -- matching three of the five ``TelemetryEvidenceType``/observation keys.
The other two, ``canary_exfiltrated`` and ``out_of_band_callback``, are never populated by
this module at all. For every template in ``agents/payloads/*.py`` built from
``canary_in_http_response`` or ``filesystem_write_contains_canary(..., also=
("canary_exfiltrated",))``, this is harmless: their ``evaluate()`` logic already reads the
corresponding evidence through ``http_response``/``filesystem_write`` (``canary_exfiltrated``
in their declared ``evidence_types`` documents what KIND of proof a hit represents for
``Finding.telemetry_evidence[].type`` reporting purposes, it is not a second observation key
their ``evaluate()`` separately requires). The exception, checked directly against both real
files: ``out_of_band_callback_received``-based templates (exactly two in this library --
``agents.payloads.rce.dvwa_rce_php_oob_callback`` and
``agents.payloads.rce.juiceshop_rce_vm2_escape_oob_callback``) read ONLY the
``out_of_band_callback`` key, with no fallback through any channel this module builds. They
will always, correctly, evaluate to "not confirmed" here -- not a bug, but a real, flagged gap:
an actual out-of-band listener is a separate piece of infrastructure this project has not
built yet at all (``agents/payloads/rce.py``'s own module docstring: "``OOB_LISTENER_HOST``
... is a documented placeholder, not a wired-up service ... Whoever builds that listener ...
should update this one constant") -- there is nothing for a fourth builder function here to
read from yet.

DESIGN NOTE -- "unavailable" vs "checked and negative" (load-bearing, not cosmetic):
Every builder function below returns a :class:`ChannelResult`, not a bare dict. The bare dict
(``.value``) is what ``verifier.verify`` merges into the final ``observation`` passed to
``evaluate()`` -- and for THAT purpose, "we looked and found nothing" and "we never looked at
all" are indistinguishable on purpose (``evaluate()`` must read a missing/``None`` channel as
"not confirmed" either way, never as an error). But ``verifier.verify``'s OWN confidence
scoring for a ``not_exploitable`` finding needs exactly the distinction the merged dict erases:
a clean result backed by channels that were actually exercised is much stronger evidence than
one backed by channels nobody ever checked. ``ChannelResult.checked`` carries that second,
scoring-relevant bit alongside the first, evaluate()-relevant one, so neither function has to
overload ``None`` to mean two different things.
"""
from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence, Union

#: agents/payloads/xss.py's module docstring: "Every template sets a global DOM marker,
#: window.__sentinelgate_xss__, to the per-detonation canary if the injected script actually
#: executes." The Python constant backing this (``_DOM_MARKER``) is module-private there and
#: not re-exported by agents/payloads/__init__.py -- this is the same, documented value, kept
#: as this module's own constant rather than importing a private name across packages.
DEFAULT_XSS_DOM_MARKER = "__sentinelgate_xss__"

#: Default cap on how much of one file this module will read while searching for a canary
#: (verifier/verify.py's filesystem evidence path) -- the target process that wrote it is, by
#: construction, attacker-influenced (it is the thing being exploited), so this is read
#: defensively: bounded, never following symlinks, never raising on a permission/IO error.
DEFAULT_MAX_FILE_BYTES = 1_000_000
DEFAULT_MAX_FILES_SCANNED = 5000


@dataclass(frozen=True)
class ChannelResult:
    """One evidence-type "channel" ``http_response`` | ``filesystem_write`` |
    ``dom_script_executed`` -- the result of trying to observe it for one payload attempt.

    ``value``   -- the evaluate()-ready sub-dict for this key, or ``None`` if there is no
                   positive evidence (whether because nothing was found, or because this
                   channel was never checked at all -- see module docstring).
    ``checked`` -- ``True`` iff this channel was actually exercised (a real response was
                   received / a real path was scanned / a real browser check ran), regardless
                   of whether the result was positive. ``False`` means "no signal, full stop" --
                   this specific attempt tells us nothing either way.
    ``detail``  -- short, human-readable note for debugging/audit; never schema-bound, never
                   fed into ``evaluate()``.
    """

    key: str
    value: Optional[dict[str, Any]]
    checked: bool
    detail: str = ""

    def as_fragment(self) -> dict[str, Optional[dict[str, Any]]]:
        return {self.key: self.value}


def build_observation(canary: str, *channels: ChannelResult) -> dict[str, Any]:
    """Merge ``canary`` plus any subset of the three ``ChannelResult``s into one complete
    ``observation`` dict matching agents/payloads/_shared.py's documented contract. A channel
    key not represented among ``channels`` defaults to ``None`` (an evidence type a caller
    didn't even attempt to collect looks identical, to ``evaluate()``, to one that was checked
    and came back negative -- exactly as the module docstring's design note intends).
    """
    observation: dict[str, Any] = {
        "canary": canary,
        "http_response": None,
        "dom_script_executed": None,
        "filesystem_write": None,
    }
    for channel in channels:
        observation.update(channel.as_fragment())
    return observation


# ---------------------------------------------------------------------------
# http_response_observation
# ---------------------------------------------------------------------------


def http_response_observation(
    flow_record: Optional[Mapping[str, Any]],
    *,
    flows_root: Optional[Union[str, Path]] = None,
    max_body_bytes: int = 65536,
) -> ChannelResult:
    """Build the ``"http_response"`` channel from one mitmproxy flow-log record.

    ``checked=False`` (no signal, ``value=None``) whenever: ``flow_record`` is ``None``; the
    request was never delivered (``verifier.flow_log.is_delivered`` is ``False`` -- e.g. a
    connection error, or a policy-layer block); or no response was ever received at all
    (``response_headers is None``). This deliberately does NOT fall back to treating an
    unreadable response body as an empty one: ``response_body_ref`` non-``None`` but
    unresolvable (``flows_root`` not supplied, or the file is missing) returns
    ``checked=False`` too, specifically because several of this project's own curated
    criteria (e.g. ``agents.payloads.sqli.dvwa_blind_boolean_false_control``'s
    ``body_must_not_contain=(...)`` check, which has no *positive*-match requirement at all)
    would otherwise read "we don't actually know the body" as "the body does not contain X" --
    a false-negative-shaped bug, not a conservative default. A ``None`` ``response_body_ref``
    is different and safe to treat as ``body=""``: FLOW_LOG_FORMAT.md documents a null ref as
    meaning the body really was empty, not merely unread.
    """
    from verifier.flow_log import is_delivered, read_body_text

    if not flow_record or not is_delivered(flow_record) or flow_record.get("response_headers") is None:
        return ChannelResult("http_response", None, False, "no delivered response available")

    body_ref = flow_record.get("response_body_ref")
    if body_ref is None:
        body = ""  # FLOW_LOG_FORMAT.md: null ref means genuinely empty, not "unknown"
    else:
        body = read_body_text(flows_root, body_ref, max_bytes=max_body_bytes) if flows_root is not None else None
        if body is None:
            return ChannelResult(
                "http_response", None, False,
                f"response_body_ref={body_ref!r} present but unreadable (flows_root="
                f"{flows_root!r}) -- body content unknown, not assumed empty",
            )

    elapsed_ms: Optional[float] = None
    start, end = flow_record.get("timestamp_start"), flow_record.get("timestamp_end")
    if isinstance(start, (int, float)) and isinstance(end, (int, float)):
        elapsed_ms = (end - start) * 1000.0

    value = {
        "status_code": flow_record.get("status_code"),
        "body": body,
        "headers": dict(flow_record.get("response_headers") or {}),
        "elapsed_ms": elapsed_ms,
    }
    return ChannelResult("http_response", value, True, "response observed")


# ---------------------------------------------------------------------------
# filesystem_observation
# ---------------------------------------------------------------------------


def filesystem_observation(
    canary: Optional[str],
    path: Union[str, Path],
    *,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_files_scanned: int = DEFAULT_MAX_FILES_SCANNED,
) -> ChannelResult:
    """Build the ``"filesystem_write"`` channel by scanning ``path`` for ``canary``.

    ``path`` may be a single file or a directory (scanned non-recursively-unsafe-ly: real
    files only, symlinks skipped, each file capped at ``max_file_bytes``, at most
    ``max_files_scanned`` entries examined) -- this is how a mounted DVWA ``hackable/uploads``
    volume or Juice Shop ``data`` directory would be read if reachable from wherever this
    Verifier runs. ``checked=False`` (``value=None``) whenever ``path`` does not exist, is
    inaccessible, or ``canary`` is falsy -- "no signal," never an exception, per this task's
    own explicit instruction. ``checked=True`` whenever the path existed and was actually
    scanned, regardless of whether the canary was found -- a real, if negative, result.
    """
    if not canary:
        return ChannelResult("filesystem_write", None, False, "no canary supplied to search for")

    p = Path(path)
    try:
        if not p.exists():
            return ChannelResult("filesystem_write", None, False, f"path does not exist: {p}")
    except OSError:
        return ChannelResult("filesystem_write", None, False, f"path not accessible: {p}")

    candidates: list[Path] = []
    try:
        if p.is_dir():
            for root, _dirnames, filenames in os.walk(p, followlinks=False):
                for name in filenames:
                    candidates.append(Path(root) / name)
                    if len(candidates) >= max_files_scanned:
                        break
                if len(candidates) >= max_files_scanned:
                    break
        else:
            candidates.append(p)
    except OSError:
        return ChannelResult("filesystem_write", None, False, f"path not scannable: {p}")

    for candidate in candidates:
        try:
            if candidate.is_symlink() or not candidate.is_file():
                continue
        except OSError:
            continue

        if canary in candidate.name:
            return ChannelResult(
                "filesystem_write", {"path": str(candidate), "contents": ""}, True,
                "canary found in file name",
            )
        try:
            st = candidate.stat()
            if not stat.S_ISREG(st.st_mode):
                continue
            data = candidate.read_bytes()[:max_file_bytes]
        except OSError:
            continue
        text = data.decode("utf-8", errors="replace")
        if canary in text:
            return ChannelResult(
                "filesystem_write", {"path": str(candidate), "contents": text}, True,
                "canary found in file contents",
            )

    return ChannelResult("filesystem_write", None, True, f"scanned {len(candidates)} file(s) under {p}; canary not found")


# ---------------------------------------------------------------------------
# dom_observation
# ---------------------------------------------------------------------------


def dom_observation(
    executed: Optional[bool],
    *,
    window_var: str = DEFAULT_XSS_DOM_MARKER,
    canary: Optional[str] = None,
    screenshot_ref: Optional[str] = None,
    console_logs: Optional[Sequence[str]] = None,
) -> ChannelResult:
    """Build the ``"dom_script_executed"`` channel from an already-computed signal.

    ``executed`` is tri-state, carrying exactly the ``checked``/``value`` split this module's
    docstring describes: ``None`` means "no DOM check was performed at all" (``checked=False``
    -- e.g. Playwright unavailable, or this template needs no DOM evidence); ``False`` means
    "a real check ran and the marker was absent/mismatched" (``checked=True``, ``value=None``);
    ``True`` means "a real check ran and matched" (``checked=True``, populated ``value``).
    Driving the actual browser is a separate concern (``verifier.playwright_check``) --
    this function only shapes whatever boolean the caller already determined.

    When ``executed=True``, ``window_vars[window_var]`` is set to ``canary`` if given
    (matching ``agents.payloads._shared.dom_variable_equals_canary``'s own
    ``window_vars.get(var_name) == canary`` check exactly), or to the literal ``True`` sentinel
    if ``canary`` is unknown -- which will correctly NOT match any real canary-based
    ``evaluate()`` comparison; this function never fabricates a canary value it wasn't given.
    """
    if executed is None:
        return ChannelResult("dom_script_executed", None, False, "no DOM check performed")
    if not executed:
        return ChannelResult("dom_script_executed", None, True, "DOM check ran; marker absent/mismatched")

    value: dict[str, Any] = {
        "window_vars": {window_var: canary if canary is not None else True},
        "console_logs": list(console_logs) if console_logs else [],
    }
    if screenshot_ref:
        value["screenshot_ref"] = screenshot_ref
    return ChannelResult("dom_script_executed", value, True, "DOM check ran; marker matched")
