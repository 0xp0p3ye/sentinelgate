"""guardrails/allowlist.py

Implements guardrails/POLICY.md Sec3.1-3.3 (the target allowlist and its
network-layer re-enforcement):

  * Sec3.1 -- a scan request references a target by ``target_id``, which
    must resolve to a pre-registered allowlist entry. Anything else is
    rejected before any agent is spawned: :func:`resolve_target`.
  * Sec3.2/3.3 -- the allowlist is RE-ENFORCED at the network layer, on
    every outbound request (including redirects), against the request's
    actual destination ``base_url`` and its actual resolved IP at connect
    time -- because an agent's own "decision" to only target the
    allowlisted endpoint is exactly the kind of self-report POLICY.md
    Sec0/Sec1 says must never be trusted on its own: :func:`check_target`.

This module loads a target allowlist from a **plain JSON file** matching
``config.schema.json``'s ``target_allowlist`` shape. NOTE, per this task's
own brief: another agent in this workflow is building a database schema
with (as far as this module can tell, without having seen that agent's
file) a ``target_allowlist`` table of the same logical shape. This loader
is the plain-file version for now; reconciling it with the DB-backed
version is explicitly left open -- see this project's to-do.md.

Neither function here performs DNS resolution or makes any network call.
Resolving a hostname to an IP, and re-resolving on every request/redirect,
is the caller's job (e.g. the mitmproxy egress bridge described in
sandbox/README.md Sec1) -- this module is a pure decision given an
already-resolved IP, by design (POLICY.md Sec8: "a sandbox-private
target's base_url actually RESOLVES to a private/loopback address at
connection time ... DNS resolution isn't something a schema [or, here, a
pure allowlist-decision function] can check").

Run: python3 -m pytest guardrails/tests/test_allowlist.py -v
"""
from __future__ import annotations

import ipaddress
import json
import pathlib
from dataclasses import dataclass
from typing import Any, Optional, Sequence, Union
from urllib.parse import urlsplit

from jsonschema import Draft202012Validator

from . import config_loader

IpAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]


@dataclass(frozen=True)
class AllowlistEntry:
    """Mirrors one item of ``config.schema.json``'s ``target_allowlist``
    array exactly."""

    target_id: str
    base_url: str
    network_class: str  # "sandbox-private" | "external-intentional"
    isolation_claim: str  # "container" | "none"
    authorization_basis: Optional[str] = None


@dataclass(frozen=True)
class AllowlistDecision:
    """Result of either allowlist check in this module. ``allowed=False``
    is an ordinary, expected outcome (not an error) -- callers should
    branch on this field, not on an exception.
    """

    allowed: bool
    target_id: Optional[str]
    network_class: Optional[str]
    isolation_claim: Optional[str]
    reason: str


def _target_allowlist_subschema() -> dict[str, Any]:
    schema = config_loader.load_schema()
    return schema["properties"]["target_allowlist"]


def validate_allowlist_entries(entries: list[dict[str, Any]]) -> None:
    """Validate ``entries`` against ``config.schema.json``'s own
    ``target_allowlist`` node directly -- this module never hand-rolls a
    second copy of the required-field / network_class-vs-isolation_claim
    rules already enforced there (single source of truth). Raises
    ``jsonschema.exceptions.ValidationError`` on the first problem found.
    """
    sub_schema = _target_allowlist_subschema()
    validator = Draft202012Validator(sub_schema, format_checker=Draft202012Validator.FORMAT_CHECKER)
    validator.validate(entries)


def parse_allowlist_entries(entries: list[dict[str, Any]]) -> list[AllowlistEntry]:
    """Validate, then convert, a list of plain dicts (matching
    ``config.schema.json``'s ``target_allowlist`` item shape) into
    :class:`AllowlistEntry` objects.
    """
    validate_allowlist_entries(entries)
    return [
        AllowlistEntry(
            target_id=e["target_id"],
            base_url=e["base_url"],
            network_class=e["network_class"],
            isolation_claim=e["isolation_claim"],
            authorization_basis=e.get("authorization_basis"),
        )
        for e in entries
    ]


def load_allowlist(path: str | pathlib.Path) -> list[AllowlistEntry]:
    """Load a target allowlist from a plain JSON file. Accepts either:

      * a full guardrail-policy config document (reads its
        ``"target_allowlist"`` top-level key), or
      * a bare JSON array of entries, matching
        ``config.schema.json``'s ``target_allowlist`` shape directly.
    """
    raw = json.loads(pathlib.Path(path).read_text())
    if isinstance(raw, dict) and "target_allowlist" in raw:
        entries = raw["target_allowlist"]
    elif isinstance(raw, list):
        entries = raw
    else:
        raise ValueError(
            f"{path}: expected either a JSON array of target_allowlist entries, or a JSON "
            "object with a top-level 'target_allowlist' key"
        )
    return parse_allowlist_entries(entries)


def resolve_target(target_id: str, allowlist: Sequence[AllowlistEntry]) -> AllowlistDecision:
    """POLICY.md Sec3.1: the orchestrator's scan-start check. A scan
    request must reference a target by ``target_id`` that resolves to an
    entry in the pre-registered allowlist; anything else is rejected
    before any agent is spawned. Distinct from :func:`check_target`,
    which is the network-layer, ``base_url``+``resolved_ip`` re-check run
    on every individual outbound request (Sec3.2/3.3).
    """
    for entry in allowlist:
        if entry.target_id == target_id:
            return AllowlistDecision(
                allowed=True,
                target_id=entry.target_id,
                network_class=entry.network_class,
                isolation_claim=entry.isolation_claim,
                reason=f"target_id {target_id!r} is registered in the allowlist",
            )
    return AllowlistDecision(
        allowed=False,
        target_id=None,
        network_class=None,
        isolation_claim=None,
        reason=(
            f"target_id {target_id!r} is not in the allowlist; rejected before any agent is "
            "spawned (POLICY.md Sec3.1)"
        ),
    )


def _parse_http_endpoint(url: str) -> tuple[str, str, int]:
    """Parse ``url`` into ``(scheme, lowercased hostname, effective port)``,
    comparing structured URL components rather than raw strings/prefixes.

    A naive substring or ``startswith()`` check on URLs is defeatable by a
    lookalike host, e.g.:

      * ``"http://juice-shop:3000.evil.com/..."`` -- the authority here is
        ``juice-shop:3000.evil.com``; the real host is ``juice-shop`` and
        the (invalid, non-integer) "port" is ``3000.evil.com`` -- parsing
        this correctly raises, rather than a naive
        ``startswith("http://juice-shop:3000")`` check wrongly matching.
      * ``"http://juice-shop:3000@evil.com/..."`` -- ``juice-shop:3000``
        here is HTTP userinfo (a username:password), and the real host is
        ``evil.com``. A substring check for ``"juice-shop:3000"`` would
        wrongly match; ``.hostname`` correctly reports ``evil.com``.

    Raises ``ValueError`` on anything unparseable or using an unsupported
    scheme, rather than silently guessing.
    """
    parts = urlsplit(url)
    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"unsupported or missing URL scheme in {url!r}")
    try:
        hostname = parts.hostname  # urllib.parse normalizes this to lowercase
        port = parts.port  # raises ValueError if non-integer (e.g. "3000.evil.com")
    except ValueError as exc:
        raise ValueError(f"malformed URL {url!r}: {exc}") from exc
    if not hostname:
        raise ValueError(f"no hostname in URL {url!r}")
    if port is None:
        port = 443 if scheme == "https" else 80
    return scheme, hostname, port


def _is_sandbox_private_address(ip: IpAddress) -> bool:
    """POLICY.md Sec3.2: require the resolved IP to be
    private/loopback/link-local, using ``ipaddress``'s own
    ``is_private``/``is_loopback``/``is_link_local`` flags -- not a
    hand-rolled CIDR check.

    Defensive unwrap for CVE-2024-4032-class behavior: this checks an
    IPv4-mapped IPv6 address (``::ffff:a.b.c.d``) against its EMBEDDED
    real IPv4 address's own flags, not whatever the IPv6 wrapper form's
    flags happen to report. Empirically verified on this project's
    Python 3.11.9 that ``is_private`` already agrees either way (e.g.
    ``::ffff:8.8.8.8`` correctly reports ``is_private=False``, matching
    the unwrapped public ``8.8.8.8``) -- this unwrap does not depend on
    that holding for every interpreter this code might eventually run
    under, so it is applied unconditionally rather than assumed.

    Known, accepted characteristic (not a bug, not hand-rolled around):
    Python's ``is_private`` also covers a handful of other special-use
    ranges beyond RFC1918/loopback/link-local (e.g. ``0.0.0.0`` and
    ``255.255.255.255`` both report ``is_private=True``). Per this
    module's own instructions, this function uses exactly
    ``is_private``/``is_loopback``/``is_link_local`` as given, rather
    than layering extra hand-rolled exclusions on top of them.
    """
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        ip = mapped
    return ip.is_private or ip.is_loopback or ip.is_link_local


def check_target(
    base_url: str,
    resolved_ip: str,
    allowlist: Sequence[AllowlistEntry],
) -> AllowlistDecision:
    """POLICY.md Sec3.2/3.3: the network-layer re-enforcement check, run
    on every outbound request (including redirects) against the
    request's ACTUAL destination ``base_url`` and its ACTUAL resolved IP
    at connect time.

      * Anything whose ``base_url`` does not match a listed entry's
        ``base_url`` (by parsed scheme+host+port -- see
        :func:`_parse_http_endpoint`) is rejected.
      * For ``network_class == "sandbox-private"``: ``resolved_ip`` MUST
        be private/loopback/link-local (DNS-rebinding guard -- this is
        why the IP is checked at connection time, not the configured
        ``base_url`` string).
      * For ``network_class == "external-intentional"``: requires a
        non-empty ``authorization_basis`` on the matched entry (checked
        here too, defense in depth, even though ``config.schema.json``'s
        own ``allOf`` already requires it structurally at config-load
        time) and applies NO isolation claim / IP check at all.

    Never raises for an ordinary "this isn't allowed" outcome -- a
    malformed ``base_url`` or ``resolved_ip`` is reported via
    ``AllowlistDecision(allowed=False, ...)``, not an exception, so a
    caller on the hot network path cannot be crashed by adversarial
    input.
    """
    try:
        req_scheme, req_host, req_port = _parse_http_endpoint(base_url)
    except ValueError as exc:
        return AllowlistDecision(
            allowed=False,
            target_id=None,
            network_class=None,
            isolation_claim=None,
            reason=f"malformed base_url {base_url!r}: {exc}",
        )

    matched: Optional[AllowlistEntry] = None
    for entry in allowlist:
        try:
            entry_scheme, entry_host, entry_port = _parse_http_endpoint(entry.base_url)
        except ValueError:
            continue
        if (entry_scheme, entry_host, entry_port) == (req_scheme, req_host, req_port):
            matched = entry
            break

    if matched is None:
        return AllowlistDecision(
            allowed=False,
            target_id=None,
            network_class=None,
            isolation_claim=None,
            reason=f"base_url {base_url!r} does not match any allowlisted target (POLICY.md Sec3.1/3.2)",
        )

    if matched.network_class == "external-intentional":
        if not matched.authorization_basis:
            return AllowlistDecision(
                allowed=False,
                target_id=matched.target_id,
                network_class=matched.network_class,
                isolation_claim=matched.isolation_claim,
                reason=(
                    f"target {matched.target_id!r} is network_class=external-intentional but has "
                    "no authorization_basis -- cannot be used as a bare bypass of the private-IP "
                    "rule (POLICY.md Sec3.2)"
                ),
            )
        return AllowlistDecision(
            allowed=True,
            target_id=matched.target_id,
            network_class=matched.network_class,
            isolation_claim=matched.isolation_claim,
            reason=(
                f"target {matched.target_id!r} is network_class=external-intentional "
                f"(authorization_basis={matched.authorization_basis!r}); NO isolation claim "
                "applies (POLICY.md Sec3.2)"
            ),
        )

    # network_class == "sandbox-private" (the only other enum value; the
    # schema's own enum already excludes anything else from ever loading).
    try:
        ip = ipaddress.ip_address(resolved_ip)
    except ValueError:
        return AllowlistDecision(
            allowed=False,
            target_id=matched.target_id,
            network_class=matched.network_class,
            isolation_claim=matched.isolation_claim,
            reason=f"resolved_ip {resolved_ip!r} is not a valid IP address",
        )

    if not _is_sandbox_private_address(ip):
        return AllowlistDecision(
            allowed=False,
            target_id=matched.target_id,
            network_class=matched.network_class,
            isolation_claim=matched.isolation_claim,
            reason=(
                f"target {matched.target_id!r} is network_class=sandbox-private but resolved_ip "
                f"{resolved_ip!r} is not private/loopback/link-local (DNS-rebinding guard, "
                "POLICY.md Sec3.2/3.3)"
            ),
        )

    return AllowlistDecision(
        allowed=True,
        target_id=matched.target_id,
        network_class=matched.network_class,
        isolation_claim=matched.isolation_claim,
        reason=f"target {matched.target_id!r} resolved to private/loopback/link-local address {resolved_ip!r}",
    )
