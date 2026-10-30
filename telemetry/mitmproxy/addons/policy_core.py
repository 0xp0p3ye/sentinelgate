"""SentinelGate mitmproxy policy -- pure, addon-framework-independent logic.

This module deliberately imports NOTHING from `mitmproxy`. Every decision
function here (allowlist matching, resolved-IP checks, DVWA cookie pinning,
DVWA state-changing-path detection, control-header extraction, flow-record
shaping) takes plain Python values in and returns plain Python values out,
so `telemetry/mitmproxy/tests/test_policy_addon.py` can unit test the real
decision logic directly on the HOST (which has no mitmproxy installed --
confirmed during this build: `pip3 show mitmproxy` found nothing on the dev
host, and the mitmproxy/mitmproxy:12.3.1 image itself runs Python 3.15, not
the host's 3.11.9) without ever importing mitmproxy or running a proxy.

`sentinelgate_policy.py` (the actual mitmproxy addon, loaded via `-s` in the
Dockerfile's CMD) is a thin glue layer: it pulls real values off a
`mitmproxy.http.HTTPFlow`/`ServerConnectionHookData`, calls into this
module, and applies the result (set `flow.response`, mutate a header,
write a log line). No decision logic lives there.

Ground truth this module implements, read in full before writing any of
this, not assumed:
  - guardrails/config.schema.json          (`target_allowlist` item shape)
  - guardrails/POLICY.md Sec3.2/3.3        (resolved-IP re-check, explicit
                                             deny of host.docker.internal /
                                             the Docker host-gateway)
  - sandbox/dvwa/docker-compose.fragment.yml (DEFAULT_SECURITY_LEVEL /
                                             DVWA_SECURITY_LEVEL comment)
  - sandbox/README.md Sec4                 (dvwaSecurityLevelGet() cookie
                                             precedence; security.php /
                                             setup.php mid-run risk; the
                                             one-time setup.php DB-init
                                             requirement)
  - api/evidence_report.schema.json        (VulnClass enum, coverage_ref /
                                             raw_data_ref are uri-reference
                                             strings, never inlined raw data)
"""

from __future__ import annotations

import dataclasses
import hmac
import ipaddress
import json
import re
import socket
import struct
from pathlib import Path
from typing import (
    Callable,
    Collection,
    Iterable,
    Mapping,
    MutableMapping,
    Optional,
    Sequence,
    Union,
)
from urllib.parse import unquote, urlsplit
import posixpath

IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]
IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]

SCHEMA_VERSION = "1.0.0"  # flow-record schema version; see FLOW_LOG_FORMAT.md

# ---------------------------------------------------------------------------
# Section 1: target_allowlist model (guardrails/config.schema.json)
# ---------------------------------------------------------------------------

_TARGET_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,63}$")
_VALID_NETWORK_CLASSES = ("sandbox-private", "external-intentional")
_VALID_ISOLATION_CLAIMS = ("container", "none")


class AllowlistError(ValueError):
    """Raised when a loaded allowlist file does not match
    guardrails/config.schema.json's target_allowlist shape closely enough
    to be used safely. Fail-closed: a caller that gets this should treat
    the allowlist as empty/unusable, never partially-loaded."""


@dataclasses.dataclass(frozen=True)
class AllowlistEntry:
    target_id: str
    base_url: str
    network_class: str  # "sandbox-private" | "external-intentional"
    isolation_claim: str  # "container" | "none"
    authorization_basis: Optional[str] = None

    def __post_init__(self) -> None:
        if not _TARGET_ID_RE.match(self.target_id):
            raise AllowlistError(f"target_id {self.target_id!r} does not match ^[a-z0-9][a-z0-9-]{{1,63}}$")
        if not re.match(r"^https?://", self.base_url):
            raise AllowlistError(f"base_url {self.base_url!r} for target_id {self.target_id!r} must start with http:// or https://")
        if self.network_class not in _VALID_NETWORK_CLASSES:
            raise AllowlistError(f"network_class {self.network_class!r} for target_id {self.target_id!r} is not one of {_VALID_NETWORK_CLASSES}")
        if self.isolation_claim not in _VALID_ISOLATION_CLAIMS:
            raise AllowlistError(f"isolation_claim {self.isolation_claim!r} for target_id {self.target_id!r} is not one of {_VALID_ISOLATION_CLAIMS}")
        if self.network_class == "external-intentional":
            if self.isolation_claim != "none":
                raise AllowlistError(f"target_id {self.target_id!r}: network_class=external-intentional requires isolation_claim=none (guardrails/config.schema.json allOf)")
            if not self.authorization_basis:
                raise AllowlistError(f"target_id {self.target_id!r}: network_class=external-intentional requires a non-empty authorization_basis (guardrails/POLICY.md Sec3.2 -- it 'can't be used as a bare self-serve bypass of the private-IP rule')")
        if self.network_class == "sandbox-private" and self.isolation_claim != "container":
            raise AllowlistError(f"target_id {self.target_id!r}: network_class=sandbox-private requires isolation_claim=container (guardrails/config.schema.json allOf)")

    @property
    def _parsed(self):
        return urlsplit(self.base_url)

    @property
    def scheme(self) -> str:
        return self._parsed.scheme.lower()

    @property
    def host(self) -> str:
        return (self._parsed.hostname or "").lower()

    @property
    def port(self) -> Optional[int]:
        return self._parsed.port


def _default_port_for_scheme(scheme: str) -> Optional[int]:
    return {"http": 80, "https": 443}.get((scheme or "").lower())


def parse_allowlist_entries(raw_entries: Iterable[Mapping]) -> list[AllowlistEntry]:
    """Build AllowlistEntry objects from already-parsed JSON (list of
    dicts). Raises AllowlistError (fail-closed) on the first entry that
    doesn't match the schema's required-field/enum/allOf shape -- this
    module never silently drops a bad entry and keeps going, since a
    partially-loaded allowlist is exactly the kind of "looks configured but
    isn't really" state POLICY.md Sec2.2 warns against for budgets, and the
    same fail-closed-not-silent-clamp principle applies here.
    """
    entries: list[AllowlistEntry] = []
    for i, raw in enumerate(raw_entries):
        missing = [k for k in ("target_id", "base_url", "network_class", "isolation_claim") if k not in raw]
        if missing:
            raise AllowlistError(f"target_allowlist[{i}] is missing required field(s): {missing}")
        entries.append(
            AllowlistEntry(
                target_id=raw["target_id"],
                base_url=raw["base_url"],
                network_class=raw["network_class"],
                isolation_claim=raw["isolation_claim"],
                authorization_basis=raw.get("authorization_basis"),
            )
        )
    if not entries:
        raise AllowlistError("target_allowlist must have at least one entry (guardrails/config.schema.json minItems: 1)")
    return entries


def load_allowlist(path: Union[str, Path]) -> list[AllowlistEntry]:
    """Load+validate target_allowlist entries from a JSON file at `path`.

    Accepts either a bare JSON array (the exact shape of
    `config.schema.json`'s `target_allowlist` property value -- what
    `example-allowlist.json` ships as) or a full guardrail-config-shaped
    object with a top-level `"target_allowlist"` key, so this one loader
    works whether it's pointed at a focused allowlist file or a slice of
    the real guardrails config, without two code paths.
    """
    text = Path(path).read_text(encoding="utf-8")
    data = json.loads(text)
    if isinstance(data, Mapping):
        if "target_allowlist" not in data:
            raise AllowlistError(f"{path}: JSON object has no 'target_allowlist' key")
        raw_entries = data["target_allowlist"]
    elif isinstance(data, list):
        raw_entries = data
    else:
        raise AllowlistError(f"{path}: expected a JSON array or an object with a 'target_allowlist' key, got {type(data).__name__}")
    return parse_allowlist_entries(raw_entries)


# ---------------------------------------------------------------------------
# Section 2: resolved-IP classification
# ---------------------------------------------------------------------------


def normalize_ip(raw: str) -> Optional[IPAddress]:
    """Parse `raw` as an IP address, unwrapping an IPv4-mapped IPv6 address
    (e.g. '::ffff:192.168.1.1') to its real IPv4 form first -- otherwise an
    attacker could wrap a forbidden IPv4 address in IPv6 syntax to slip
    past a check written only in terms of IPv4Address/IPv4Network.
    Returns None if `raw` does not parse as an IP address at all.
    """
    try:
        ip_obj = ipaddress.ip_address(raw.strip())
    except ValueError:
        return None
    mapped = getattr(ip_obj, "ipv4_mapped", None)
    return mapped if mapped is not None else ip_obj


def is_sandbox_eligible_address(ip_obj: IPAddress) -> bool:
    """True if `ip_obj` is private/loopback/link-local -- i.e. could
    plausibly be a sandboxed container's own address (guardrails/POLICY.md
    Sec3.2: RFC1918, 127.0.0.0/8, 169.254.0.0/16, or a Docker internal
    network range). Uses Python's stdlib `ipaddress.*.is_private`, which is
    a superset of POLICY.md's named ranges (it also covers a handful of
    other IANA-reserved, non-globally-routable ranges) -- a safe direction
    to be a superset in, since every POLICY.md-named range is still
    unconditionally covered; it does not make anything *more* permissive.
    This function is NOT the whole check on its own: a host-gateway address
    is typically ALSO private by this definition, which is exactly why
    `evaluate_destination` below checks the explicit forbidden set FIRST,
    before ever falling back to this general rule.
    """
    return bool(ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local)


def resolve_hostname(host: str) -> list[str]:
    """Production resolver: real DNS resolution via socket.getaddrinfo.
    Returns every distinct resolved address (IPv4 and IPv6), deduplicated,
    in the order the resolver returned them. Returns [] on ANY resolution
    failure (NXDOMAIN, timeout, etc.) -- `evaluate_destination` treats an
    empty resolve() result as deny, never as "no opinion, allow it".
    A literal IP string passed as `host` resolves to itself unchanged --
    this is what lets the same function be reused in server_connect(),
    where mitmproxy may already have resolved the hostname by the time the
    hook fires.
    """
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return []
    seen: list[str] = []
    for info in infos:
        ip = info[4][0]
        if ip not in seen:
            seen.append(ip)
    return seen


def _decode_be_hex_ip(hex_str: str) -> Optional[str]:
    """Decode one /proc/net/route hex field (little-endian 32-bit IPv4, as
    the kernel writes it) to dotted-quad. Verified against a real container
    during this build: `/proc/net/route`'s default-route Gateway field
    '010011AC' decodes to '172.17.0.1', the classic Docker bridge gateway,
    using exactly this formula (`socket.inet_ntoa(struct.pack('<L',
    int(hex_str, 16)))`) -- confirmed empirically, not assumed from memory.
    """
    try:
        return socket.inet_ntoa(struct.pack("<L", int(hex_str, 16)))
    except (ValueError, struct.error, OSError):
        return None


def discover_default_gateway_ips(route_path: str = "/proc/net/route") -> set[str]:
    """Every gateway IP this container would use for a *default* (0.0.0.0/0)
    route, read straight from its own kernel routing table. On this
    project's mitmproxy container, `sandbox-juice`/`sandbox-dvwa` are both
    `internal: true` and deliberately get NO default route out
    (sandbox/ISOLATION.md Sec3) -- so the only network that should ever
    produce a hit here is `core`. That is exactly the route a compromised
    or misdirected request could otherwise use to reach the host's Ollama
    (:11434)/Postgres/Redis/Qdrant (guardrails/POLICY.md Sec3.3,
    risk_table.md row 2) via `host.docker.internal` or the bare gateway IP.
    Returns an empty set (fails open on discovery, NOT on the resulting
    allow/deny decision -- see the module docstring on `evaluate_destination`)
    if `route_path` can't be read at all (e.g. non-Linux, or a locked-down
    container), so a discovery failure never raises out of addon startup.
    """
    gateways: set[str] = set()
    try:
        lines = Path(route_path).read_text(encoding="utf-8").splitlines()
    except OSError:
        return gateways
    for line in lines[1:]:
        fields = line.split()
        if len(fields) < 3:
            continue
        _iface, dest_hex, gw_hex = fields[0], fields[1], fields[2]
        if dest_hex != "00000000":
            continue  # only interested in default (0.0.0.0/0) routes
        gw_ip = _decode_be_hex_ip(gw_hex)
        if gw_ip and gw_ip != "0.0.0.0":
            gateways.add(gw_ip)
    return gateways


def discover_default_route_subnets(route_path: str = "/proc/net/route") -> set[ipaddress.IPv4Network]:
    """Every subnet directly reachable through an interface that ALSO has a
    default route -- i.e. every network this container can egress through
    at all. This is the stronger, more general form of
    `discover_default_gateway_ips`: it denies the WHOLE subnet an
    egress-capable interface sits on, not just that subnet's single
    gateway address -- because every OTHER container also attached to that
    same network (on this project's compose file, `core`'s qdrant/postgres/
    redis, and the mitmproxy container's own other IP) is just as
    reachable, and just as forbidden, as the gateway itself.
    `sandbox-juice`/`sandbox-dvwa` should never appear here (no default
    route on an `internal: true` network); if either ever did, that would
    mean the network config had silently changed, and this function would
    then correctly also start denying traffic to it -- not a case this
    function special-cases away.
    NOT verified against the real 3-network (`core` + both sandbox
    networks) attachment in this session -- only against a standalone
    `docker run` with a single default bridge network, which proved the
    /proc/net/route *parsing formula* is correct, not the live compose
    stack's actual multi-NIC layout. Flagged, not assumed; see this
    component's final write-up.
    """
    try:
        lines = Path(route_path).read_text(encoding="utf-8").splitlines()
    except OSError:
        return set()

    default_ifaces: set[str] = set()
    local_routes: list[tuple[str, str, str]] = []
    for line in lines[1:]:
        fields = line.split()
        if len(fields) < 8:
            continue
        iface, dest_hex, gw_hex = fields[0], fields[1], fields[2]
        mask_hex = fields[7]
        if dest_hex == "00000000" and gw_hex != "00000000":
            default_ifaces.add(iface)
        elif gw_hex == "00000000":
            local_routes.append((iface, dest_hex, mask_hex))

    subnets: set[ipaddress.IPv4Network] = set()
    for iface, dest_hex, mask_hex in local_routes:
        if iface not in default_ifaces:
            continue
        network_ip = _decode_be_hex_ip(dest_hex)
        netmask_ip = _decode_be_hex_ip(mask_hex)
        if not network_ip or not netmask_ip:
            continue
        try:
            subnets.add(ipaddress.ip_network(f"{network_ip}/{netmask_ip}", strict=False))
        except ValueError:
            continue
    return subnets


def discover_dns_forbidden_ips(
    hostnames: Sequence[str] = ("host.docker.internal", "gateway.docker.internal"),
    resolve: Callable[[str], Sequence[str]] = resolve_hostname,
) -> set[str]:
    """Resolve the well-known Docker-Desktop host-gateway hostnames and
    return whatever they resolve to. NXDOMAIN (e.g. on a plain Linux Docker
    Engine host with no Desktop VM) is expected and contributes nothing --
    that platform's egress path is instead caught by
    `discover_default_gateway_ips`/`discover_default_route_subnets` above,
    which don't depend on either name resolving at all.
    """
    forbidden: set[str] = set()
    for name in hostnames:
        forbidden.update(resolve(name))
    return forbidden


def discover_self_ips(resolve: Callable[[str], Sequence[str]] = resolve_hostname) -> set[str]:
    """This container's own addresses, best-effort. Blocks a proxied
    request from targeting the proxy's OWN control surface (notably its
    own :8081 web/flow API) -- otherwise a compromised agent path could
    read or tamper with the very telemetry that is supposed to verify it
    independently (guardrails/POLICY.md Sec0). Best-effort because
    resolving the container's own hostname typically yields the address on
    whichever network Docker's /etc/hosts entry happens to point at, not
    necessarily every attached network -- documented as a limitation, not
    a complete self-IP enumeration, since this project's mitmproxy
    container does not have docker.sock access to ask the Docker API
    directly (and deliberately should not -- POLICY.md Sec3.3).
    """
    ips = {"127.0.0.1", "::1"}
    try:
        ips.update(resolve(socket.gethostname()))
    except OSError:
        pass
    return ips


# ---------------------------------------------------------------------------
# Section 3: the allow/deny decision itself
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class AllowDecision:
    allowed: bool
    reason: str
    target_id: Optional[str] = None
    resolved_ips: tuple[str, ...] = ()


def evaluate_destination(
    scheme: str,
    host: str,
    port: Optional[int],
    *,
    allowlist: Sequence[AllowlistEntry],
    resolve: Callable[[str], Sequence[str]],
    forbidden_ips: Collection[str] = (),
    forbidden_networks: Sequence[IPNetwork] = (),
) -> AllowDecision:
    """The single allow/deny decision for one proxied destination.

    Deliberately takes `resolve`/`forbidden_ips`/`forbidden_networks` as
    parameters rather than doing DNS/route-table I/O itself -- this is what
    makes the function pure and directly unit-testable (tests inject a
    fake resolver and a fake forbidden set; production code
    (`sentinelgate_policy.py`) injects `resolve_hostname` and the
    `discover_*` functions' real output).

    Order of checks (guardrails/POLICY.md Sec3):
      1. Exact (scheme, host, port) match against an allowlist entry's
         base_url -- a hostname string alone is not enough (Sec3.1); port
         is included so an allowlisted host can't be used to reach an
         unlisted port on the same box, and default ports are normalised
         so 'http://juice-shop' and 'http://juice-shop:80' are equivalent.
      2. Resolve the matched host to real IP address(es). An empty
         resolve() result is deny, never allow -- a resolver failure must
         never be read as "no opinion" (this is also what makes a later,
         real DNS-rebinding window fail closed: if the second resolution
         inside server_connect() ever comes back empty, that's deny too).
      3. For `network_class=external-intentional`: allowed with NO further
         IP check -- POLICY.md Sec3.2 is explicit that this carve-out "gets
         no isolation claim at all"; `authorization_basis` was already
         required at allowlist-LOAD time (AllowlistEntry.__post_init__),
         not re-checked per-request.
      4. For `network_class=sandbox-private`: EVERY resolved IP must pass,
         in this order --
           a. not in `forbidden_ips` (explicit denylist: host.docker.internal
              /gateway.docker.internal's resolved IPs, the container's own
              default-route gateway(s), the proxy's own addresses),
           b. not inside any `forbidden_networks` CIDR (the whole subnet of
              any egress-capable interface -- catches every OTHER host on
              that same network, not just its gateway),
           c. `is_sandbox_eligible_address()` (private/loopback/link-local).
         Checks (a)/(b) run even though the HOSTNAME already matched an
         allowlist entry in step 1 -- this is the DNS-rebinding-aware
         re-check at the resolved-IP level POLICY.md Sec3.2/3.3 requires:
         a hostname string matching is never, by itself, sufficient proof
         of where a request will actually land.
    """
    host_norm = (host or "").strip().lower().rstrip(".")
    scheme_norm = (scheme or "http").strip().lower()
    port_norm = port if port is not None else _default_port_for_scheme(scheme_norm)

    match: Optional[AllowlistEntry] = None
    for entry in allowlist:
        entry_port = entry.port if entry.port is not None else _default_port_for_scheme(entry.scheme)
        if entry.scheme == scheme_norm and entry.host == host_norm and entry_port == port_norm:
            match = entry
            break

    if match is None:
        return AllowDecision(
            False,
            f"{scheme_norm}://{host_norm}:{port_norm} does not exactly match any target_allowlist "
            f"entry's (scheme, host, port) -- target not allowlisted (guardrails/POLICY.md Sec3.1)",
        )

    ips = tuple(resolve(host_norm) or ())
    if not ips:
        return AllowDecision(
            False,
            f"host {host_norm!r} (matched target_id={match.target_id!r}) did not resolve to any "
            f"address -- a resolver failure is treated as deny, never allow",
            match.target_id,
        )

    if match.network_class == "external-intentional":
        return AllowDecision(
            True,
            f"target_id={match.target_id!r} is network_class=external-intentional -- no isolation "
            f"claim, allowed per its stated authorization_basis (guardrails/POLICY.md Sec3.2)",
            match.target_id,
            ips,
        )

    # network_class == "sandbox-private" from here on (the only other valid value).
    forbidden_ip_set = set(forbidden_ips)
    for raw_ip in ips:
        ip_obj = normalize_ip(raw_ip)
        if ip_obj is None:
            return AllowDecision(False, f"resolved address {raw_ip!r} for target_id={match.target_id!r} is not a parseable IP", match.target_id, ips)
        ip_str = str(ip_obj)
        if ip_str in forbidden_ip_set:
            return AllowDecision(
                False,
                f"resolved IP {ip_str} for target_id={match.target_id!r} is on the forbidden "
                f"host-gateway/self/egress denylist, even though the hostname {host_norm!r} matched "
                f"an allowlist entry -- the hostname string is never trusted on its own "
                f"(guardrails/POLICY.md Sec3.2/3.3)",
                match.target_id,
                ips,
            )
        if any(ip_obj in net for net in forbidden_networks):
            return AllowDecision(
                False,
                f"resolved IP {ip_str} for target_id={match.target_id!r} falls inside a forbidden "
                f"(non-sandbox / egress-capable) network, even though the hostname {host_norm!r} "
                f"matched an allowlist entry",
                match.target_id,
                ips,
            )
        if not is_sandbox_eligible_address(ip_obj):
            return AllowDecision(
                False,
                f"resolved IP {ip_str} for target_id={match.target_id!r} is not a private/loopback/"
                f"link-local address (network_class=sandbox-private requires one)",
                match.target_id,
                ips,
            )

    return AllowDecision(
        True,
        f"target_id={match.target_id!r}: all resolved address(es) {ips} are private/loopback/"
        f"link-local and not on the forbidden set -- allowed",
        match.target_id,
        ips,
    )


# ---------------------------------------------------------------------------
# Section 4: DVWA security-level cookie pin + state-changing-path detection
# ---------------------------------------------------------------------------

VALID_DVWA_SECURITY_LEVELS = ("low", "medium", "high", "impossible")


def normalize_dvwa_security_level(raw: Optional[str]) -> tuple[str, bool]:
    """Returns (level_to_use, was_valid). `raw=None` (env var unset) is the
    normal, valid, documented case -- resolves to 'low' with was_valid=True.
    A non-empty `raw` that isn't one of DVWA's own four levels is a
    configuration error: resolves to the safe 'low' default anyway (so the
    proxy keeps a reproducible, KNOWN level rather than passing through an
    arbitrary string DVWA's own PHP switch/case would likely just treat as
    its unrecognized-value default), but was_valid=False so the caller can
    log this loudly instead of silently masking a typo.
    """
    if raw is None:
        return "low", True
    candidate = raw.strip().lower()
    if candidate in VALID_DVWA_SECURITY_LEVELS:
        return candidate, True
    return "low", False


def _split_cookie_pairs(cookie_header: Optional[str]) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    for part in (cookie_header or "").split(";"):
        part = part.strip()
        if not part:
            continue
        name, sep, value = part.partition("=")
        if not sep:
            # A valueless cookie crumb (rare, technically non-conformant,
            # but don't just silently drop it).
            pairs.append((name.strip(), ""))
        else:
            pairs.append((name.strip(), value.strip()))
    return pairs


def extract_cookie_value(cookie_header: Optional[str], name: str) -> Optional[str]:
    """Returns a representation of the LAST crumb (plain or bracket-array
    form) whose PHP-level base name (`_cookie_crumb_base_name`) is `name`,
    or None if no such crumb is present. Used only for the
    `dvwa_original_security_cookie` tamper-signal log field (see
    sentinelgate_policy.py) -- not a security decision -- but still
    matches on base name, not an exact string, so a `security[x]=...`
    tamper attempt shows up in the log as e.g. `'security[x]=...'`
    (the full original crumb) rather than being invisible just because it
    wasn't spelled exactly `security=...`.
    """
    result = None
    for n, v in _split_cookie_pairs(cookie_header):
        if _cookie_crumb_base_name(n) == name:
            result = v if n == name else f"{n}={v}"
    return result


def _cookie_crumb_base_name(name: str) -> str:
    """The key PHP's own `$_COOKIE` would actually use for this crumb.
    PHP (like GET/POST) supports bracket-array cookie syntax --
    `security[a]=x` populates `$_COOKIE['security'] = ['a' => 'x']`, an
    ARRAY at the `security` key, not a crumb named `security[a]`. The
    part before the first `[` is the real key; everything from `[`
    onward is PHP's own array-path syntax, not part of the name.
    """
    bracket = name.find("[")
    return name[:bracket] if bracket != -1 else name


def pin_dvwa_security_cookie(cookie_header: Optional[str], *, level: str) -> str:
    """Return a new Cookie header value with every existing crumb whose
    PHP-level base name is `security` removed (plain `security=...` AND
    bracket-array forms like `security[x]=...`) and exactly one plain
    `security=<level>` pair appended.

    Per sandbox/README.md Sec4 (dvwaSecurityLevelGet(), confirmed directly
    from digininja/DVWA's dvwa/includes/dvwaPage.inc.php): "If a security
    cookie is present on the request, THAT value wins, unconditionally,"
    with no CSRF/token check on this read path at all. So the only
    reliable pin is to make sure the proxy's own forced value is the ONE
    PHP's `$_COOKIE['security']` resolves to -- which means removing every
    crumb that could contribute to that same key, not just one that
    happens to be spelled exactly `security=...`.

    This function's exact behavior here is empirically verified against a
    real PHP 8 server during this build (`php:8-cli-alpine`, same engine
    family as DVWA's own `php:8-apache` base -- see this component's
    build write-up for the full probe transcript), not assumed from
    memory, because an earlier version of this function got two things
    about PHP's real `$_COOKIE` parsing wrong:
      - Duplicate plain crumbs (`security=impossible; security=low`):
        PHP's `$_COOKIE` takes the FIRST occurrence, not the last, which
        is the opposite of common "HTTP Parameter Pollution" folklore
        that assumes last-wins. This is moot for the fix below, though:
        since every `security`-keyed crumb (of any form) is stripped
        before exactly one pinned plain crumb is appended, there is never
        more than one `security`-keyed crumb left for PHP to arbitrate
        between in the first place.
      - Bracket-array crumbs (`security[a]=x`): PHP's `$_COOKIE['security']`
        becomes an ARRAY, and that array wins over a plain `security=...`
        scalar crumb REGARDLESS of which one appears first or last in the
        header (`security=low; security[a]=x` AND `security[a]=x;
        security=low` both produced `$_COOKIE = {"security": {"a": "x"}}`
        against the real server -- confirmed both orderings, not just
        one). The PREVIOUS version of this function only stripped a crumb
        whose name matched the literal string `security` exactly, so a
        `security[a]=x` crumb sailed through untouched and silently
        defeated the pin entirely -- confirmed as a real, reproducible
        bypass against the live probe, not a hypothetical. Fixed by
        matching on `_cookie_crumb_base_name()` instead of the raw crumb
        name, so every crumb that could contribute to PHP's `security`
        key (plain or bracket-array, any inner key) is removed.

    Percent-encoded cookie NAMES (e.g. `%73ecurity=...` for `security=...`)
    are deliberately NOT unwrapped here -- also empirically checked, not
    assumed: PHP does NOT percent-decode cookie names at all (`%73ecurity`
    and `security` landed as two completely distinct `$_COOKIE` keys
    against the real server), so there is no decoding step to add; the
    literal lowercase match (via `_cookie_crumb_base_name`) already mirrors
    PHP's real behavior exactly.

    Matches base name `security` case-SENSITIVELY -- PHP array keys are
    case-sensitive, so a mixed-case `Security=high` crumb is left alone
    deliberately: DVWA's own `$_COOKIE['security']` lookup would never
    read it either, so there is nothing to pin against it.
    """
    pairs = [(n, v) for (n, v) in _split_cookie_pairs(cookie_header) if _cookie_crumb_base_name(n) != "security"]
    pairs.append(("security", level))
    return "; ".join(f"{n}={v}" for n, v in pairs)


def is_dvwa_state_changing_path(raw_path: str) -> bool:
    """True if `raw_path` targets DVWA's security.php or setup.php -- per
    sandbox/README.md Sec4: "a level change or DB reset mid-run is itself a
    signal worth capturing." Percent-decodes and posixpath.normpath()s the
    path first, then checks every resulting path SEGMENT (case-folded)
    against the two literal filenames -- this catches `/security.php`,
    `/dvwa/security.php`, a PATH_INFO suffix like `/setup.php/x`, and a
    percent-encoded form like `/set%75p.php`, without needing a single
    giant regex.
    """
    path_only = urlsplit(raw_path).path
    decoded = unquote(path_only)
    normalized = posixpath.normpath(decoded) if decoded else decoded
    segments = [s.lower() for s in normalized.split("/") if s]
    return "security.php" in segments or "setup.php" in segments


def is_dvwa_setup_path(raw_path: str) -> bool:
    """Narrower than `is_dvwa_state_changing_path`: true only for
    setup.php, never security.php. Used to scope the bootstrap-token
    bypass to setup.php's one-time, legitimately-automatable DB
    initialization (sandbox/README.md Sec3's "One-time DB setup... DVWA
    does not auto-initialize its schema" note) -- security.php gets NO
    bypass at all, under any token, because nothing in this project's
    design ever has a legitimate automated reason to change the security
    level through DVWA's own UI form instead of this proxy's cookie pin.
    """
    path_only = urlsplit(raw_path).path
    decoded = unquote(path_only)
    normalized = posixpath.normpath(decoded) if decoded else decoded
    segments = [s.lower() for s in normalized.split("/") if s]
    return "setup.php" in segments


def constant_time_eq(a: Optional[str], b: Optional[str]) -> bool:
    """Timing-safe string comparison for the bootstrap-token check -- a
    plain `==` on attacker-reachable secret comparisons is a well-known
    minor side channel; `hmac.compare_digest` costs nothing extra here."""
    if a is None or b is None:
        return False
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


# ---------------------------------------------------------------------------
# Section 5: control-header extraction (orchestrator -> proxy metadata)
# ---------------------------------------------------------------------------

HEADER_SCAN_ID = "X-SentinelGate-Scan-Id"
HEADER_VULN_CLASS = "X-SentinelGate-Vuln-Class"
HEADER_PAYLOAD_ID = "X-SentinelGate-Payload-Id"
HEADER_AGENT_ID = "X-SentinelGate-Agent-Id"
HEADER_BOOTSTRAP_TOKEN = "X-SentinelGate-Bootstrap-Token"

CONTROL_HEADER_PREFIX = "x-sentinelgate-"  # every header in this family is stripped before forwarding

_SCAN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
_VULN_CLASS_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def sanitize_token(raw: Optional[str], pattern: re.Pattern) -> Optional[str]:
    """Validate an externally-settable header value against a safe
    charset before it is ever used as, or embedded in, a filesystem path
    component. Returns None (never the raw value) on any mismatch -- a
    caller that gets None must fall back to a safe default bucket, never
    pass the raw string through. This matters because, while
    X-SentinelGate-Scan-Id is documented as orchestrator-set
    (telemetry/mitmproxy/FLOW_LOG_FORMAT.md), the agent's own HTTP client
    is what actually sends the request this header rides on -- the value
    is never treated as trusted-by-construction here.
    """
    if raw is None:
        return None
    raw = raw.strip()
    if raw and pattern.match(raw):
        return raw
    return None


def sanitize_scan_id(raw: Optional[str]) -> Optional[str]:
    return sanitize_token(raw, _SCAN_ID_RE)


def sanitize_vuln_class(raw: Optional[str]) -> Optional[str]:
    return sanitize_token(raw, _VULN_CLASS_RE)


@dataclasses.dataclass(frozen=True)
class ControlHeaders:
    scan_id: Optional[str]  # sanitized; None if absent or invalid
    scan_id_raw: Optional[str]  # as received, for logging a bad value
    vuln_class: Optional[str]
    payload_id: Optional[str]
    agent_id: Optional[str]
    bootstrap_token: Optional[str]


def extract_control_headers(headers: Mapping[str, str]) -> ControlHeaders:
    """Pure extraction from a plain, case-sensitive-keyed mapping. The
    mitmproxy glue layer is responsible for handing this a mapping already
    keyed by whatever case mitmproxy preserves -- this function lower-cases
    every key itself before lookup, so it works regardless.
    """
    lower_map = {str(k).lower(): v for k, v in headers.items()}
    scan_id_raw = lower_map.get(HEADER_SCAN_ID.lower())
    return ControlHeaders(
        scan_id=sanitize_scan_id(scan_id_raw),
        scan_id_raw=scan_id_raw,
        vuln_class=sanitize_vuln_class(lower_map.get(HEADER_VULN_CLASS.lower())),
        payload_id=lower_map.get(HEADER_PAYLOAD_ID.lower()),
        agent_id=lower_map.get(HEADER_AGENT_ID.lower()),
        bootstrap_token=lower_map.get(HEADER_BOOTSTRAP_TOKEN.lower()),
    )


def is_control_header(name: str) -> bool:
    return name.lower().startswith(CONTROL_HEADER_PREFIX)


# ---------------------------------------------------------------------------
# Section 6: flow-record shaping (see FLOW_LOG_FORMAT.md for the full spec)
# ---------------------------------------------------------------------------


def safe_scan_id_for_filename(scan_id: Optional[str]) -> str:
    """The filename bucket a flow record is written under. A missing or
    invalid scan_id (sanitize_scan_id already returned None for it) goes to
    a fixed fallback bucket, never a raw/attacker-influenced string used
    as a path component -- see sanitize_scan_id's docstring."""
    return scan_id if scan_id else "_unscoped"


def cap_body(data: Optional[bytes], max_bytes: int) -> tuple[Optional[bytes], bool]:
    """Truncate `data` to at most `max_bytes`. Returns (possibly-truncated
    bytes-or-None, was_truncated). Kept as a tiny pure helper so the
    truncation decision itself is unit-testable without touching the
    filesystem.

    `None` AND empty bytes (`b""`) both return `(None, False)` --
    FLOW_LOG_FORMAT.md documents `*_body_ref` as "null if empty", and a
    zero-length body (the common case: a GET request with no body) is
    exactly that -- nothing worth a body-ref file at all, not a
    zero-byte file with a ref pointing at it. An earlier version of this
    function only special-cased `None` and let `b""` fall through to the
    "not truncated, write it" branch, which produced a non-null
    `*_body_ref` pointing at an empty file for every bodyless request --
    caught via this component's own standalone-container smoke test, not
    assumed correct from reading the code alone.
    """
    if not data:
        return None, False
    if len(data) <= max_bytes:
        return data, False
    return data[:max_bytes], True


def coverage_ref_for(scan_id_bucket: str, vuln_class: Optional[str]) -> str:
    """The `coverage_ref` convention a Finding should point at
    (api/evidence_report.schema.json: 'format: uri-reference', 'Pointer to
    the mitmproxy coverage-log slice'). A relative URI-reference whose path
    is this scan's exact flow-log filename (relative to the /flows volume
    root) and whose query tells a consumer which lines constitute this
    class's coverage evidence. See FLOW_LOG_FORMAT.md for the full,
    authoritative spec -- this function is the one place that convention
    is actually constructed, so the doc and the code can't drift apart
    silently.
    """
    suffix = f"?vuln_class={vuln_class}" if vuln_class else ""
    return f"{scan_id_bucket}.jsonl{suffix}"


def build_flow_record(
    *,
    flow_id: str,
    scan_id_bucket: str,
    scan_id_raw: Optional[str],
    vuln_class: Optional[str],
    payload_id: Optional[str],
    agent_id: Optional[str],
    method: str,
    url: str,
    target_id: Optional[str],
    timestamp_start: float,
    timestamp_end: Optional[float],
    status_code: Optional[int],
    request_headers: Mapping[str, str],
    response_headers: Optional[Mapping[str, str]],
    request_body_ref: Optional[str],
    response_body_ref: Optional[str],
    request_body_truncated: bool,
    response_body_truncated: bool,
    policy_allowed: bool,
    policy_reason: str,
    dvwa_cookie_pinned: bool,
    dvwa_original_security_cookie: Optional[str],
    blocked_dvwa_state_change: bool,
    error: Optional[str] = None,
) -> dict:
    """Build exactly one JSON-serializable flow record, matching
    FLOW_LOG_FORMAT.md field-for-field. Pure: no file I/O, no mitmproxy
    types in or out -- the glue layer converts mitmproxy's Headers objects
    to plain dicts before calling this, and writes the returned dict as one
    JSON line itself.
    """
    return {
        "schema_version": SCHEMA_VERSION,
        "record_type": "http_flow",
        "flow_id": flow_id,
        "scan_id": scan_id_bucket if scan_id_bucket != "_unscoped" else None,
        "scan_id_raw": scan_id_raw,
        "vuln_class": vuln_class,
        "payload_id": payload_id,
        "agent_id": agent_id,
        "method": method,
        "url": url,
        "target_id": target_id,
        "timestamp_start": timestamp_start,
        "timestamp_end": timestamp_end,
        "status_code": status_code,
        "request_headers": dict(request_headers),
        "response_headers": dict(response_headers) if response_headers is not None else None,
        "request_body_ref": request_body_ref,
        "response_body_ref": response_body_ref,
        "request_body_truncated": request_body_truncated,
        "response_body_truncated": response_body_truncated,
        "policy_decision": {"allowed": policy_allowed, "reason": policy_reason},
        "dvwa_cookie_pinned": dvwa_cookie_pinned,
        "dvwa_original_security_cookie": dvwa_original_security_cookie,
        "blocked_dvwa_state_change": blocked_dvwa_state_change,
        "error": error,
    }
