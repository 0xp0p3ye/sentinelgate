"""Unit tests for telemetry/mitmproxy/addons/policy_core.py -- the pure,
addon-framework-independent decision logic behind
telemetry/mitmproxy/addons/sentinelgate_policy.py.

Deliberately imports ONLY `policy_core` (see conftest.py), never
`mitmproxy` itself or `sentinelgate_policy` -- mitmproxy is not installed
on this host (confirmed during this build: `pip3 show mitmproxy` found
nothing), and the pulled mitmproxy/mitmproxy:12.3.1 image runs a different
Python (3.15) than this host (3.11.9) anyway. Every decision this suite
needs to prove -- allowlist matching, resolved-IP checks (including the
DNS-rebinding-aware forbidden-set re-check), and DVWA cookie pinning -- is
expressible purely against policy_core's functions, with no mitmproxy
process required.

Required assertions from this component's own build brief, each with its
own test below:
  1. an allowlisted juice-shop/dvwa request passes
     -> test_allowlisted_juice_shop_request_is_allowed,
        test_allowlisted_dvwa_request_is_allowed
  2. a request to a disallowed host is rejected
     -> test_disallowed_host_is_rejected
  3. a request resolving to host.docker.internal's gateway is rejected
     even if some allowlist entry's hostname string superficially matches
     -> test_host_docker_internal_gateway_rejected_despite_hostname_match
  4. the DVWA cookie gets forcibly set to the configured value even when
     the incoming request already carried a different `security` cookie
     value
     -> test_dvwa_cookie_forcibly_overwritten_even_with_different_value
"""

import ipaddress
import json
from pathlib import Path

import pytest

import policy_core as core

# ---------------------------------------------------------------------------
# Shared fixtures: a small allowlist mirroring example-allowlist.json plus
# one external-intentional entry, so every network_class branch is exercised.
# ---------------------------------------------------------------------------

JUICE_ENTRY = core.AllowlistEntry(
    target_id="juice-shop",
    base_url="http://juice-shop:3000",
    network_class="sandbox-private",
    isolation_claim="container",
)
DVWA_ENTRY = core.AllowlistEntry(
    target_id="dvwa",
    base_url="http://dvwa:80",
    network_class="sandbox-private",
    isolation_claim="container",
)
EXTERNAL_ENTRY = core.AllowlistEntry(
    target_id="psw-academy",
    base_url="https://portswigger-labs.example.net",
    network_class="external-intentional",
    isolation_claim="none",
    authorization_basis="PortSwigger Web Security Academy -- public training lab, testing permitted by its own terms",
)

ALLOWLIST = [JUICE_ENTRY, DVWA_ENTRY, EXTERNAL_ENTRY]


def make_resolver(mapping):
    """Injected fake DNS resolver for evaluate_destination(). Returns []
    (never raises) for any host not in `mapping`, matching
    policy_core.resolve_hostname's own documented "failure -> []" contract.
    """

    def _resolve(host):
        return mapping.get(host, [])

    return _resolve


# ---------------------------------------------------------------------------
# Required test 1: an allowlisted juice-shop/dvwa request passes
# ---------------------------------------------------------------------------


def test_allowlisted_juice_shop_request_is_allowed():
    resolver = make_resolver({"juice-shop": ["172.20.0.5"]})
    decision = core.evaluate_destination(
        "http", "juice-shop", 3000, allowlist=ALLOWLIST, resolve=resolver,
    )
    assert decision.allowed is True
    assert decision.target_id == "juice-shop"
    assert decision.resolved_ips == ("172.20.0.5",)


def test_allowlisted_dvwa_request_is_allowed():
    resolver = make_resolver({"dvwa": ["172.21.0.7"]})
    decision = core.evaluate_destination(
        "http", "dvwa", 80, allowlist=ALLOWLIST, resolve=resolver,
    )
    assert decision.allowed is True
    assert decision.target_id == "dvwa"


def test_allowlisted_juice_shop_default_port_normalisation():
    """base_url has no explicit port in this form; scheme-default (80 for
    http) must still match an explicit request to port 80."""
    entry = core.AllowlistEntry(
        target_id="no-port-target",
        base_url="http://no-port-target",
        network_class="sandbox-private",
        isolation_claim="container",
    )
    resolver = make_resolver({"no-port-target": ["172.22.0.9"]})
    decision = core.evaluate_destination(
        "http", "no-port-target", 80, allowlist=[entry], resolve=resolver,
    )
    assert decision.allowed is True


# ---------------------------------------------------------------------------
# Required test 2: a request to a disallowed host is rejected
# ---------------------------------------------------------------------------


def test_disallowed_host_is_rejected():
    resolver = make_resolver({"evil.example.com": ["93.184.216.34"]})
    decision = core.evaluate_destination(
        "http", "evil.example.com", 80, allowlist=ALLOWLIST, resolve=resolver,
    )
    assert decision.allowed is False
    assert decision.target_id is None
    assert "does not exactly match any target_allowlist" in decision.reason


def test_port_mismatch_against_allowlisted_host_is_rejected():
    """Same hostname as a real allowlist entry, different port -- must not
    be allowed just because the host string matches."""
    resolver = make_resolver({"juice-shop": ["172.20.0.5"]})
    decision = core.evaluate_destination(
        "http", "juice-shop", 9999, allowlist=ALLOWLIST, resolve=resolver,
    )
    assert decision.allowed is False


def test_empty_allowlist_denies_everything():
    """Fail-closed: if the allowlist failed to load (addon falls back to
    []), nothing is ever allowed -- not even what would otherwise be a
    legitimate target."""
    resolver = make_resolver({"juice-shop": ["172.20.0.5"]})
    decision = core.evaluate_destination(
        "http", "juice-shop", 3000, allowlist=[], resolve=resolver,
    )
    assert decision.allowed is False


# ---------------------------------------------------------------------------
# Required test 3: a request resolving to host.docker.internal's gateway is
# rejected even if some allowlist entry's hostname string superficially
# matches.
# ---------------------------------------------------------------------------


def test_host_docker_internal_gateway_rejected_despite_hostname_match():
    """Simulates DNS rebinding / a compromised resolver: the hostname
    string 'juice-shop' textually matches a real target_allowlist entry,
    but the injected resolver returns the Docker-Desktop host-gateway
    address instead of the real sandbox container's address. The
    forbidden-IP check must still reject this -- proving the resolved-IP
    re-check genuinely runs and is not short-circuited by the earlier
    hostname match (guardrails/POLICY.md Sec3.2/3.3).

    Uses a PRIVATE-looking gateway address (192.168.65.254 -- Docker
    Desktop's historical default gateway convention), not a public one, on
    purpose: a public IP would also be caught by the generic "not a
    private address" fallback check below, which would prove nothing about
    whether the explicit forbidden-set check is the one actually firing.
    """
    gateway_ip = "192.168.65.254"
    resolver = make_resolver({"juice-shop": [gateway_ip]})
    decision = core.evaluate_destination(
        "http",
        "juice-shop",
        3000,
        allowlist=ALLOWLIST,
        resolve=resolver,
        forbidden_ips={gateway_ip},
    )
    assert decision.allowed is False
    assert decision.target_id == "juice-shop"  # the hostname DID match an entry
    assert gateway_ip in decision.reason
    assert "forbidden" in decision.reason


def test_forbidden_network_rejected_despite_hostname_match():
    """Same idea, via the whole-subnet forbidden_networks check (e.g. the
    `core` network's CIDR, which covers every OTHER container on it --
    qdrant/postgres/redis -- not just a single gateway IP)."""
    rebind_ip = "172.30.5.9"
    resolver = make_resolver({"dvwa": [rebind_ip]})
    decision = core.evaluate_destination(
        "http",
        "dvwa",
        80,
        allowlist=ALLOWLIST,
        resolve=resolver,
        forbidden_networks=[ipaddress.ip_network("172.30.0.0/16")],
    )
    assert decision.allowed is False
    assert decision.target_id == "dvwa"
    assert "forbidden" in decision.reason


def test_ipv4_mapped_ipv6_gateway_is_still_caught():
    """An IPv4-mapped IPv6 address (::ffff:<ipv4>) must not slip past the
    forbidden-IP check just because it's spelled in IPv6 syntax."""
    gateway_ip = "192.168.65.254"
    wrapped = f"::ffff:{gateway_ip}"
    resolver = make_resolver({"juice-shop": [wrapped]})
    decision = core.evaluate_destination(
        "http",
        "juice-shop",
        3000,
        allowlist=ALLOWLIST,
        resolve=resolver,
        forbidden_ips={gateway_ip},
    )
    assert decision.allowed is False


def test_resolver_failure_is_denied_not_allowed():
    resolver = make_resolver({})  # 'juice-shop' resolves to nothing
    decision = core.evaluate_destination(
        "http", "juice-shop", 3000, allowlist=ALLOWLIST, resolve=resolver,
    )
    assert decision.allowed is False
    assert "did not resolve" in decision.reason


def test_public_ip_for_sandbox_private_target_is_rejected():
    resolver = make_resolver({"juice-shop": ["93.184.216.34"]})
    decision = core.evaluate_destination(
        "http", "juice-shop", 3000, allowlist=ALLOWLIST, resolve=resolver,
    )
    assert decision.allowed is False
    assert "not a private" in decision.reason


def test_external_intentional_target_allowed_without_private_ip_check():
    resolver = make_resolver({"portswigger-labs.example.net": ["93.184.216.34"]})
    decision = core.evaluate_destination(
        "https",
        "portswigger-labs.example.net",
        443,
        allowlist=ALLOWLIST,
        resolve=resolver,
    )
    assert decision.allowed is True
    assert decision.target_id == "psw-academy"


# ---------------------------------------------------------------------------
# Required test 4: the DVWA cookie gets forcibly set to the configured
# value even when the incoming request already carried a different
# `security` cookie value.
# ---------------------------------------------------------------------------


def test_dvwa_cookie_forcibly_overwritten_even_with_different_value():
    original = "PHPSESSID=abc123; security=impossible"
    pinned = core.pin_dvwa_security_cookie(original, level="low")
    assert "security=low" in pinned
    assert "security=impossible" not in pinned
    assert "PHPSESSID=abc123" in pinned


def test_dvwa_cookie_dedupes_multiple_security_pairs():
    """An agent sending two conflicting `security` cookies hoping only the
    first occurrence gets touched must not end up with two cookies in the
    pinned output."""
    original = "security=high; foo=bar; security=medium"
    pinned = core.pin_dvwa_security_cookie(original, level="low")
    assert pinned.count("security=") == 1
    assert "security=low" in pinned
    assert "foo=bar" in pinned


def test_dvwa_cookie_set_when_header_absent_entirely():
    pinned = core.pin_dvwa_security_cookie(None, level="low")
    assert pinned == "security=low"


def test_dvwa_cookie_strips_bracket_array_form_too():
    """Empirically confirmed bug fix: PHP's $_COOKIE treats
    `security[a]=x` as building an ARRAY at the `security` key, which
    beat a plain `security=low` scalar crumb in BOTH orderings when
    checked against a real PHP 8 server during this build -- so the pin
    must strip bracket-array crumbs too, not just an exact `security=`
    match, or the pin is silently defeated."""
    original = "foo=bar; security[a]=x; security=impossible"
    pinned = core.pin_dvwa_security_cookie(original, level="low")
    assert pinned.count("security") == 1  # not "security[a]=x" AND "security=low" both surviving
    assert "security=low" in pinned
    assert "security[" not in pinned
    assert "foo=bar" in pinned


def test_dvwa_cookie_strips_bracket_array_form_any_inner_key():
    pinned = core.pin_dvwa_security_cookie("security[level]=whatever", level="low")
    assert pinned == "security=low"


def test_extract_cookie_value_reports_bracket_form_as_tamper_signal():
    value = core.extract_cookie_value("security[a]=x", "security")
    assert value == "security[a]=x"
    assert core.extract_cookie_value("security=impossible", "security") == "impossible"
    assert core.extract_cookie_value("foo=bar", "security") is None


def test_dvwa_cookie_case_sensitive_name_left_alone():
    """Mirrors DVWA's own PHP $_COOKIE['security'] lookup, which is
    case-sensitive -- a differently-cased crumb is not something DVWA
    itself would ever read, so it is left untouched rather than treated as
    the same cookie."""
    original = "Security=high"
    pinned = core.pin_dvwa_security_cookie(original, level="low")
    assert "Security=high" in pinned
    assert "security=low" in pinned


# ---------------------------------------------------------------------------
# DVWA state-changing path detection (security.php / setup.php blocking)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        "/security.php",
        "/dvwa/security.php",
        "/setup.php",
        "/security.php/extra",
        "/set%75p.php",  # percent-encoded 'u' in setup.php
    ],
)
def test_dvwa_state_changing_paths_detected(path):
    assert core.is_dvwa_state_changing_path(path) is True


@pytest.mark.parametrize(
    "path",
    ["/", "/login.php", "/vulnerabilities/sqli/", "/hackable/uploads/x.php"],
)
def test_non_state_changing_paths_not_flagged(path):
    assert core.is_dvwa_state_changing_path(path) is False


def test_only_setup_php_is_eligible_for_bootstrap_bypass():
    assert core.is_dvwa_setup_path("/setup.php") is True
    assert core.is_dvwa_setup_path("/security.php") is False


# ---------------------------------------------------------------------------
# Allowlist loading / schema-shape validation
# ---------------------------------------------------------------------------


def test_load_allowlist_from_example_file():
    path = Path(__file__).resolve().parent.parent / "example-allowlist.json"
    entries = core.load_allowlist(path)
    ids = {e.target_id for e in entries}
    assert ids == {"juice-shop", "dvwa"}
    for e in entries:
        assert e.network_class == "sandbox-private"
        assert e.isolation_claim == "container"


def test_load_allowlist_accepts_wrapped_object_shape(tmp_path):
    wrapped = {"target_allowlist": [{
        "target_id": "wrapped-target",
        "base_url": "http://wrapped:8000",
        "network_class": "sandbox-private",
        "isolation_claim": "container",
    }]}
    p = tmp_path / "wrapped.json"
    p.write_text(json.dumps(wrapped))
    entries = core.load_allowlist(p)
    assert entries[0].target_id == "wrapped-target"


def test_external_intentional_without_authorization_basis_rejected():
    with pytest.raises(core.AllowlistError):
        core.AllowlistEntry(
            target_id="bad-external",
            base_url="https://example.com",
            network_class="external-intentional",
            isolation_claim="none",
            authorization_basis="",
        )


def test_sandbox_private_with_wrong_isolation_claim_rejected():
    with pytest.raises(core.AllowlistError):
        core.AllowlistEntry(
            target_id="bad-internal",
            base_url="http://foo:80",
            network_class="sandbox-private",
            isolation_claim="none",
        )


def test_invalid_target_id_pattern_rejected():
    with pytest.raises(core.AllowlistError):
        core.AllowlistEntry(
            target_id="Bad_ID!",
            base_url="http://foo:80",
            network_class="sandbox-private",
            isolation_claim="container",
        )


def test_example_allowlist_matches_guardrails_schema_subschema():
    """The shipped example-allowlist.json must validate against
    guardrails/config.schema.json's own target_allowlist item shape --
    not just against this module's own (necessarily looser, since it has
    to also accept hand-built test fixtures) AllowlistEntry validation."""
    jsonschema = pytest.importorskip("jsonschema")
    repo_root = Path(__file__).resolve().parents[3]
    schema_path = repo_root / "guardrails" / "config.schema.json"
    allowlist_path = Path(__file__).resolve().parent.parent / "example-allowlist.json"
    if not schema_path.exists():
        pytest.skip(f"guardrails schema not found at {schema_path}")
    full_schema = json.loads(schema_path.read_text())
    item_schema = full_schema["properties"]["target_allowlist"]["items"]
    entries = json.loads(allowlist_path.read_text())
    assert len(entries) >= 1
    validator = jsonschema.Draft202012Validator(
        item_schema, format_checker=jsonschema.Draft202012Validator.FORMAT_CHECKER
    )
    for entry in entries:
        validator.validate(entry)


# ---------------------------------------------------------------------------
# Control headers (scan-id / vuln-class / payload-id / agent-id extraction)
# ---------------------------------------------------------------------------


def test_control_headers_extracted():
    headers = {
        "X-SentinelGate-Scan-Id": "abc-123_XYZ",
        "X-SentinelGate-Vuln-Class": "sqli",
        "X-SentinelGate-Payload-Id": "p007",
        "X-SentinelGate-Agent-Id": "sqli-static",
        "Host": "juice-shop",
    }
    control = core.extract_control_headers(headers)
    assert control.scan_id == "abc-123_XYZ"
    assert control.vuln_class == "sqli"
    assert control.payload_id == "p007"
    assert control.agent_id == "sqli-static"


def test_invalid_scan_id_header_sanitized_to_none_but_raw_kept():
    control = core.extract_control_headers({"X-SentinelGate-Scan-Id": "../../etc/passwd"})
    assert control.scan_id is None
    assert control.scan_id_raw == "../../etc/passwd"
    assert core.safe_scan_id_for_filename(control.scan_id) == "_unscoped"


def test_missing_scan_id_header_goes_to_unscoped_bucket():
    control = core.extract_control_headers({})
    assert control.scan_id is None
    assert core.safe_scan_id_for_filename(control.scan_id) == "_unscoped"


def test_is_control_header():
    assert core.is_control_header("X-SentinelGate-Scan-Id") is True
    assert core.is_control_header("x-sentinelgate-vuln-class") is True
    assert core.is_control_header("Cookie") is False
    assert core.is_control_header("Host") is False


# ---------------------------------------------------------------------------
# Misc pure helpers
# ---------------------------------------------------------------------------


def test_cap_body_truncates_and_flags():
    data = b"x" * 100
    capped, truncated = core.cap_body(data, 10)
    assert capped == b"x" * 10
    assert truncated is True

    capped2, truncated2 = core.cap_body(data, 1000)
    assert capped2 == data
    assert truncated2 is False

    capped3, truncated3 = core.cap_body(None, 10)
    assert capped3 is None
    assert truncated3 is False


def test_cap_body_empty_bytes_treated_as_no_body():
    """Regression test: a zero-length body (e.g. a GET request with no
    body) must produce (None, False), the same as a missing body --
    otherwise every bodyless request gets a non-null *_body_ref pointing
    at a zero-byte file, contradicting FLOW_LOG_FORMAT.md's documented
    'null if empty' contract (caught via a live container smoke test)."""
    capped, truncated = core.cap_body(b"", 10)
    assert capped is None
    assert truncated is False


def test_normalize_dvwa_security_level_defaults_and_invalid():
    assert core.normalize_dvwa_security_level(None) == ("low", True)
    assert core.normalize_dvwa_security_level("IMPOSSIBLE") == ("impossible", True)
    assert core.normalize_dvwa_security_level("garbage") == ("low", False)


def test_coverage_ref_for_matches_documented_convention():
    ref = core.coverage_ref_for("scan-123", "sqli")
    assert ref == "scan-123.jsonl?vuln_class=sqli"
    ref_no_class = core.coverage_ref_for("scan-123", None)
    assert ref_no_class == "scan-123.jsonl"


def test_constant_time_eq():
    assert core.constant_time_eq("abc", "abc") is True
    assert core.constant_time_eq("abc", "abd") is False
    assert core.constant_time_eq(None, "abc") is False
    assert core.constant_time_eq("abc", None) is False


def test_normalize_ip_unwraps_ipv4_mapped():
    obj = core.normalize_ip("::ffff:10.0.0.5")
    assert str(obj) == "10.0.0.5"
    assert isinstance(obj, ipaddress.IPv4Address)


def test_normalize_ip_returns_none_for_garbage():
    assert core.normalize_ip("not-an-ip") is None


def test_is_sandbox_eligible_address():
    assert core.is_sandbox_eligible_address(ipaddress.ip_address("10.1.2.3")) is True
    assert core.is_sandbox_eligible_address(ipaddress.ip_address("172.20.0.5")) is True
    assert core.is_sandbox_eligible_address(ipaddress.ip_address("192.168.1.1")) is True
    assert core.is_sandbox_eligible_address(ipaddress.ip_address("127.0.0.1")) is True
    assert core.is_sandbox_eligible_address(ipaddress.ip_address("169.254.1.1")) is True
    assert core.is_sandbox_eligible_address(ipaddress.ip_address("93.184.216.34")) is False


def test_decode_be_hex_ip_matches_confirmed_proc_net_route_sample():
    """Pinned to the exact sample line this project confirmed empirically
    from a real container's /proc/net/route during this build:
    Gateway field '010011AC' -> 172.17.0.1 (Docker's classic default
    bridge gateway)."""
    assert core._decode_be_hex_ip("010011AC") == "172.17.0.1"
    assert core._decode_be_hex_ip("00000000") == "0.0.0.0"


def test_discover_default_gateway_ips_parses_real_sample(tmp_path):
    sample = (
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
        "eth0\t00000000\t010011AC\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"
        "eth0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n"
    )
    route_file = tmp_path / "route"
    route_file.write_text(sample)
    gateways = core.discover_default_gateway_ips(str(route_file))
    assert gateways == {"172.17.0.1"}


def test_discover_default_route_subnets_parses_real_sample(tmp_path):
    sample = (
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
        "eth0\t00000000\t010011AC\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"
        "eth0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n"
    )
    route_file = tmp_path / "route"
    route_file.write_text(sample)
    subnets = core.discover_default_route_subnets(str(route_file))
    assert subnets == {ipaddress.ip_network("172.17.0.0/16")}


def test_discover_functions_degrade_gracefully_without_proc_net_route():
    assert core.discover_default_gateway_ips("/no/such/path") == set()
    assert core.discover_default_route_subnets("/no/such/path") == set()
