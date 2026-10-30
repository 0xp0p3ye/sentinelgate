"""Tests for guardrails/allowlist.py.

Run: python3 -m pytest guardrails/tests/test_allowlist.py -v
"""
from __future__ import annotations

import pathlib

import pytest
from jsonschema.exceptions import ValidationError

from guardrails import allowlist

GUARDRAILS_DIR = pathlib.Path(__file__).resolve().parents[1]
DEFAULT_CONFIG_PATH = GUARDRAILS_DIR / "default_config.json"


@pytest.fixture()
def sandbox_allowlist() -> list[allowlist.AllowlistEntry]:
    return allowlist.load_allowlist(DEFAULT_CONFIG_PATH)


@pytest.fixture()
def external_allowlist() -> list[allowlist.AllowlistEntry]:
    return allowlist.parse_allowlist_entries(
        [
            {
                "target_id": "portswigger-lab",
                "base_url": "https://portswigger-net.example",
                "network_class": "external-intentional",
                "isolation_claim": "none",
                "authorization_basis": (
                    "PortSwigger Web Security Academy -- public training lab, "
                    "testing permitted by its own terms"
                ),
            }
        ]
    )


# --- loading / validation -----------------------------------------------
def test_load_allowlist_from_full_config_document(sandbox_allowlist):
    assert {e.target_id for e in sandbox_allowlist} == {"juice-shop", "dvwa"}


def test_load_allowlist_from_bare_array(tmp_path: pathlib.Path):
    import json

    p = tmp_path / "allowlist.json"
    p.write_text(
        json.dumps(
            [
                {
                    "target_id": "juice-shop",
                    "base_url": "http://juice-shop:3000",
                    "network_class": "sandbox-private",
                    "isolation_claim": "container",
                }
            ]
        )
    )
    entries = allowlist.load_allowlist(p)
    assert entries[0].target_id == "juice-shop"


def test_validate_allowlist_entries_rejects_missing_required_field():
    with pytest.raises(ValidationError):
        allowlist.validate_allowlist_entries(
            [{"target_id": "x", "base_url": "http://x:1", "network_class": "sandbox-private"}]
        )


def test_validate_allowlist_entries_rejects_sandbox_private_with_isolation_claim_none():
    with pytest.raises(ValidationError):
        allowlist.validate_allowlist_entries(
            [
                {
                    "target_id": "x",
                    "base_url": "http://x:1",
                    "network_class": "sandbox-private",
                    "isolation_claim": "none",
                }
            ]
        )


def test_validate_allowlist_entries_rejects_external_intentional_without_authorization_basis():
    with pytest.raises(ValidationError):
        allowlist.validate_allowlist_entries(
            [
                {
                    "target_id": "x",
                    "base_url": "https://x.example",
                    "network_class": "external-intentional",
                    "isolation_claim": "none",
                }
            ]
        )


# --- Sec3.1: resolve_target ----------------------------------------------
def test_resolve_target_allows_a_listed_target_id(sandbox_allowlist):
    decision = allowlist.resolve_target("juice-shop", sandbox_allowlist)
    assert decision.allowed is True
    assert decision.network_class == "sandbox-private"


def test_resolve_target_rejects_an_unlisted_target_id(sandbox_allowlist):
    decision = allowlist.resolve_target("production-app", sandbox_allowlist)
    assert decision.allowed is False
    assert "not in the allowlist" in decision.reason


# --- Sec3.2/3.3: check_target, sandbox-private ---------------------------
# NOTE: the real default_config.json entries use Compose *service* names
# (juice-shop / dvwa) -- not container_name (sentinelgate-juice-shop /
# sentinelgate-dvwa) -- matching telemetry/mitmproxy's own documented
# integration contract and db/schema.sql's target_allowlist seed rows, so
# the three don't drift apart. The remaining tests below that still use
# "sentinelgate-juice-shop"-style strings (lookalike/userinfo/bad-scheme
# attacks) are unaffected by which convention is real: they all assert
# allowed=False regardless of hostname spelling.
def test_check_target_allows_private_ip_for_sandbox_private(sandbox_allowlist):
    decision = allowlist.check_target("http://juice-shop:3000", "172.18.0.5", sandbox_allowlist)
    assert decision.allowed is True
    assert decision.target_id == "juice-shop"


def test_check_target_allows_loopback_and_link_local(sandbox_allowlist):
    assert allowlist.check_target("http://dvwa:80", "127.0.0.1", sandbox_allowlist).allowed is True
    assert allowlist.check_target("http://dvwa:80", "169.254.1.5", sandbox_allowlist).allowed is True


def test_check_target_rejects_public_ip_dns_rebinding_guard(sandbox_allowlist):
    decision = allowlist.check_target("http://juice-shop:3000", "8.8.8.8", sandbox_allowlist)
    assert decision.allowed is False
    assert "DNS-rebinding" in decision.reason


def test_check_target_rejects_ipv4_mapped_ipv6_wrapping_a_public_address(sandbox_allowlist):
    """CVE-2024-4032-class check: an IPv4-mapped IPv6 address wrapping a
    PUBLIC IPv4 address must not be treated as private just because of
    its IPv6 form."""
    decision = allowlist.check_target("http://sentinelgate-juice-shop:3000", "::ffff:8.8.8.8", sandbox_allowlist)
    assert decision.allowed is False


def test_check_target_allows_ipv4_mapped_ipv6_wrapping_a_private_address(sandbox_allowlist):
    decision = allowlist.check_target("http://juice-shop:3000", "::ffff:172.18.0.5", sandbox_allowlist)
    assert decision.allowed is True


def test_check_target_rejects_an_unlisted_base_url(sandbox_allowlist):
    decision = allowlist.check_target("http://some-other-host:9999", "172.18.0.5", sandbox_allowlist)
    assert decision.allowed is False
    assert decision.target_id is None


def test_check_target_rejects_malformed_resolved_ip_without_raising(sandbox_allowlist):
    decision = allowlist.check_target("http://sentinelgate-juice-shop:3000", "not-an-ip", sandbox_allowlist)
    assert decision.allowed is False
    decision2 = allowlist.check_target("http://sentinelgate-juice-shop:3000", "", sandbox_allowlist)
    assert decision2.allowed is False


# --- lookalike-URL attacks: must use parsed components, not strings ----
def test_check_target_rejects_hostname_with_port_smuggled_into_it(sandbox_allowlist):
    """'http://sentinelgate-juice-shop:3000.evil.com' -- the authority
    here parses as host='sentinelgate-juice-shop',
    port='3000.evil.com' (an invalid port) -- a naive
    startswith("http://sentinelgate-juice-shop:3000") string check would
    wrongly match this."""
    decision = allowlist.check_target(
        "http://sentinelgate-juice-shop:3000.evil.com/attack", "8.8.8.8", sandbox_allowlist
    )
    assert decision.allowed is False


def test_check_target_rejects_userinfo_smuggling_attack(sandbox_allowlist):
    """'http://sentinelgate-juice-shop:3000@evil.com' --
    'sentinelgate-juice-shop:3000' here is HTTP userinfo; the real host
    is 'evil.com'. A substring check for "sentinelgate-juice-shop:3000"
    would wrongly match; proper URL parsing must not."""
    decision = allowlist.check_target(
        "http://sentinelgate-juice-shop:3000@evil.com/attack", "8.8.8.8", sandbox_allowlist
    )
    assert decision.allowed is False
    assert decision.target_id is None  # must not have matched the juice-shop entry at all


def test_check_target_rejects_bad_scheme(sandbox_allowlist):
    decision = allowlist.check_target("ftp://sentinelgate-juice-shop:3000", "172.18.0.5", sandbox_allowlist)
    assert decision.allowed is False


# --- Sec3.2: external-intentional carve-out -----------------------------
def test_check_target_external_intentional_allows_public_ip_with_authorization_basis(external_allowlist):
    decision = allowlist.check_target("https://portswigger-net.example", "203.0.113.9", external_allowlist)
    assert decision.allowed is True
    assert decision.isolation_claim == "none"
    assert "NO isolation claim" in decision.reason


def test_check_target_external_intentional_without_authorization_basis_is_rejected():
    """Defense in depth: even if a caller somehow constructs an
    AllowlistEntry bypassing validate_allowlist_entries (e.g. hand-built
    in a test or a future caller), check_target re-checks
    authorization_basis itself rather than trusting it was already
    enforced upstream."""
    entry = allowlist.AllowlistEntry(
        target_id="bad-external",
        base_url="https://evil.example",
        network_class="external-intentional",
        isolation_claim="none",
        authorization_basis=None,
    )
    decision = allowlist.check_target("https://evil.example", "203.0.113.9", [entry])
    assert decision.allowed is False
    assert "authorization_basis" in decision.reason
