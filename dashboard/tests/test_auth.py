"""Tests for dashboard/auth.py.

Run: python3 -m pytest dashboard/tests/test_auth.py -v
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from typing import Any

import pytest
from fastapi import HTTPException, Request

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from dashboard import auth  # noqa: E402


@pytest.fixture(autouse=True)
def _reset_auth_cache():
    auth._reset_cache_for_tests()
    yield
    auth._reset_cache_for_tests()


def _make_request(authorization: str | None, x_admin_token: str | None = None) -> Request:
    headers: list[tuple[bytes, bytes]] = []
    if authorization is not None:
        headers.append((b"authorization", authorization.encode("utf-8")))
    if x_admin_token is not None:
        headers.append((b"x-admin-token", x_admin_token.encode("utf-8")))
    scope: dict[str, Any] = {
        "type": "http",
        "headers": headers,
        "method": "GET",
        "path": "/config/vendors",
    }
    return Request(scope)


def test_require_admin_accepts_x_admin_token_header(monkeypatch):
    monkeypatch.setenv(auth.ADMIN_TOKEN_ENV_VAR, "tok-123")
    # No Authorization header at all -- token arrives only via X-Admin-Token,
    # exactly as the browser sends it when the Basic password gate owns
    # Authorization. This must NOT raise.
    asyncio.get_event_loop().run_until_complete(
        auth.require_admin(_make_request(authorization=None, x_admin_token="tok-123"))
    )


def test_require_admin_rejects_wrong_x_admin_token(monkeypatch):
    monkeypatch.setenv(auth.ADMIN_TOKEN_ENV_VAR, "tok-123")
    with pytest.raises(HTTPException) as exc:
        asyncio.get_event_loop().run_until_complete(
            auth.require_admin(_make_request(authorization=None, x_admin_token="wrong"))
        )
    assert exc.value.status_code == 401


def test_require_admin_still_accepts_authorization_bearer(monkeypatch):
    monkeypatch.setenv(auth.ADMIN_TOKEN_ENV_VAR, "tok-123")
    asyncio.get_event_loop().run_until_complete(
        auth.require_admin(_make_request(authorization="Bearer tok-123"))
    )


def test_require_admin_prefers_x_admin_token_over_basic_authorization(monkeypatch):
    # A Basic Authorization header (the page gate) alongside a valid
    # X-Admin-Token must authenticate via the latter, not choke on the former.
    monkeypatch.setenv(auth.ADMIN_TOKEN_ENV_VAR, "tok-123")
    asyncio.get_event_loop().run_until_complete(
        auth.require_admin(_make_request(authorization="Basic c2c6cHc=", x_admin_token="tok-123"))
    )


# ============================================================================
# resolve_admin_token
# ============================================================================


def test_resolve_admin_token_honors_configured_env_var():
    token = auth.resolve_admin_token(env={auth.ADMIN_TOKEN_ENV_VAR: "my-configured-token"})
    assert token == "my-configured-token"


def test_resolve_admin_token_generates_and_caches_when_unset(capsys):
    first = auth.resolve_admin_token(env={})
    second = auth.resolve_admin_token(env={})
    assert first == second
    assert len(first) > 20
    out = capsys.readouterr()
    assert out.err.count("DASHBOARD_ADMIN_TOKEN") >= 1
    assert out.err.count("A new, random admin bearer token has been generated") == 1


# ============================================================================
# require_admin
# ============================================================================


def test_require_admin_passes_with_correct_token(monkeypatch):
    monkeypatch.setenv(auth.ADMIN_TOKEN_ENV_VAR, "the-real-token")
    request = _make_request("Bearer the-real-token")
    asyncio.run(auth.require_admin(request))  # must not raise


def test_require_admin_401s_with_missing_header(monkeypatch):
    monkeypatch.setenv(auth.ADMIN_TOKEN_ENV_VAR, "the-real-token")
    request = _make_request(None)
    with pytest.raises(HTTPException) as excinfo:
        asyncio.run(auth.require_admin(request))
    assert excinfo.value.status_code == 401
    assert excinfo.value.headers.get("WWW-Authenticate") == "Bearer"


def test_require_admin_401s_with_wrong_token(monkeypatch):
    monkeypatch.setenv(auth.ADMIN_TOKEN_ENV_VAR, "the-real-token")
    request = _make_request("Bearer the-WRONG-token")
    with pytest.raises(HTTPException) as excinfo:
        asyncio.run(auth.require_admin(request))
    assert excinfo.value.status_code == 401


def test_require_admin_401s_with_malformed_scheme(monkeypatch):
    monkeypatch.setenv(auth.ADMIN_TOKEN_ENV_VAR, "the-real-token")
    request = _make_request("Basic the-real-token")
    with pytest.raises(HTTPException) as excinfo:
        asyncio.run(auth.require_admin(request))
    assert excinfo.value.status_code == 401


def test_require_admin_401s_not_500_on_non_ascii_token(monkeypatch):
    """secrets.compare_digest raises TypeError on a non-ASCII `str` --
    require_admin must encode to bytes first so this is a clean 401, not
    an unhandled 500."""
    monkeypatch.setenv(auth.ADMIN_TOKEN_ENV_VAR, "the-real-token")
    request = _make_request("Bearer café-not-the-token")
    with pytest.raises(HTTPException) as excinfo:
        asyncio.run(auth.require_admin(request))
    assert excinfo.value.status_code == 401


def test_require_admin_actually_calls_secrets_compare_digest(monkeypatch):
    """Not just "the right status code came back" -- prove the constant-
    time comparison primitive is the thing actually deciding this, by
    spying on dashboard.auth.secrets.compare_digest itself. Possible only
    because require_admin calls it as `secrets.compare_digest(...)` (a
    module-qualified attribute access), not an aliased import bound at
    module-load time."""
    monkeypatch.setenv(auth.ADMIN_TOKEN_ENV_VAR, "the-real-token")
    calls: list[tuple[bytes, bytes]] = []
    real_compare_digest = auth.secrets.compare_digest

    def _spy(a: bytes, b: bytes) -> bool:
        calls.append((a, b))
        return real_compare_digest(a, b)

    monkeypatch.setattr(auth.secrets, "compare_digest", _spy)

    request = _make_request("Bearer the-real-token")
    asyncio.run(auth.require_admin(request))

    assert len(calls) == 1
    assert calls[0] == (b"the-real-token", b"the-real-token")
