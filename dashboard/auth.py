"""dashboard/auth.py -- bearer-token gate for the /config/* admin surface.

The dashboard's reporting and review endpoints (GET /scans*,
GET /reviews/pending, POST /reviews, POST /ingest, GET /analytics/*) have NO
authentication. The vendor/API-key config surface is a different risk class: it
can create, view, and test third-party API key configuration, so every
`/config/*` route -- read AND write -- is gated behind the `require_admin`
dependency below.

DASHBOARD_ADMIN_TOKEN / generate-and-print-once
-------------------------------------------------
Same pattern as dashboard/crypto.py's DASHBOARD_ENCRYPTION_KEY: read from
the `DASHBOARD_ADMIN_TOKEN` env var; if unset, generate one, cache it for
this process's life, and print it ONCE to stderr with instructions to set
it for next time. Held in memory only, never persisted.

Same `--reload` gotcha as DASHBOARD_ENCRYPTION_KEY: uvicorn's `--reload`
spawns a fresh worker process on every code change, and if this env var
is still unset at that point, every reload generates and prints a brand
new token -- whatever bearer value a client/UI was using a moment ago
stops working with no warning beyond this process's own stderr.

Run: python3 -m pytest dashboard/tests/test_auth.py -v
"""

from __future__ import annotations

import os
import secrets
import sys
from collections.abc import Mapping
from typing import Optional

from fastapi import HTTPException, Request

ADMIN_TOKEN_ENV_VAR = "DASHBOARD_ADMIN_TOKEN"

_cached_generated_token: Optional[str] = None


def _announce_generated_token(token: str) -> None:
    print(
        "\n"
        + "=" * 78
        + "\n"
        "SentinelGate dashboard: DASHBOARD_ADMIN_TOKEN is not set.\n"
        "A new, random admin bearer token has been generated for THIS PROCESS\n"
        "ONLY. It gates every /config/* endpoint (vendor/API-key management\n"
        "and the read-only guardrail-config view) -- GET/POST/PUT/DELETE\n"
        "alike:\n"
        "\n"
        f"    {token}\n"
        "\n"
        "This token lives in memory only -- it is NEVER written to the\n"
        "database or to disk, and it changes on every restart until you set\n"
        "it explicitly. Set it now so it stays stable across restarts:\n"
        "\n"
        f"    export {ADMIN_TOKEN_ENV_VAR}={token}\n"
        "\n"
        "Send it on every /config/* request as:\n"
        "\n"
        f"    Authorization: Bearer {token}\n"
        "\n"
        + "=" * 78
        + "\n",
        file=sys.stderr,
    )


def resolve_admin_token(env: Optional[Mapping[str, str]] = None) -> str:
    """Return the admin bearer token this process expects, generating and
    announcing one (once, cached) if DASHBOARD_ADMIN_TOKEN is unset.
    """
    global _cached_generated_token
    source = os.environ if env is None else env
    configured = source.get(ADMIN_TOKEN_ENV_VAR)
    if configured:
        return configured
    if _cached_generated_token is None:
        _cached_generated_token = secrets.token_urlsafe(32)
        _announce_generated_token(_cached_generated_token)
    return _cached_generated_token


def _reset_cache_for_tests() -> None:
    """Test-only: forget any token generated this process. Never call
    outside tests -- see dashboard/crypto._reset_cache_for_tests, the same
    pattern applied to the encryption key.
    """
    global _cached_generated_token
    _cached_generated_token = None


def _extract_bearer_token(authorization_header: Optional[str]) -> Optional[str]:
    if not authorization_header:
        return None
    scheme, _, value = authorization_header.partition(" ")
    if scheme.lower() != "bearer" or not value.strip():
        return None
    return value.strip()


def _extract_admin_token(request: Request) -> Optional[str]:
    """The admin token, from the dedicated `X-Admin-Token` header if present,
    else from a standard `Authorization: Bearer <token>` header.

    The `X-Admin-Token` header exists so the optional dashboard-wide password
    gate (dashboard/frontend/src/proxy.ts) can own the `Authorization` header
    for HTTP Basic auth without colliding with this admin token: a browser that
    has authenticated the Basic gate sends `Authorization: Basic ...`
    automatically on every same-origin request, so the admin surface carries
    its token in a separate header instead. Direct API clients (curl, tests)
    may still use `Authorization: Bearer <token>`.
    """
    header_token = request.headers.get("x-admin-token")
    if header_token and header_token.strip():
        return header_token.strip()
    return _extract_bearer_token(request.headers.get("authorization"))


_UNAUTHORIZED_HEADERS = {"WWW-Authenticate": "Bearer"}


async def require_admin(request: Request) -> None:
    """FastAPI dependency gating every /config/* route.

    Mounted at the APIRouter level in dashboard/api.py
    (`APIRouter(prefix="/config", dependencies=[Depends(require_admin)])`),
    not repeated on each individual route function -- a router-level
    dependency resolves before any endpoint-specific parameter (including
    `Depends(get_conn)`), so a request that fails this check 401s before
    ever borrowing a database connection, structurally, not just by
    convention.

    Uses `secrets.compare_digest` -- never `==` -- for the actual token
    comparison, so a byte-by-byte short-circuit timing difference cannot
    be used to guess the token one character at a time. Called as a
    module-qualified attribute access (`secrets.compare_digest(...)`, not
    a `from secrets import compare_digest` alias bound at import time) so
    a test can monkeypatch `dashboard.auth.secrets.compare_digest` with a
    spy and prove it was actually invoked, not merely that the right
    status code happened to come back.

    Both sides are encoded to UTF-8 bytes before comparison. Comparing two
    `str` objects with `secrets.compare_digest` raises `TypeError` for any
    non-ASCII character (a documented CPython restriction on the `str`
    overload) -- without the encode, a client sending a non-ASCII bearer
    token would get an unhandled 500 instead of a clean 401.
    """
    provided = _extract_admin_token(request)
    if provided is None:
        raise HTTPException(
            status_code=401,
            detail="missing admin token -- expected 'X-Admin-Token: <token>' or 'Authorization: Bearer <token>'",
            headers=_UNAUTHORIZED_HEADERS,
        )
    configured = resolve_admin_token()
    if not secrets.compare_digest(provided.encode("utf-8"), configured.encode("utf-8")):
        raise HTTPException(
            status_code=401,
            detail="invalid admin token",
            headers=_UNAUTHORIZED_HEADERS,
        )
