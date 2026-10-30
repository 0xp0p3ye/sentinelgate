"""dashboard/crypto.py -- Fernet encryption for vendor API keys at rest.

Backs the `encrypted_api_key` column db/schema.sql's `llm_vendors` table
adds (dashboard/vendors.py's `api_key_source='encrypted'` path): a raw
vendor API key an operator pastes through the config UI is encrypted here,
immediately, before it ever reaches a SQL statement, a log line, or an
exception message anywhere in dashboard/vendors.py -- see that module's own
docstring for the audit this was checked against.

DASHBOARD_ENCRYPTION_KEY / generate-and-print-once
---------------------------------------------------
The Fernet key itself comes from the `DASHBOARD_ENCRYPTION_KEY` env var. If
unset, `resolve_encryption_key` generates one, caches it for the rest of
this process's life, and prints it ONCE to stderr with instructions to set
it as an env var for next time -- the same "print once, don't silently
lose it" pattern Jupyter and similar local dev tools use for an admin
token. The generated key is held in memory only: it is NEVER written to
the database or to disk, by this module or anything that calls it.

Two real operational consequences worth stating plainly (not just a
caveat buried in a comment -- see this task's final write-up):
  * uvicorn does not load a `.env` file on its own. If
    DASHBOARD_ENCRYPTION_KEY lives in this repo's `.env`, start uvicorn
    with `--env-file .env` (or export it in the shell first) -- otherwise
    every process start looks "unset" and generates a fresh key.
  * The dashboard/api.py docstring's documented dev command includes
    `--reload`. uvicorn's reload spawns a fresh worker process on every
    code change; if DASHBOARD_ENCRYPTION_KEY is still unset at that point,
    EVERY reload generates a brand-new key, and anything encrypted under
    the previous reload's key becomes undecryptable
    (`cryptography.fernet.InvalidToken` -- dashboard/vendor_test.py
    catches this specifically and reports "re-enter this vendor's API
    key" rather than crashing).

Run: python3 -m pytest dashboard/tests/test_crypto.py -v
"""

from __future__ import annotations

import os
import sys
from collections.abc import Mapping
from typing import Optional

from cryptography.fernet import Fernet, InvalidToken  # noqa: F401 -- re-exported for callers

ENCRYPTION_KEY_ENV_VAR = "DASHBOARD_ENCRYPTION_KEY"

_MASK_PREFIX = "****"
_DEFAULT_VISIBLE_SUFFIX = 4
# Below this length, revealing the last _DEFAULT_VISIBLE_SUFFIX characters
# would expose a large fraction of a short value. Every real provider key
# agents/llm_client.py talks to (OpenAI, Anthropic, Groq, NVIDIA NIM) is
# comfortably longer than this, so real keys are never affected by this
# floor -- it only changes behavior for short placeholder/test values.
_DEFAULT_MIN_LENGTH_TO_REVEAL = 12


class EncryptionKeyMisconfiguredError(RuntimeError):
    """DASHBOARD_ENCRYPTION_KEY is set but is not a well-formed Fernet key.

    Deliberately NOT a ValueError: dashboard/api.py has a blanket
    `@app.exception_handler(ValueError)` that maps every ValueError to a
    422 ("your request was invalid") -- db/repository.py's own
    domain-validation convention, reused by dashboard/vendors.py for
    actual bad *requests*. A bad encryption key is an operator/deployment
    misconfiguration that no request body could ever fix; conflating the
    two would send a confusing "fix your request" response for a problem
    that isn't the request's fault. dashboard/api.py registers its own
    dedicated handler for this exception, mapped to 500.
    """


_cached_generated_key: Optional[bytes] = None


def _announce_generated_key(key: bytes) -> None:
    key_text = key.decode("ascii")
    print(
        "\n"
        + "=" * 78
        + "\n"
        "SentinelGate dashboard: DASHBOARD_ENCRYPTION_KEY is not set.\n"
        "A new, random Fernet key has been generated for THIS PROCESS ONLY:\n"
        "\n"
        f"    {key_text}\n"
        "\n"
        "This key lives in memory only -- it is NEVER written to the database\n"
        "or to disk. Every vendor API key encrypted while this process is\n"
        "running can ONLY be decrypted by a process holding this exact key.\n"
        "If you restart without setting it, every previously 'encrypted'\n"
        "vendor API key becomes permanently undecryptable (the zero-storage\n"
        "'env_var' vendor option is unaffected -- it never depends on this\n"
        "key at all).\n"
        "\n"
        "Set it now so the next restart can decrypt what this one encrypts:\n"
        "\n"
        f"    export {ENCRYPTION_KEY_ENV_VAR}={key_text}\n"
        "\n"
        + "=" * 78
        + "\n",
        file=sys.stderr,
    )


def resolve_encryption_key(env: Optional[Mapping[str, str]] = None) -> bytes:
    """Return the Fernet key this process should use, as bytes.

    Reads DASHBOARD_ENCRYPTION_KEY from `env` (defaults to os.environ) when
    set. When unset, generates and caches ONE process-wide key on first
    call and announces it via `_announce_generated_key` -- every later
    call this process makes while the env var stays unset returns that
    same cached key silently (no repeat printing), so "print once" holds
    regardless of how many times this function is actually called.

    Raises EncryptionKeyMisconfiguredError if the env var IS set but is
    not a valid Fernet key -- fails loudly at first use, not as a mystery
    deep inside an unrelated encrypt/decrypt call later.
    """
    global _cached_generated_key
    source = os.environ if env is None else env
    configured = source.get(ENCRYPTION_KEY_ENV_VAR)
    if configured:
        key_bytes = configured.encode("ascii") if isinstance(configured, str) else configured
        try:
            Fernet(key_bytes)  # validates shape eagerly; raises if malformed
        except (ValueError, TypeError) as exc:
            raise EncryptionKeyMisconfiguredError(
                f"{ENCRYPTION_KEY_ENV_VAR} is set but is not a valid Fernet key "
                "(expected the url-safe-base64 output of "
                "cryptography.fernet.Fernet.generate_key()) -- not logging the "
                "configured value itself, since it is the key, not a secret "
                "meant to be encrypted by it"
            ) from exc
        return key_bytes
    if _cached_generated_key is None:
        _cached_generated_key = Fernet.generate_key()
        _announce_generated_key(_cached_generated_key)
    return _cached_generated_key


def _reset_cache_for_tests() -> None:
    """Test-only: forget any key generated this process, so a test can
    exercise the "first call generates and announces" path on its own
    terms rather than inheriting a key an earlier test in the same pytest
    process already generated. Never call this outside tests.
    """
    global _cached_generated_key
    _cached_generated_key = None


def get_fernet(env: Optional[Mapping[str, str]] = None) -> Fernet:
    return Fernet(resolve_encryption_key(env))


def encrypt_secret(value: str, env: Optional[Mapping[str, str]] = None) -> bytes:
    """Encrypt `value` (a raw vendor API key) for dashboard/vendors.py to
    store in llm_vendors.encrypted_api_key. `value` itself is never logged
    and never appears in any exception this function raises.
    """
    return get_fernet(env).encrypt(value.encode("utf-8"))


def decrypt_secret(token: bytes, env: Optional[Mapping[str, str]] = None) -> str:
    """Decrypt a value previously produced by `encrypt_secret`.

    Raises `cryptography.fernet.InvalidToken` if `token` was encrypted
    under a different key than `resolve_encryption_key(env)` currently
    resolves to -- by far the most likely real-world cause being
    DASHBOARD_ENCRYPTION_KEY having been unset (so a fresh key was
    generated this run) or changed since `token` was produced. Callers
    (dashboard/vendor_test.py) are expected to catch this and surface a
    "re-enter this vendor's API key" message, never to log `token` or the
    decrypted value.
    """
    return get_fernet(env).decrypt(token).decode("utf-8")


def mask_secret(
    value: str,
    *,
    visible_suffix: int = _DEFAULT_VISIBLE_SUFFIX,
    min_length_to_reveal: int = _DEFAULT_MIN_LENGTH_TO_REVEAL,
) -> str:
    """Return a display-safe masked form of `value`, e.g. "****bcd4".

    Computed ONCE, at write time -- dashboard/vendors.py calls this right
    before storing the result alongside the encrypted blob, as
    llm_vendors.masked_api_key. Never derived by decrypting on a later
    read: a read path that only ever needs the masked form
    (dashboard/vendors.list_vendors) must never need the encryption key or
    the ciphertext at all.

    Reveals only the last `visible_suffix` characters, and ONLY when
    `value` is at least `min_length_to_reveal` characters long -- a short
    value would have most of itself exposed by a flat "always reveal the
    last N" rule.
    """
    if len(value) < min_length_to_reveal:
        return _MASK_PREFIX
    return _MASK_PREFIX + value[-visible_suffix:]
