"""dashboard/vendors.py -- CRUD over db/schema.sql's `llm_vendors` table.

NOT YET consumed by any scan: orchestrator/ and agents/ are out of this
task's scope (owned elsewhere), so nothing in this project's actual scan
pipeline reads this table yet. Adding a vendor here registers it in the
durable store only -- "add more API keys or vendors for the app to use"
is, as of this module, only the storage/management half of that request;
wiring a scan's real LLM call to pick a vendor from this table is a
separate, not-yet-built integration task. Flagged here, in
dashboard/api.py, and in this task's final write-up so it is not mistaken
for already working end-to-end.

Deliberately NOT added to db/repository.py, for the exact reason
dashboard/queries.py's own module docstring already gives for itself: that
module is a separate, already-finished, already-tested deliverable built
by another agent in this same workflow, and this task owns dashboard/ and
db/schema.sql (additively), not db/repository.py's own code.

SECURITY -- read this before changing anything below (this task's own
brief called this out as non-negotiable for "best standard" on a feature
that manages API keys):

  * A raw API key (`raw_api_key` below) is encrypted via dashboard/crypto.py
    THE MOMENT it is known, before it is placed into any dict that reaches
    a SQL statement, and it is never placed into any exception message or
    log line this module raises/emits. The only things that ever reach a
    SQL statement or a response are: the ciphertext (`encrypted_api_key`,
    meaningless without the separately-held Fernet key) and the
    write-time-computed `masked_api_key` display string.
  * `list_vendors`'s own SQL SELECT list never names `encrypted_api_key`
    at all -- not "selected then stripped in Python", never fetched from
    Postgres in the first place. `configured` is computed in SQL
    (`api_key_source <> 'none'`), not derived from whether a key value is
    present.
  * `get_vendor_with_key_material` is the ONE function in this module that
    does select `encrypted_api_key` -- used ONLY by
    dashboard/vendor_test.py's connection-test endpoint, which resolves and
    discards the real key value entirely inside its own function scope and
    never returns this row, or the resolved key, back out through any HTTP
    response. Every other caller must use `list_vendors` instead.
  * `POST /config/vendors/{id}/test` is itself a possible exfiltration
    path, not just a convenience feature: an admin-token holder who can
    create a vendor row with `api_key_source='env_var'` naming an
    arbitrary environment variable, plus an attacker-controlled
    `base_url`, can make this server read that env var by name and send
    it to that base_url as a bearer/x-api-key header -- a real
    privilege-escalation primitive (admin-token-scoped API access ->
    arbitrary process-env-var exfiltration), not a hypothetical one.
    `_validate_env_var_name` below denies this dashboard's OWN
    control-plane secrets (DASHBOARD_ADMIN_TOKEN, DASHBOARD_ENCRYPTION_KEY,
    POSTGRES_*) by exact name/prefix -- GROQ_API_1/2/3, NVIDIA_NIM_API_KEY,
    and any other third-party vendor key name are deliberately NOT denied,
    since referencing exactly those is this whole feature's legitimate
    use case.
    **This denylist narrows the blast radius, it does NOT by itself close
    the path.** It protects only THIS dashboard's own secrets; without
    more, an admin-token holder could still name e.g.
    `AWS_SECRET_ACCESS_KEY`, `GITHUB_TOKEN`, `OPENAI_API_KEY`, or even one
    of the legitimate `GROQ_API_*` vars itself, point `base_url` at a
    server they control, and exfiltrate whatever that variable holds in
    this process's environment.

    CLOSED (2026-10-31) via an opt-in ALLOWlist, exactly the fix this
    module's own prior write-up named as the real one:
    `DASHBOARD_VENDOR_ENV_VAR_ALLOWLIST`, a comma-separated list of the
    ONLY `api_key_env_var` names an operator permits (e.g.
    `GROQ_API_1,GROQ_API_2,GROQ_API_3,NVIDIA_NIM_API_KEY`). Deliberately
    opt-in, not on-by-default, for backward compatibility with this
    module's own already-written tests and this prototype's own ease-of-
    demo default (adding a vendor must keep working with zero extra setup
    for a reviewer who never heard of this env var) -- but once an
    operator sets it (to ANYTHING, including an empty string), this
    module switches from "deny a short list, allow everything else" to
    "allow only this list," and the denylist above still applies
    independently and first, so a misconfigured allowlist that happens to
    include e.g. `DASHBOARD_ADMIN_TOKEN` is still refused. Unset (the
    out-of-the-box default) keeps today's original, broader behavior --
    a real residual risk in that default mode, same as before, but now an
    operator who wants "best standard" has a one-line way to actually
    close it rather than just a note saying so. Set this for the real
    validation run queued after this build.

Validation lives here, mirroring db/schema.sql's llm_vendors CHECK
constraints ONE-FOR-ONE (see that table's own comment for why each rule
exists), so a bad provider_type/api_key_source/base_url combination is a
clean 422 (`VendorValidationError`, a `ValueError` subclass -- dashboard/
api.py already has a blanket `ValueError -> 422` handler, reused here
rather than re-invented, same split db/repository._validate_review_decision
uses against its own DB-layer backstop) BEFORE any SQL runs, never a raw
psycopg.errors.CheckViolation surfacing to a client.

Run: python3 -m pytest dashboard/tests/test_vendors.py -v
"""

from __future__ import annotations

import os
import re
import uuid
from collections.abc import Mapping
from typing import Any, Optional

import psycopg
from psycopg.errors import UniqueViolation
from psycopg.rows import dict_row

from . import crypto

PROVIDER_TYPES: tuple[str, ...] = ("local", "openai", "anthropic")
API_KEY_SOURCES: tuple[str, ...] = ("none", "env_var", "encrypted")

# guardrails/config.schema.json's llm_routing.cloud_opt_in.api_key_env
# field already uses this exact pattern for the identical "env var NAME,
# never a value" idea -- reused verbatim rather than re-invented.
_ENV_VAR_NAME_PATTERN = re.compile(r"^[A-Z_][A-Z0-9_]*$")

# This dashboard's OWN control-plane secrets -- see this module's docstring
# for exactly why these (and only these) are denied as an
# api_key_env_var reference, while GROQ_API_1/2/3-style names are not.
_FORBIDDEN_ENV_VAR_EXACT = frozenset({"DASHBOARD_ADMIN_TOKEN", "DASHBOARD_ENCRYPTION_KEY"})
_FORBIDDEN_ENV_VAR_PREFIXES: tuple[str, ...] = ("POSTGRES_",)

#: Opt-in operator allowlist -- see this module's docstring, SECURITY
#: section, for why this is opt-in rather than on by default.
_ALLOWLIST_ENV_VAR = "DASHBOARD_VENDOR_ENV_VAR_ALLOWLIST"


def _resolve_allowlist() -> Optional[frozenset[str]]:
    """None when `DASHBOARD_VENDOR_ENV_VAR_ALLOWLIST` is unset at all --
    the caller must then skip allowlist enforcement entirely (today's
    original, broader behavior). A real frozenset (possibly empty, if the
    operator set the var to `""` -- a deliberate full lockdown, not a
    no-op) once it is set to anything, including an empty string. Read
    fresh on every call, deliberately, not cached at import time -- this
    project's own tests set/unset environment variables per-test (see
    test_vendors.py), and a module-level cache would silently freeze the
    FIRST test's value for every test that ran after it in the same
    process.
    """
    raw = os.environ.get(_ALLOWLIST_ENV_VAR)
    if raw is None:
        return None
    return frozenset(name.strip() for name in raw.split(",") if name.strip())

_UPDATABLE_FIELDS: tuple[str, ...] = (
    "vendor_label",
    "provider_type",
    "base_url",
    "model_default",
    "api_key_source",
    "api_key_env_var",
    "pool_group",
    "enabled",
)

# The subset of _UPDATABLE_FIELDS backed by a NOT NULL column -- an
# explicit `null` for any of these in a PUT body is rejected outright
# (update_vendor's own docstring), rather than reaching an unhandled
# psycopg.errors.NotNullViolation.
_NOT_NULLABLE_UPDATABLE_FIELDS: tuple[str, ...] = (
    "vendor_label",
    "provider_type",
    "api_key_source",
    "enabled",
)

_PUBLIC_COLUMNS = (
    "id, vendor_label, provider_type, base_url, model_default, "
    "api_key_source, api_key_env_var, masked_api_key, pool_group, "
    "enabled, created_at, updated_at"
)
# Spelled out explicitly (not derived from _PUBLIC_COLUMNS by string
# surgery) specifically so the one column that must NEVER leak into a
# public response -- encrypted_api_key -- is only ever introduced by one
# easily-greppable, self-contained constant, not a transformation of
# another one that could silently drift.
_INTERNAL_COLUMNS = (
    "id, vendor_label, provider_type, base_url, model_default, "
    "api_key_source, api_key_env_var, encrypted_api_key, masked_api_key, "
    "pool_group, enabled, created_at, updated_at"
)


class VendorValidationError(ValueError):
    """A bad provider_type/api_key_source/base_url/env-var combination,
    caught BEFORE any SQL statement is built. Subclasses ValueError
    deliberately -- see this module's docstring.
    """


class VendorNotFoundError(Exception):
    """No llm_vendors row with this id -- dashboard/api.py maps this to 404."""


class VendorLabelConflictError(Exception):
    """vendor_label already in use by a live row -- dashboard/api.py maps
    this to 409, translated from the real UniqueViolation
    llm_vendors_vendor_label_unique raises against a real server, the same
    translation pattern db/repository.record_human_review already uses
    for ReviewAlreadyRecordedError.
    """


def _validate_env_var_name(name: str) -> None:
    if not _ENV_VAR_NAME_PATTERN.match(name):
        raise VendorValidationError(
            f"api_key_env_var {name!r} is not a valid environment variable name "
            "(expected ^[A-Z_][A-Z0-9_]*$)"
        )
    # The denylist always applies, independently of and before the
    # allowlist below -- a misconfigured allowlist that happens to
    # include one of this dashboard's own secrets must still be refused.
    if name in _FORBIDDEN_ENV_VAR_EXACT or any(
        name.startswith(prefix) for prefix in _FORBIDDEN_ENV_VAR_PREFIXES
    ):
        raise VendorValidationError(
            f"api_key_env_var {name!r} refers to one of this dashboard's own "
            "control-plane secrets, not a third-party LLM vendor key, and is "
            "refused -- see dashboard/vendors.py's module docstring"
        )
    allowlist = _resolve_allowlist()
    if allowlist is not None and name not in allowlist:
        raise VendorValidationError(
            f"api_key_env_var {name!r} is not in {_ALLOWLIST_ENV_VAR}'s configured "
            "allowlist -- an operator has opted into allowlist enforcement, so only "
            "names explicitly listed there may be referenced"
        )


def _validate_combination(
    *,
    vendor_label: str,
    provider_type: str,
    api_key_source: str,
    api_key_env_var: Optional[str],
    has_key_material: bool,
) -> None:
    """Mirrors db/schema.sql's llm_vendors CHECK constraints one-for-one --
    intentionally the SAME set of rules stated twice (Python first, SQL as
    the fail-closed backstop), not two independently-invented rule sets
    that could drift apart (the exact drift class
    guardrails/POLICY.md Sec4.3(c) already found and fixed once elsewhere
    in this project, per db/repository.py's own docstring).

    `base_url` is deliberately NOT validated here at all -- see
    db/schema.sql's llm_vendors comment for why "required unless this is
    really OpenAI/Anthropic proper" has no column in this table to test
    against, and is therefore not enforced anywhere, Python or SQL.

    `vendor_label` IS validated here (blank-after-trim), a real gap an
    advisor review caught: Pydantic's `min_length=1` on the request model
    accepts a whitespace-only string (e.g. "   ", length 3), which would
    otherwise reach db/schema.sql's llm_vendors_vendor_label_not_blank
    CHECK as an unhandled psycopg.errors.CheckViolation -- a raw 500, not
    this module's own clean 422 -- since dashboard/api.py registers no
    exception handler for CheckViolation at all.
    """
    if not vendor_label or not vendor_label.strip():
        raise VendorValidationError("vendor_label must not be blank (or whitespace-only)")
    if provider_type not in PROVIDER_TYPES:
        raise VendorValidationError(
            f"provider_type must be one of {PROVIDER_TYPES!r}, got {provider_type!r}"
        )
    if api_key_source not in API_KEY_SOURCES:
        raise VendorValidationError(
            f"api_key_source must be one of {API_KEY_SOURCES!r}, got {api_key_source!r}"
        )
    if provider_type == "local" and api_key_source != "none":
        raise VendorValidationError(
            "provider_type='local' requires api_key_source='none' (Ollama needs no key)"
        )

    if api_key_source == "none":
        if api_key_env_var is not None:
            raise VendorValidationError("api_key_source='none' must not set api_key_env_var")
    elif api_key_source == "env_var":
        if not api_key_env_var:
            raise VendorValidationError("api_key_source='env_var' requires a non-empty api_key_env_var")
        _validate_env_var_name(api_key_env_var)
    elif api_key_source == "encrypted":
        if api_key_env_var is not None:
            raise VendorValidationError("api_key_source='encrypted' must not set api_key_env_var")
        if not has_key_material:
            raise VendorValidationError(
                "api_key_source='encrypted' requires a raw api_key to encrypt (on "
                "create), or an already-stored encrypted key to keep (on update, "
                "when no new api_key is supplied in the same request)"
            )


def _to_public_dict(row: Mapping[str, Any]) -> dict[str, Any]:
    public = dict(row)
    public.pop("encrypted_api_key", None)
    public["configured"] = public.get("api_key_source") != "none"
    return public


_LIST_SQL = f"""
    SELECT {_PUBLIC_COLUMNS}, (api_key_source <> 'none') AS configured
    FROM llm_vendors
    ORDER BY vendor_label
"""

_GET_INTERNAL_SQL = f"SELECT {_INTERNAL_COLUMNS} FROM llm_vendors WHERE id = %(id)s"

_INSERT_SQL = f"""
    INSERT INTO llm_vendors (
        id, vendor_label, provider_type, base_url, model_default,
        api_key_source, api_key_env_var, encrypted_api_key, masked_api_key,
        pool_group, enabled
    ) VALUES (
        %(id)s, %(vendor_label)s, %(provider_type)s, %(base_url)s, %(model_default)s,
        %(api_key_source)s, %(api_key_env_var)s, %(encrypted_api_key)s, %(masked_api_key)s,
        %(pool_group)s, %(enabled)s
    )
    RETURNING {_INTERNAL_COLUMNS}
"""

_UPDATE_SQL = f"""
    UPDATE llm_vendors SET
        vendor_label = %(vendor_label)s,
        provider_type = %(provider_type)s,
        base_url = %(base_url)s,
        model_default = %(model_default)s,
        api_key_source = %(api_key_source)s,
        api_key_env_var = %(api_key_env_var)s,
        encrypted_api_key = %(encrypted_api_key)s,
        masked_api_key = %(masked_api_key)s,
        pool_group = %(pool_group)s,
        enabled = %(enabled)s,
        updated_at = now()
    WHERE id = %(id)s
    RETURNING {_INTERNAL_COLUMNS}
"""

_DELETE_SQL = "DELETE FROM llm_vendors WHERE id = %(id)s RETURNING id"

_SET_ENABLED_SQL = f"""
    UPDATE llm_vendors SET enabled = %(enabled)s, updated_at = now()
    WHERE id = %(id)s
    RETURNING {_PUBLIC_COLUMNS}, (api_key_source <> 'none') AS configured
"""


async def list_vendors(conn: psycopg.AsyncConnection) -> list[dict[str, Any]]:
    """Every vendor, newest-label-first ordering by vendor_label. Never
    selects encrypted_api_key -- see this module's docstring.
    """
    async with conn.cursor(row_factory=dict_row) as cur:
        await cur.execute(_LIST_SQL)
        return await cur.fetchall()


async def _get_vendor_row_internal(
    conn: psycopg.AsyncConnection, vendor_id: uuid.UUID | str
) -> Optional[dict[str, Any]]:
    async with conn.cursor(row_factory=dict_row) as cur:
        await cur.execute(_GET_INTERNAL_SQL, {"id": str(vendor_id)})
        return await cur.fetchone()


async def get_vendor_with_key_material(
    conn: psycopg.AsyncConnection, vendor_id: uuid.UUID | str
) -> Optional[dict[str, Any]]:
    """Fetch a vendor row INCLUDING encrypted_api_key -- used ONLY by
    dashboard/vendor_test.py's connection-test function, which resolves
    and discards the real key value entirely inside its own scope and
    never returns this row (or the resolved key) through any HTTP
    response. Every other caller must use list_vendors instead.
    """
    return await _get_vendor_row_internal(conn, vendor_id)


async def create_vendor(
    conn: psycopg.AsyncConnection,
    *,
    vendor_label: str,
    provider_type: str,
    api_key_source: str,
    base_url: Optional[str] = None,
    model_default: Optional[str] = None,
    api_key_env_var: Optional[str] = None,
    raw_api_key: Optional[str] = None,
    pool_group: Optional[str] = None,
    enabled: bool = True,
) -> dict[str, Any]:
    """Register a new vendor entry.

    `raw_api_key`, when `api_key_source='encrypted'`, is encrypted via
    dashboard/crypto.py immediately -- it is held in a local variable only
    long enough to compute `encrypted_api_key`/`masked_api_key`, never
    placed into the `row` dict's own un-encrypted form, a log line, or any
    exception this function (or the UniqueViolation translation below)
    raises.

    A `raw_api_key` supplied alongside any `api_key_source` OTHER than
    'encrypted' is a 422, not a silent drop -- an advisor-caught gap: this
    function used to just ignore `raw_api_key` whenever api_key_source
    wasn't 'encrypted', so a caller who e.g. set api_key_source='env_var'
    but ALSO pasted a key (a plausible mistake, not malice) would get back
    a 201 with `configured: true` and never learn their key was discarded
    -- indistinguishable, from the response alone, from it having actually
    been stored.
    """
    if raw_api_key and api_key_source != "encrypted":
        raise VendorValidationError(
            f"api_key was supplied but api_key_source={api_key_source!r} -- "
            "a raw key is only ever used when api_key_source='encrypted'; "
            "omit api_key, or set api_key_source='encrypted', not both-mismatched"
        )
    _validate_combination(
        vendor_label=vendor_label,
        provider_type=provider_type,
        api_key_source=api_key_source,
        api_key_env_var=api_key_env_var,
        has_key_material=bool(raw_api_key),
    )

    encrypted_api_key: Optional[bytes] = None
    masked_api_key: Optional[str] = None
    if api_key_source == "encrypted":
        encrypted_api_key = crypto.encrypt_secret(raw_api_key)
        masked_api_key = crypto.mask_secret(raw_api_key)

    params = {
        "id": uuid.uuid4(),
        "vendor_label": vendor_label,
        "provider_type": provider_type,
        "base_url": base_url,
        "model_default": model_default,
        "api_key_source": api_key_source,
        "api_key_env_var": api_key_env_var,
        "encrypted_api_key": encrypted_api_key,
        "masked_api_key": masked_api_key,
        "pool_group": pool_group,
        "enabled": enabled,
    }
    async with conn.transaction():
        try:
            async with conn.cursor(row_factory=dict_row) as cur:
                await cur.execute(_INSERT_SQL, params)
                inserted = await cur.fetchone()
        except UniqueViolation as exc:
            raise VendorLabelConflictError(
                f"vendor_label {vendor_label!r} is already in use by another vendor entry"
            ) from exc
    return _to_public_dict(inserted)


async def update_vendor(
    conn: psycopg.AsyncConnection,
    vendor_id: uuid.UUID | str,
    updates: Mapping[str, Any],
    *,
    raw_api_key: Optional[str] = None,
) -> dict[str, Any]:
    """Partial update: `updates` carries ONLY the fields the caller wants
    to change (dashboard/api.py builds this from
    `VendorUpdateRequest.model_dump(exclude_unset=True)`) -- a field the
    caller never mentioned is left exactly as stored.

    `raw_api_key`, if given, is a fresh key to encrypt and store -- handled
    like create_vendor's own `raw_api_key` (encrypted immediately, never
    logged). Passed as its own keyword, never inside `updates`, so a plain
    dict representing "the update request" can never accidentally carry a
    raw key value anywhere it might later be logged/serialized whole.

    The RESULTING row is validated, never the bare patch -- a patch that
    only changes `pool_group` must be judged against the full merged row,
    not `{"pool_group": ...}` alone:
      * Any field not in `updates` keeps its current stored value.
      * `provider_type` or `base_url` actually changing, while the
        resulting `api_key_source` is 'encrypted' and no `raw_api_key` is
        supplied in this same call, CLEARS the stored key
        (api_key_source -> 'none', encrypted_api_key/masked_api_key ->
        NULL) rather than silently keeping a credential that was
        encrypted for a different provider/endpoint attached to the new
        one. Deliberate, not an oversight: nothing in this row records
        which provider/endpoint an encrypted_api_key was encrypted FOR, so
        "silently keep it" risks reusing a stale key against a host it
        was never meant for, while "reject the whole update" would block
        an otherwise-unrelated edit (e.g. vendor_label) over a field that
        happened to change alongside it. Clearing is the only option that
        is both safe and does not block the rest of the edit -- the
        response's `configured: false` tells the caller a fresh key is
        now needed. (This auto-clear is deliberately scoped to
        `api_key_source='encrypted'` only -- switching `provider_type` to
        'local' while an unrelated `api_key_env_var` reference lingers is
        instead a plain VendorValidationError, since no secret material
        is at stake there and the caller should resolve that reference
        explicitly rather than have it silently dropped.)
      * Otherwise, staying `api_key_source='encrypted'` with no
        `raw_api_key` in this call KEEPS the existing
        encrypted_api_key/masked_api_key exactly as stored -- an edit to
        e.g. `vendor_label`/`pool_group` must not force every PUT to also
        resupply the key.
      * A `raw_api_key` given in this same call always (re-)encrypts and
        replaces whatever was stored, computing a fresh mask -- this is
        how key rotation works.
      * Switching `api_key_source` away from 'encrypted' (to 'env_var' or
        'none') always nulls both encrypted_api_key and masked_api_key,
        and switching to 'none' specifically also nulls api_key_env_var --
        otherwise the resulting row could violate db/schema.sql's own
        CHECK constraints for the new api_key_source.
      * An EXPLICIT `null` in the request body for any NOT NULL column
        (`vendor_label`, `provider_type`, `api_key_source`, `enabled`) is
        rejected as a clean 422 here, before it ever reaches the UPDATE --
        an advisor-caught gap: `exclude_unset=True` keeps a field the
        caller explicitly sent as `null` (as opposed to one never sent at
        all), so a bare `{"vendor_label": null}` would otherwise merge
        straight into `merged` and hit a psycopg.errors.NotNullViolation
        as an unhandled 500.
      * Supplying `raw_api_key` always clears any existing
        `api_key_env_var` too (not just setting api_key_source=
        'encrypted') -- an advisor-caught gap: a vendor currently sourced
        from `api_key_source='env_var'` that receives a fresh raw key
        would otherwise keep its OLD api_key_env_var value in `merged`
        while api_key_source flips to 'encrypted', which
        llm_vendors_encrypted_source_shape correctly refuses (encrypted
        must not also carry an env var name) -- a 422 for a perfectly
        reasonable "just rotate to a pasted key" request.
    """
    current = await _get_vendor_row_internal(conn, vendor_id)
    if current is None:
        raise VendorNotFoundError(f"no vendor with id {vendor_id!r}")

    unknown = set(updates) - set(_UPDATABLE_FIELDS)
    if unknown:
        raise VendorValidationError(f"unknown/non-updatable field(s): {sorted(unknown)!r}")

    explicit_nulls = {
        field
        for field in _NOT_NULLABLE_UPDATABLE_FIELDS
        if field in updates and updates[field] is None
    }
    if explicit_nulls:
        raise VendorValidationError(
            f"field(s) {sorted(explicit_nulls)!r} must not be set to null (they are "
            "NOT NULL columns) -- omit them entirely to leave them unchanged"
        )

    # A raw_api_key supplied alongside an EXPLICIT, contradicting
    # api_key_source in the same request is a 422, not a silent override
    # -- an advisor-caught gap: this function used to unconditionally
    # force api_key_source to 'encrypted' whenever raw_api_key was given,
    # even overriding an explicit `{"api_key_source": "none", "api_key":
    # "..."}` in the very same request without telling the caller their
    # own explicit choice was discarded. Omitting api_key_source entirely
    # while supplying raw_api_key is still the supported "just rotate my
    # key" shortcut (handled further below) -- only an EXPLICIT, conflicting
    # value in `updates` is rejected here.
    if raw_api_key and updates.get("api_key_source") not in (None, "encrypted"):
        raise VendorValidationError(
            f"api_key was supplied but api_key_source={updates['api_key_source']!r} "
            "was explicitly requested in the same update -- a raw key is only ever "
            "used when api_key_source='encrypted'; omit api_key_source to let "
            "supplying api_key switch it to 'encrypted' automatically, or omit api_key"
        )

    merged = dict(current)
    merged.update({k: updates[k] for k in updates})

    provider_type_changed = (
        "provider_type" in updates and updates["provider_type"] != current["provider_type"]
    )
    base_url_changed = "base_url" in updates and updates["base_url"] != current["base_url"]

    encrypted_api_key = current["encrypted_api_key"]
    masked_api_key = current["masked_api_key"]

    if raw_api_key:
        merged["api_key_source"] = "encrypted"
        merged["api_key_env_var"] = None
        encrypted_api_key = crypto.encrypt_secret(raw_api_key)
        masked_api_key = crypto.mask_secret(raw_api_key)
    elif merged["api_key_source"] == "encrypted" and (provider_type_changed or base_url_changed):
        merged["api_key_source"] = "none"
        encrypted_api_key = None
        masked_api_key = None
    elif merged["api_key_source"] != "encrypted":
        encrypted_api_key = None
        masked_api_key = None
        if merged["api_key_source"] == "none":
            merged["api_key_env_var"] = None

    _validate_combination(
        vendor_label=merged["vendor_label"],
        provider_type=merged["provider_type"],
        api_key_source=merged["api_key_source"],
        api_key_env_var=merged["api_key_env_var"],
        has_key_material=bool(raw_api_key) or encrypted_api_key is not None,
    )

    params = {
        "id": str(vendor_id),
        "vendor_label": merged["vendor_label"],
        "provider_type": merged["provider_type"],
        "base_url": merged["base_url"],
        "model_default": merged["model_default"],
        "api_key_source": merged["api_key_source"],
        "api_key_env_var": merged["api_key_env_var"],
        "encrypted_api_key": encrypted_api_key,
        "masked_api_key": masked_api_key,
        "pool_group": merged["pool_group"],
        "enabled": merged["enabled"],
    }
    async with conn.transaction():
        try:
            async with conn.cursor(row_factory=dict_row) as cur:
                await cur.execute(_UPDATE_SQL, params)
                updated = await cur.fetchone()
        except UniqueViolation as exc:
            raise VendorLabelConflictError(
                f"vendor_label {merged['vendor_label']!r} is already in use by another vendor entry"
            ) from exc
    if updated is None:  # pragma: no cover -- id existed moments ago above; defensive only
        raise VendorNotFoundError(f"no vendor with id {vendor_id!r}")
    return _to_public_dict(updated)


async def delete_vendor(conn: psycopg.AsyncConnection, vendor_id: uuid.UUID | str) -> bool:
    """True if a row was deleted, False if no vendor had this id."""
    async with conn.transaction():
        async with conn.cursor(row_factory=dict_row) as cur:
            await cur.execute(_DELETE_SQL, {"id": str(vendor_id)})
            deleted = await cur.fetchone()
    return deleted is not None


async def set_enabled(
    conn: psycopg.AsyncConnection, vendor_id: uuid.UUID | str, enabled: bool
) -> Optional[dict[str, Any]]:
    """Thin enable/disable toggle, independent of the general update_vendor
    merge logic above (no other field changes, so none of its key-material
    clearing rules are relevant here). Returns None if no vendor had this
    id. Already a public-safe projection -- no encrypted_api_key selected.
    """
    async with conn.transaction():
        async with conn.cursor(row_factory=dict_row) as cur:
            await cur.execute(_SET_ENABLED_SQL, {"id": str(vendor_id), "enabled": enabled})
            return await cur.fetchone()
