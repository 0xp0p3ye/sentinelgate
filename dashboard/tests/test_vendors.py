"""Tests for dashboard/vendors.py.

Mirrors db/tests/test_repository.py's own _FakeConnection/_FakeCursor/
_FakeTransaction/_Raise pattern (redefined here, not imported -- see that
file's own module docstring for why: this repo's modules have no
__init__.py, and these are test-only helpers, not a reusable library).

One parametrized truth table (`COMBINATION_TRUTH_TABLE`) drives BOTH the
pre-DB Python validator (always runs) and, where pglast/a live Postgres
make it possible, the real schema.sql CHECK constraint for the same
combination -- so the two layers are proven consistent with each other,
not just independently "probably right".

Run: python3 -m pytest dashboard/tests/test_vendors.py -v
"""

from __future__ import annotations

import asyncio
import os
import socket
import sys
import traceback
import uuid
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import psycopg
import pytest
from psycopg.errors import CheckViolation, UniqueViolation

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from dashboard import crypto, vendors  # noqa: E402
from db import repository  # noqa: E402

FAKE_SECRET = "sk-FAKE-test-secret-DO-NOT-LOG-zzzz1234567890"


# ============================================================================
# Scripted fake connection (copied, not imported -- see module docstring)
# ============================================================================


class _Raise:
    def __init__(self, exc: BaseException) -> None:
        self.exc = exc


class _FakeCursor:
    def __init__(self, conn: "_FakeConnection", row_factory: Any = None) -> None:
        self._conn = conn
        self.row_factory = row_factory
        self._last: Any = None

    async def __aenter__(self) -> "_FakeCursor":
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        return False

    async def execute(self, sql: str, params: Any = None) -> "_FakeCursor":
        self._conn.calls.append((sql, params))
        self._last = self._conn._pop()
        return self

    async def fetchone(self) -> Any:
        return self._last

    async def fetchall(self) -> Any:
        return self._last if self._last is not None else []


class _FakeTransaction:
    async def __aenter__(self) -> "_FakeTransaction":
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        return False


class _FakeConnection:
    def __init__(self, responses: Sequence[Any] = ()) -> None:
        self.calls: list[tuple[str, Any]] = []
        self._responses = list(responses)

    def _pop(self) -> Any:
        if not self._responses:
            return None
        response = self._responses.pop(0)
        if isinstance(response, _Raise):
            raise response.exc
        return response

    def transaction(self) -> _FakeTransaction:
        return _FakeTransaction()

    def cursor(self, row_factory: Any = None) -> _FakeCursor:
        return _FakeCursor(self, row_factory=row_factory)


@pytest.fixture(autouse=True)
def _fixed_encryption_key(monkeypatch):
    """Every test in this file uses a fixed, known Fernet key -- a vendor's
    stored ciphertext is never compared byte-for-byte in these tests, but
    a stable key avoids pytest-order-dependent "which key was cached"
    surprises across this file's many create/update calls."""
    key = crypto.Fernet.generate_key().decode("ascii")
    monkeypatch.setenv(crypto.ENCRYPTION_KEY_ENV_VAR, key)
    yield


# ============================================================================
# Combination truth table -- drives BOTH the pre-DB validator and (where
# reachable) the real schema.sql CHECK constraints for the same inputs.
# ============================================================================

# (provider_type, api_key_source, base_url, api_key_env_var, has_key_material, should_be_valid, label)
COMBINATION_TRUTH_TABLE: list[tuple[str, str, str | None, str | None, bool, bool, str]] = [
    ("local", "none", None, None, False, True, "local+none is the only legal local combination"),
    ("local", "env_var", None, "GROQ_API_1", False, False, "local must not carry a key source"),
    ("local", "encrypted", None, None, True, False, "local must not carry a key source"),
    ("openai", "none", None, None, False, True, "openai with no key yet (placeholder) is legal"),
    ("openai", "env_var", None, "GROQ_API_1", False, True, "a real BYOK env var name is legal"),
    ("openai", "env_var", None, None, False, False, "env_var requires a non-empty env var name"),
    ("openai", "env_var", None, "not-upper-case", False, False, "env var name must match ^[A-Z_][A-Z0-9_]*$"),
    ("openai", "env_var", None, "DASHBOARD_ADMIN_TOKEN", False, False, "this dashboard's own admin token is refused"),
    ("openai", "env_var", None, "DASHBOARD_ENCRYPTION_KEY", False, False, "this dashboard's own encryption key is refused"),
    ("openai", "env_var", None, "POSTGRES_PASSWORD", False, False, "POSTGRES_* is refused"),
    ("openai", "encrypted", "https://api.groq.com/openai/v1", None, True, True, "Groq-style: non-default base_url + encrypted key"),
    ("openai", "encrypted", None, None, True, True, "plain openai entry may omit base_url (uses the real default)"),
    ("openai", "encrypted", None, None, False, False, "encrypted requires actual key material"),
    ("anthropic", "none", None, None, False, True, "anthropic with no key yet (placeholder) is legal"),
    ("anthropic", "encrypted", None, None, True, True, "anthropic + encrypted is legal"),
    ("bogus", "none", None, None, False, False, "unknown provider_type is rejected"),
    ("openai", "bogus", None, None, False, False, "unknown api_key_source is rejected"),
]


@pytest.mark.parametrize(
    "provider_type,api_key_source,base_url,api_key_env_var,has_key_material,should_be_valid,label",
    COMBINATION_TRUTH_TABLE,
    ids=[row[-1] for row in COMBINATION_TRUTH_TABLE],
)
def test_validate_combination_truth_table(
    provider_type, api_key_source, base_url, api_key_env_var, has_key_material, should_be_valid, label
):
    if should_be_valid:
        vendors._validate_combination(
            vendor_label="a-valid-label",
            provider_type=provider_type,
            api_key_source=api_key_source,
            api_key_env_var=api_key_env_var,
            has_key_material=has_key_material,
        )
    else:
        with pytest.raises(vendors.VendorValidationError):
            vendors._validate_combination(
                vendor_label="a-valid-label",
                provider_type=provider_type,
                api_key_source=api_key_source,
                api_key_env_var=api_key_env_var,
                has_key_material=has_key_material,
            )


@pytest.mark.parametrize("blank_label", ["", "   ", "\t\n"])
def test_validate_combination_rejects_blank_vendor_label(blank_label):
    """Regression test for the exact gap an advisor review caught:
    Pydantic's min_length=1 on the request model accepts a whitespace-only
    string -- this is the layer that must catch it instead, before
    db/schema.sql's llm_vendors_vendor_label_not_blank CHECK would."""
    with pytest.raises(vendors.VendorValidationError):
        vendors._validate_combination(
            vendor_label=blank_label,
            provider_type="local",
            api_key_source="none",
            api_key_env_var=None,
            has_key_material=False,
        )


# ============================================================================
# _validate_env_var_name / the opt-in DASHBOARD_VENDOR_ENV_VAR_ALLOWLIST
# ============================================================================


def test_validate_env_var_name_denylist_always_applies_regardless_of_allowlist(monkeypatch):
    monkeypatch.delenv(vendors._ALLOWLIST_ENV_VAR, raising=False)
    with pytest.raises(vendors.VendorValidationError, match="control-plane secrets"):
        vendors._validate_env_var_name("DASHBOARD_ADMIN_TOKEN")


def test_validate_env_var_name_unset_allowlist_keeps_original_permissive_behavior(monkeypatch):
    """No DASHBOARD_VENDOR_ENV_VAR_ALLOWLIST at all -- today's original
    behavior (denylist-only) is preserved; any format-valid, non-denied
    name is accepted, matching this project's own ease-of-demo default."""
    monkeypatch.delenv(vendors._ALLOWLIST_ENV_VAR, raising=False)
    vendors._validate_env_var_name("GROQ_API_1")
    vendors._validate_env_var_name("SOME_RANDOM_THIRD_PARTY_KEY")  # must NOT raise


def test_validate_env_var_name_set_allowlist_rejects_a_name_not_listed(monkeypatch):
    monkeypatch.setenv(vendors._ALLOWLIST_ENV_VAR, "GROQ_API_1,GROQ_API_2,GROQ_API_3,NVIDIA_NIM_API_KEY")
    with pytest.raises(vendors.VendorValidationError, match="allowlist"):
        vendors._validate_env_var_name("AWS_SECRET_ACCESS_KEY")


def test_validate_env_var_name_set_allowlist_accepts_a_listed_name(monkeypatch):
    monkeypatch.setenv(vendors._ALLOWLIST_ENV_VAR, "GROQ_API_1,GROQ_API_2,GROQ_API_3,NVIDIA_NIM_API_KEY")
    vendors._validate_env_var_name("NVIDIA_NIM_API_KEY")  # must NOT raise


def test_validate_env_var_name_empty_string_allowlist_is_a_full_lockdown(monkeypatch):
    """Setting the var to "" is NOT the same as leaving it unset -- it is
    a deliberate, explicit "allow nothing" lockdown, per _resolve_allowlist's
    own docstring."""
    monkeypatch.setenv(vendors._ALLOWLIST_ENV_VAR, "")
    with pytest.raises(vendors.VendorValidationError, match="allowlist"):
        vendors._validate_env_var_name("GROQ_API_1")


def test_resolve_allowlist_strips_whitespace_around_entries(monkeypatch):
    monkeypatch.setenv(vendors._ALLOWLIST_ENV_VAR, " GROQ_API_1 , GROQ_API_2 ")
    assert vendors._resolve_allowlist() == frozenset({"GROQ_API_1", "GROQ_API_2"})


# ============================================================================
# create_vendor
# ============================================================================


def _fetchone_for_insert(**overrides: Any) -> dict[str, Any]:
    row = {
        "id": uuid.uuid4(),
        "vendor_label": "groq",
        "provider_type": "openai",
        "base_url": "https://api.groq.com/openai/v1",
        "model_default": "llama-3.1-8b-instant",
        "api_key_source": "encrypted",
        "api_key_env_var": None,
        "encrypted_api_key": crypto.encrypt_secret(FAKE_SECRET),
        "masked_api_key": crypto.mask_secret(FAKE_SECRET),
        "pool_group": None,
        "enabled": True,
        "created_at": None,
        "updated_at": None,
    }
    row.update(overrides)
    return row


def test_create_vendor_encrypted_happy_path_encrypts_and_masks_before_any_sql():
    inserted = _fetchone_for_insert()
    conn = _FakeConnection(responses=[inserted])
    result = asyncio.run(
        vendors.create_vendor(
            conn,
            vendor_label="groq",
            provider_type="openai",
            api_key_source="encrypted",
            base_url="https://api.groq.com/openai/v1",
            raw_api_key=FAKE_SECRET,
        )
    )
    assert "encrypted_api_key" not in result
    assert result["configured"] is True
    assert result["masked_api_key"] == crypto.mask_secret(FAKE_SECRET)

    sql, params = conn.calls[0]
    assert "INSERT INTO llm_vendors" in sql
    assert params["encrypted_api_key"] != FAKE_SECRET.encode("utf-8")
    assert params["encrypted_api_key"] is not None
    assert params["masked_api_key"] == crypto.mask_secret(FAKE_SECRET)


def test_create_vendor_env_var_stores_no_key_material_at_all():
    inserted = _fetchone_for_insert(
        api_key_source="env_var", api_key_env_var="GROQ_API_1", encrypted_api_key=None, masked_api_key=None
    )
    conn = _FakeConnection(responses=[inserted])
    result = asyncio.run(
        vendors.create_vendor(
            conn,
            vendor_label="groq-env",
            provider_type="openai",
            api_key_source="env_var",
            api_key_env_var="GROQ_API_1",
        )
    )
    assert result["configured"] is True
    assert result["masked_api_key"] is None
    sql, params = conn.calls[0]
    assert params["encrypted_api_key"] is None


def test_create_vendor_local_none_is_simplest_case():
    inserted = _fetchone_for_insert(
        vendor_label="ollama-local",
        provider_type="local",
        base_url=None,
        api_key_source="none",
        api_key_env_var=None,
        encrypted_api_key=None,
        masked_api_key=None,
    )
    conn = _FakeConnection(responses=[inserted])
    result = asyncio.run(
        vendors.create_vendor(
            conn, vendor_label="ollama-local", provider_type="local", api_key_source="none"
        )
    )
    assert result["configured"] is False


def test_create_vendor_rejects_bad_combination_before_touching_the_database():
    conn = _FakeConnection(responses=[])
    with pytest.raises(vendors.VendorValidationError):
        asyncio.run(
            vendors.create_vendor(
                conn, vendor_label="bad", provider_type="local", api_key_source="encrypted", raw_api_key="x"
            )
        )
    assert conn.calls == []  # no SQL was ever executed


def test_create_vendor_rejects_raw_api_key_with_a_non_encrypted_source():
    """Regression test: api_key_source='env_var' plus a supplied raw
    api_key used to be silently accepted with the key just discarded --
    the caller would get back a 201 with configured: true and never learn
    their key was never stored anywhere."""
    conn = _FakeConnection(responses=[])
    with pytest.raises(vendors.VendorValidationError):
        asyncio.run(
            vendors.create_vendor(
                conn,
                vendor_label="x",
                provider_type="openai",
                api_key_source="env_var",
                api_key_env_var="GROQ_API_1",
                raw_api_key="sk-FAKE-should-be-rejected",
            )
        )
    assert conn.calls == []


def test_create_vendor_translates_unique_violation_to_label_conflict():
    conn = _FakeConnection(responses=[_Raise(UniqueViolation("duplicate key value"))])
    with pytest.raises(vendors.VendorLabelConflictError) as excinfo:
        asyncio.run(
            vendors.create_vendor(
                conn, vendor_label="dup", provider_type="local", api_key_source="none"
            )
        )
    assert "dup" in str(excinfo.value)


# ============================================================================
# list_vendors -- must never select encrypted_api_key
# ============================================================================


def test_list_vendors_sql_never_names_encrypted_api_key_column():
    conn = _FakeConnection(responses=[[]])
    asyncio.run(vendors.list_vendors(conn))
    sql, _ = conn.calls[0]
    assert "encrypted_api_key" not in sql
    assert "configured" in sql


def test_list_vendors_returns_configured_flag_from_sql_not_python():
    rows = [
        {
            "id": uuid.uuid4(),
            "vendor_label": "groq",
            "provider_type": "openai",
            "base_url": None,
            "model_default": None,
            "api_key_source": "env_var",
            "api_key_env_var": "GROQ_API_1",
            "masked_api_key": None,
            "pool_group": None,
            "enabled": True,
            "created_at": None,
            "updated_at": None,
            "configured": True,
        }
    ]
    conn = _FakeConnection(responses=[rows])
    result = asyncio.run(vendors.list_vendors(conn))
    assert result == rows
    assert "encrypted_api_key" not in result[0]


# ============================================================================
# update_vendor -- merge semantics
# ============================================================================


def _internal_row(**overrides: Any) -> dict[str, Any]:
    row = {
        "id": uuid.uuid4(),
        "vendor_label": "groq",
        "provider_type": "openai",
        "base_url": "https://api.groq.com/openai/v1",
        "model_default": None,
        "api_key_source": "encrypted",
        "api_key_env_var": None,
        "encrypted_api_key": crypto.encrypt_secret(FAKE_SECRET),
        "masked_api_key": crypto.mask_secret(FAKE_SECRET),
        "pool_group": None,
        "enabled": True,
        "created_at": None,
        "updated_at": None,
    }
    row.update(overrides)
    return row


def test_update_vendor_not_found_raises_without_any_write():
    conn = _FakeConnection(responses=[None])
    with pytest.raises(vendors.VendorNotFoundError):
        asyncio.run(vendors.update_vendor(conn, uuid.uuid4(), {"pool_group": "rotation-a"}))
    assert len(conn.calls) == 1  # only the lookup SELECT ran


def test_update_vendor_unrelated_field_keeps_existing_encrypted_key():
    current = _internal_row()
    updated_row = dict(current, pool_group="rotation-a")
    conn = _FakeConnection(responses=[current, updated_row])
    result = asyncio.run(vendors.update_vendor(conn, current["id"], {"pool_group": "rotation-a"}))
    assert result["configured"] is True

    update_sql, update_params = conn.calls[1]
    assert update_params["encrypted_api_key"] == current["encrypted_api_key"]
    assert update_params["masked_api_key"] == current["masked_api_key"]
    assert update_params["pool_group"] == "rotation-a"


def test_update_vendor_changing_provider_type_clears_stale_encrypted_key():
    current = _internal_row(provider_type="openai")
    cleared_row = dict(
        current, provider_type="anthropic", api_key_source="none", encrypted_api_key=None, masked_api_key=None
    )
    conn = _FakeConnection(responses=[current, cleared_row])
    result = asyncio.run(vendors.update_vendor(conn, current["id"], {"provider_type": "anthropic"}))
    assert result["api_key_source"] == "none"
    assert result["configured"] is False

    _, update_params = conn.calls[1]
    assert update_params["encrypted_api_key"] is None
    assert update_params["masked_api_key"] is None
    assert update_params["api_key_source"] == "none"


def test_update_vendor_changing_base_url_clears_stale_encrypted_key():
    current = _internal_row(base_url="https://api.groq.com/openai/v1")
    cleared_row = dict(
        current, base_url="https://integrate.api.nvidia.com/v1", api_key_source="none",
        encrypted_api_key=None, masked_api_key=None,
    )
    conn = _FakeConnection(responses=[current, cleared_row])
    result = asyncio.run(
        vendors.update_vendor(conn, current["id"], {"base_url": "https://integrate.api.nvidia.com/v1"})
    )
    assert result["configured"] is False


def test_update_vendor_with_fresh_raw_api_key_rotates_the_key():
    current = _internal_row()
    new_secret = "sk-FAKE-rotated-secret-5555"
    rotated_row = dict(
        current,
        encrypted_api_key=crypto.encrypt_secret(new_secret),
        masked_api_key=crypto.mask_secret(new_secret),
    )
    conn = _FakeConnection(responses=[current, rotated_row])
    result = asyncio.run(
        vendors.update_vendor(conn, current["id"], {"base_url": "https://api.groq.com/openai/v1"}, raw_api_key=new_secret)
    )
    assert result["masked_api_key"] == crypto.mask_secret(new_secret)

    _, update_params = conn.calls[1]
    assert update_params["encrypted_api_key"] != crypto.encrypt_secret(FAKE_SECRET)
    assert update_params["api_key_source"] == "encrypted"


def test_update_vendor_switching_to_env_var_nulls_the_old_blob():
    current = _internal_row()
    switched_row = dict(
        current, api_key_source="env_var", api_key_env_var="GROQ_API_2",
        encrypted_api_key=None, masked_api_key=None,
    )
    conn = _FakeConnection(responses=[current, switched_row])
    result = asyncio.run(
        vendors.update_vendor(
            conn, current["id"], {"api_key_source": "env_var", "api_key_env_var": "GROQ_API_2"}
        )
    )
    assert result["masked_api_key"] is None
    _, update_params = conn.calls[1]
    assert update_params["encrypted_api_key"] is None


def test_update_vendor_rejects_raw_api_key_with_an_explicit_conflicting_source():
    """Regression test: this function used to unconditionally force
    api_key_source to 'encrypted' whenever raw_api_key was supplied, even
    silently overriding an explicit {"api_key_source": "none", "api_key":
    "..."} in the very same request -- the caller's own explicit choice
    was discarded without any error."""
    current = _internal_row()
    conn = _FakeConnection(responses=[current])
    with pytest.raises(vendors.VendorValidationError):
        asyncio.run(
            vendors.update_vendor(
                conn, current["id"], {"api_key_source": "none"}, raw_api_key="sk-FAKE-should-be-rejected"
            )
        )
    assert len(conn.calls) == 1  # lookup ran; no UPDATE was ever attempted


def test_update_vendor_rotating_from_env_var_to_a_pasted_key_clears_the_old_env_var_name():
    """Regression test for the exact gap an advisor review caught: a
    vendor currently sourced from api_key_source='env_var' that receives
    a fresh raw_api_key must not keep its old api_key_env_var value
    sitting in the merged row -- that combination
    (api_key_source='encrypted' + api_key_env_var still set) is exactly
    what llm_vendors_encrypted_source_shape forbids, so without this fix
    the request 422s instead of rotating the key."""
    current = _internal_row(
        api_key_source="env_var", api_key_env_var="GROQ_API_1", encrypted_api_key=None, masked_api_key=None
    )
    new_secret = "sk-FAKE-rotated-from-env-var-9999"
    rotated_row = dict(
        current,
        api_key_source="encrypted",
        api_key_env_var=None,
        encrypted_api_key=crypto.encrypt_secret(new_secret),
        masked_api_key=crypto.mask_secret(new_secret),
    )
    conn = _FakeConnection(responses=[current, rotated_row])
    result = asyncio.run(vendors.update_vendor(conn, current["id"], {}, raw_api_key=new_secret))
    assert result["api_key_source"] == "encrypted"
    assert result["api_key_env_var"] is None

    _, update_params = conn.calls[1]
    assert update_params["api_key_env_var"] is None
    assert update_params["api_key_source"] == "encrypted"


@pytest.mark.parametrize("field,value", [
    ("vendor_label", None), ("provider_type", None), ("api_key_source", None), ("enabled", None),
])
def test_update_vendor_rejects_explicit_null_for_not_nullable_fields(field, value):
    """Regression test: exclude_unset=True keeps a field the caller
    explicitly sent as null (as opposed to one never sent at all) -- a
    bare {"vendor_label": null} must be a clean 422 here, not an
    unhandled psycopg.errors.NotNullViolation (500) once it reaches the
    UPDATE statement."""
    current = _internal_row()
    conn = _FakeConnection(responses=[current])
    with pytest.raises(vendors.VendorValidationError):
        asyncio.run(vendors.update_vendor(conn, current["id"], {field: value}))
    assert len(conn.calls) == 1  # the lookup ran; no UPDATE was ever attempted


def test_update_vendor_rejects_blank_vendor_label():
    current = _internal_row()
    conn = _FakeConnection(responses=[current])
    with pytest.raises(vendors.VendorValidationError):
        asyncio.run(vendors.update_vendor(conn, current["id"], {"vendor_label": "   "}))
    assert len(conn.calls) == 1


def test_update_vendor_rejects_unknown_field():
    current = _internal_row()
    conn = _FakeConnection(responses=[current])
    with pytest.raises(vendors.VendorValidationError):
        asyncio.run(vendors.update_vendor(conn, current["id"], {"id": str(uuid.uuid4())}))


def test_update_vendor_translates_unique_violation():
    current = _internal_row()
    conn = _FakeConnection(responses=[current, _Raise(UniqueViolation("duplicate key"))])
    with pytest.raises(vendors.VendorLabelConflictError):
        asyncio.run(vendors.update_vendor(conn, current["id"], {"vendor_label": "already-taken"}))


# ============================================================================
# delete_vendor / set_enabled
# ============================================================================


def test_delete_vendor_true_when_a_row_existed():
    conn = _FakeConnection(responses=[{"id": uuid.uuid4()}])
    assert asyncio.run(vendors.delete_vendor(conn, uuid.uuid4())) is True


def test_delete_vendor_false_when_nothing_existed():
    conn = _FakeConnection(responses=[None])
    assert asyncio.run(vendors.delete_vendor(conn, uuid.uuid4())) is False


def test_set_enabled_round_trip():
    row = {
        "id": uuid.uuid4(), "vendor_label": "g", "provider_type": "local", "base_url": None,
        "model_default": None, "api_key_source": "none", "api_key_env_var": None,
        "masked_api_key": None, "pool_group": None, "enabled": False,
        "created_at": None, "updated_at": None, "configured": False,
    }
    conn = _FakeConnection(responses=[row])
    result = asyncio.run(vendors.set_enabled(conn, row["id"], False))
    assert result["enabled"] is False
    assert "encrypted_api_key" not in result


# ============================================================================
# Leak tests -- the fake secret must never surface anywhere.
# ============================================================================


def test_fake_secret_never_appears_in_any_captured_sql_or_params_repr():
    inserted = _fetchone_for_insert()
    conn = _FakeConnection(responses=[inserted])
    asyncio.run(
        vendors.create_vendor(
            conn, vendor_label="groq", provider_type="openai", api_key_source="encrypted", raw_api_key=FAKE_SECRET
        )
    )
    for sql, params in conn.calls:
        assert FAKE_SECRET not in sql
        assert FAKE_SECRET not in repr(params)


def test_fake_secret_never_appears_in_create_vendor_response():
    inserted = _fetchone_for_insert()
    conn = _FakeConnection(responses=[inserted])
    result = asyncio.run(
        vendors.create_vendor(
            conn, vendor_label="groq", provider_type="openai", api_key_source="encrypted", raw_api_key=FAKE_SECRET
        )
    )
    assert FAKE_SECRET not in repr(result)
    assert FAKE_SECRET not in str(result)


def test_fake_secret_never_appears_in_unique_violation_exception_chain():
    conn = _FakeConnection(responses=[_Raise(UniqueViolation("duplicate key value violates constraint"))])
    with pytest.raises(vendors.VendorLabelConflictError) as excinfo:
        asyncio.run(
            vendors.create_vendor(
                conn, vendor_label="groq", provider_type="openai", api_key_source="encrypted", raw_api_key=FAKE_SECRET
            )
        )
    full_trace = "".join(
        traceback.format_exception(type(excinfo.value), excinfo.value, excinfo.value.__traceback__)
    )
    assert FAKE_SECRET not in full_trace


def test_fake_secret_never_appears_in_validation_error_for_bad_combination():
    with pytest.raises(vendors.VendorValidationError) as excinfo:
        vendors._validate_combination(
            vendor_label="x",
            provider_type="local",
            api_key_source="encrypted",
            api_key_env_var=None,
            has_key_material=True,
        )
    assert FAKE_SECRET not in str(excinfo.value)


def test_fake_secret_never_appears_in_caplog_during_create_vendor(caplog):
    inserted = _fetchone_for_insert()
    conn = _FakeConnection(responses=[inserted])
    with caplog.at_level("DEBUG"):
        asyncio.run(
            vendors.create_vendor(
                conn, vendor_label="groq", provider_type="openai", api_key_source="encrypted", raw_api_key=FAKE_SECRET
            )
        )
    assert FAKE_SECRET not in caplog.text


# ============================================================================
# Live-database: the same truth table against REAL schema.sql CHECK
# constraints -- skips gracefully if nothing answers at
# POSTGRES_HOST:POSTGRES_PORT (same probe pattern as
# db/tests/test_repository.py).
# ============================================================================


def _probe_postgres(timeout: float = 2.0) -> tuple[bool, str]:
    host = os.environ.get("POSTGRES_HOST", repository.DEFAULT_POSTGRES_HOST)
    port = int(os.environ.get("POSTGRES_PORT", repository.DEFAULT_POSTGRES_PORT))
    try:
        with socket.create_connection((host, port), timeout=timeout):
            pass
    except OSError as exc:
        return False, f"no TCP listener at {host}:{port} ({exc})"

    async def _try_connect() -> None:
        conn = await psycopg.AsyncConnection.connect(repository.conninfo_from_env(), connect_timeout=timeout)
        await conn.close()

    try:
        asyncio.run(_try_connect())
    except Exception as exc:  # noqa: BLE001
        return False, f"TCP port open but Postgres handshake failed at {host}:{port} ({exc})"
    return True, ""


_PG_REACHABLE, _PG_SKIP_REASON = _probe_postgres()
_SKIP_MSG = (
    f"Postgres not reachable -- {_PG_SKIP_REASON} -- skipping live llm_vendors "
    "CHECK-constraint test (expected when the docker-compose stack isn't up)."
)


async def _insert_combination(
    conn: psycopg.AsyncConnection,
    *,
    provider_type: str,
    api_key_source: str,
    base_url: str | None,
    api_key_env_var: str | None,
    has_key_material: bool,
) -> uuid.UUID:
    vendor_id = uuid.uuid4()
    encrypted = crypto.encrypt_secret(FAKE_SECRET) if (has_key_material and api_key_source == "encrypted") else None
    async with conn.transaction():
        await conn.execute(
            """
            INSERT INTO llm_vendors (
                id, vendor_label, provider_type, base_url, api_key_source,
                api_key_env_var, encrypted_api_key, masked_api_key
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                vendor_id,
                f"live-test-{vendor_id}",
                provider_type,
                base_url,
                api_key_source,
                api_key_env_var,
                encrypted,
                crypto.mask_secret(FAKE_SECRET) if encrypted else None,
            ),
        )
    return vendor_id


# Rows the pre-DB validator rejects for reasons schema.sql cannot express
# at all (env-var name FORMAT/denylist, provider_type enum membership,
# api_key_source enum membership) are excluded here -- a bad enum value
# fails as an invalid literal for a CHECK-constrained text column too, but
# not in a way worth re-asserting a second time; this live pass exists
# specifically for the SHAPE constraints (provider/key-source/base_url/
# key-material combinations) schema.sql actually encodes as CHECKs.
def _rejected_only_by_the_denylist_schema_sql_cannot_express(name: str | None) -> bool:
    """True when `name` is syntactically a valid env-var name (so
    db/schema.sql's llm_vendors_api_key_env_var_format CHECK would accept
    it) but is one of this dashboard's own control-plane secrets, which
    _validate_env_var_name refuses at the Python layer ONLY -- a
    deliberate application-policy decision with no corresponding CHECK
    constraint (see dashboard/vendors.py's module docstring). Without
    excluding these rows, the live comparison below would wrongly flag
    "the two layers disagree": a real server WOULD accept
    api_key_env_var='DASHBOARD_ADMIN_TOKEN' (it is format-valid), while
    the truth table marks that row invalid for the denylist reason alone
    -- correctly, by design, not a bug this test should ever catch.
    """
    if not name or not vendors._ENV_VAR_NAME_PATTERN.match(name):
        return False  # format-invalid is ALSO schema-enforced -- fine to compare live
    try:
        vendors._validate_env_var_name(name)
    except vendors.VendorValidationError:
        return True
    return False


_LIVE_CHECKABLE_ROWS = [
    row
    for row in COMBINATION_TRUTH_TABLE
    if row[0] in ("local", "openai", "anthropic")
    and row[1] in ("none", "env_var", "encrypted")
    and not (row[1] == "env_var" and (not row[3] or not vendors._ENV_VAR_NAME_PATTERN.match(row[3])))
    and not _rejected_only_by_the_denylist_schema_sql_cannot_express(row[3])
]


@pytest.mark.parametrize(
    "provider_type,api_key_source,base_url,api_key_env_var,has_key_material,should_be_valid,label",
    _LIVE_CHECKABLE_ROWS,
    ids=[row[-1] for row in _LIVE_CHECKABLE_ROWS],
)
def test_live_schema_check_constraints_match_python_validator(
    provider_type, api_key_source, base_url, api_key_env_var, has_key_material, should_be_valid, label
):
    if not _PG_REACHABLE:
        pytest.skip(_SKIP_MSG)

    async def _body() -> None:
        conn = await repository.connect()
        vendor_id = None
        try:
            await repository.apply_schema(conn)
            try:
                vendor_id = await _insert_combination(
                    conn,
                    provider_type=provider_type,
                    api_key_source=api_key_source,
                    base_url=base_url,
                    api_key_env_var=api_key_env_var,
                    has_key_material=has_key_material,
                )
            except CheckViolation:
                assert not should_be_valid, (
                    f"{label}: real schema.sql CHECK constraint rejected a combination "
                    "the Python validator considers VALID -- the two layers disagree"
                )
                return
            assert should_be_valid, (
                f"{label}: real schema.sql CHECK constraints ACCEPTED a combination "
                "the Python validator considers invalid -- the two layers disagree"
            )
        finally:
            if vendor_id is not None:
                async with conn.transaction():
                    await conn.execute("DELETE FROM llm_vendors WHERE id = %s", (vendor_id,))
            await conn.close()

    asyncio.run(_body())
