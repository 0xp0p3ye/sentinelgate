import React, { useCallback, useEffect, useState } from "react";
import {
  ApiError,
  clearAdminToken,
  createVendor,
  deleteVendor,
  getAdminToken,
  getGuardrailConfig,
  listVendors,
  setAdminToken,
  testVendorConnection,
  updateVendor,
} from "../api.js";

/**
 * Config page -- this task's "neat and proper config page": a read-only
 * view of the CI-workflow/policy-file-driven guardrail config, plus the
 * one thing that genuinely IS dashboard-editable, the LLM vendor/API-key
 * registry (dashboard/vendors.py). Gated behind an admin bearer token
 * (dashboard/auth.py) -- see TokenGate below.
 *
 * Scope boundary, stated here and repeated in the Vendors section itself:
 * registering a vendor only writes a row into llm_vendors. Nothing in
 * orchestrator/ or agents/ reads that table yet (dashboard/vendors.py's
 * own module docstring) -- this is the storage/management half of "add
 * more API keys or vendors for the app to use", not a live routing
 * switch. Not hiding that gap here would mislead an operator into
 * thinking a vendor they just added is already in use by a running scan.
 */

const PROVIDER_LABELS = {
  local: "local (Ollama)",
  openai: "openai (incl. OpenAI-compatible: Groq, NVIDIA NIM, etc.)",
  anthropic: "anthropic",
};

const CONFIG_SECTION_LABELS = {
  version: "Version",
  mode: "Mode",
  budgets: "Budgets",
  fail_safe: "Fail-safe",
  target_allowlist: "Target allowlist",
  llm_routing: "LLM routing",
  hitl: "Human-in-the-loop (HITL)",
  prompt_injection_defense: "Prompt-injection defense",
};

// This dashboard's OWN control-plane secrets -- mirrors
// dashboard/vendors.py's _FORBIDDEN_ENV_VAR_EXACT/_FORBIDDEN_ENV_VAR_PREFIXES
// exactly, so a client typing one of these gets an immediate, specific
// message instead of waiting on a round-trip 422. The server re-validates
// this regardless -- this is a UX nicety only, never the real boundary.
const ENV_VAR_PATTERN = /^[A-Z_][A-Z0-9_]*$/;
const FORBIDDEN_ENV_VARS_EXACT = new Set(["DASHBOARD_ADMIN_TOKEN", "DASHBOARD_ENCRYPTION_KEY"]);
const FORBIDDEN_ENV_VAR_PREFIXES = ["POSTGRES_"];

function isForbiddenEnvVar(name) {
  return (
    FORBIDDEN_ENV_VARS_EXACT.has(name) || FORBIDDEN_ENV_VAR_PREFIXES.some((prefix) => name.startsWith(prefix))
  );
}

function apiErrorText(err) {
  if (err instanceof ApiError) {
    return err.details && err.details.length ? `${err.message} -- ${err.details.join("; ")}` : err.message;
  }
  return err.message;
}

/** Generic, recursive read-only renderer for GET /config's response -- a
 * key/value fallback that renders ANY shape, so a future
 * guardrails/default_config.json key this component was never updated
 * to specifically label still shows up (rather than silently vanishing). */
function ConfigValue({ value }) {
  if (value === null || value === undefined) return <em>(not set)</em>;
  if (Array.isArray(value)) {
    if (value.length === 0) return <em>(empty list)</em>;
    return (
      <ol className="config-list">
        {value.map((item, i) => (
          <li key={i}>
            {item !== null && typeof item === "object" ? <ConfigValue value={item} /> : String(item)}
          </li>
        ))}
      </ol>
    );
  }
  if (typeof value === "object") {
    return (
      <table className="config-kv">
        <tbody>
          {Object.entries(value).map(([key, v]) => (
            <tr key={key}>
              <th>{key}</th>
              <td>{v !== null && typeof v === "object" ? <ConfigValue value={v} /> : String(v)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    );
  }
  return <code>{String(value)}</code>;
}

function TokenGate({ onAuthenticated, banner }) {
  const [tokenInput, setTokenInput] = useState("");

  function handleSubmit(e) {
    e.preventDefault();
    if (!tokenInput.trim()) return;
    onAuthenticated(tokenInput.trim());
    setTokenInput("");
  }

  return (
    <section className="config-token-gate">
      <h3>Admin sign-in required</h3>
      {banner && <p className="error">{banner}</p>}
      <p>
        The guardrail-policy view and the vendor/API-key registry are gated behind an admin bearer
        token (<code>DASHBOARD_ADMIN_TOKEN</code>). If this dashboard process generated one itself
        (no env var was set), it was printed <strong>once</strong> to that process's own stderr log
        at startup -- check there if you don't already have one.
      </p>
      <form onSubmit={handleSubmit}>
        <label>
          Admin token
          <input
            type="password"
            autoComplete="off"
            value={tokenInput}
            onChange={(e) => setTokenInput(e.target.value)}
            placeholder="paste the DASHBOARD_ADMIN_TOKEN value"
            autoFocus
          />
        </label>
        <button type="submit">Continue</button>
      </form>
      <p className="hint">
        Stored only in this browser tab's <code>sessionStorage</code> -- cleared automatically when
        the tab or browser closes, and never written to <code>localStorage</code>.
      </p>
    </section>
  );
}

function GuardrailPolicySection({ onUnauthorized }) {
  const [config, setConfig] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    getGuardrailConfig()
      .then((data) => {
        if (cancelled) return;
        setConfig(data);
        setError(null);
      })
      .catch((err) => {
        if (cancelled) return;
        if (err instanceof ApiError && err.status === 401) {
          onUnauthorized("Admin token rejected while loading the guardrail policy -- please sign in again.");
          return;
        }
        setError(apiErrorText(err));
      })
      .finally(() => !cancelled && setLoading(false));
    return () => {
      cancelled = true;
    };
  }, [onUnauthorized]);

  return (
    <section>
      <h3>Guardrail policy (read-only)</h3>
      <p className="hint">
        Budgets, confidence thresholds, the target allowlist, and HITL settings come from{" "}
        <code>guardrails/default_config.json</code> (validated against{" "}
        <code>guardrails/config.schema.json</code>) and the CI workflow file. This dashboard can
        only <strong>display</strong> them here -- there is deliberately no edit control on this
        page for any of these fields. To change a value, edit that policy file or the workflow and
        redeploy; this is a project-level decision, not an oversight.
      </p>
      {loading && <p>Loading...</p>}
      {error && <p className="error">Failed to load guardrail policy: {error}</p>}
      {config && (
        <div className="config-grid">
          {Object.entries(config).map(([key, value]) => (
            <div className="config-card" key={key}>
              <h4>{CONFIG_SECTION_LABELS[key] || key}</h4>
              <ConfigValue value={value} />
            </div>
          ))}
        </div>
      )}
    </section>
  );
}

function VendorRow({ vendor, onToggleEnabled, onDelete, onTest }) {
  const [confirmingDelete, setConfirmingDelete] = useState(false);
  const [toggling, setToggling] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState(null);

  async function handleToggle() {
    setToggling(true);
    try {
      await onToggleEnabled(vendor);
    } finally {
      setToggling(false);
    }
  }

  async function handleDelete() {
    setDeleting(true);
    try {
      await onDelete(vendor);
    } finally {
      setDeleting(false);
    }
  }

  async function handleTest() {
    setTesting(true);
    setTestResult(null);
    try {
      const result = await onTest(vendor.id);
      setTestResult(result);
    } catch (err) {
      setTestResult({ ok: false, message: apiErrorText(err) });
    } finally {
      setTesting(false);
    }
  }

  const keySummary =
    vendor.api_key_source === "none"
      ? "(none needed)"
      : vendor.api_key_source === "env_var"
        ? `via env: ${vendor.api_key_env_var}`
        : vendor.masked_api_key
          ? `encrypted -- ${vendor.masked_api_key}`
          : "encrypted (no preview stored)";

  return (
    <tr>
      <td>{vendor.vendor_label}</td>
      <td>{PROVIDER_LABELS[vendor.provider_type] || vendor.provider_type}</td>
      <td>{vendor.base_url || <em>(provider default)</em>}</td>
      <td>{vendor.model_default || <em>(provider default)</em>}</td>
      <td>{keySummary}</td>
      <td>
        <label className="toggle">
          <input type="checkbox" checked={!!vendor.enabled} disabled={toggling} onChange={handleToggle} />
          {vendor.enabled ? "Enabled" : "Disabled"}
        </label>
      </td>
      <td>
        <button disabled={testing} onClick={handleTest}>
          {testing ? "Testing..." : "Test connection"}
        </button>
        {testResult && (
          <div className={testResult.ok ? "test-ok" : "test-fail"}>
            {testResult.ok ? "OK" : "Failed"}: {testResult.message}
          </div>
        )}
      </td>
      <td>
        {confirmingDelete ? (
          <>
            <span>Delete permanently?</span>{" "}
            <button className="danger" disabled={deleting} onClick={handleDelete}>
              {deleting ? "Deleting..." : "Confirm"}
            </button>{" "}
            <button disabled={deleting} onClick={() => setConfirmingDelete(false)}>
              Cancel
            </button>
          </>
        ) : (
          <button onClick={() => setConfirmingDelete(true)}>Delete</button>
        )}
      </td>
    </tr>
  );
}

function AddVendorForm({ onCreated, onUnauthorized }) {
  const [vendorLabel, setVendorLabel] = useState("");
  const [providerType, setProviderType] = useState("openai");
  const [keyChoice, setKeyChoice] = useState("env_var"); // "env_var" | "encrypted" -- non-local only
  const [baseUrl, setBaseUrl] = useState("");
  const [modelDefault, setModelDefault] = useState("");
  const [envVarName, setEnvVarName] = useState("");
  const [apiKeyRaw, setApiKeyRaw] = useState("");
  const [poolGroup, setPoolGroup] = useState("");
  const [enabled, setEnabled] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [formError, setFormError] = useState(null);
  const [justCreatedLabel, setJustCreatedLabel] = useState(null);

  const isLocal = providerType === "local";

  function handleProviderTypeChange(next) {
    setProviderType(next);
    setFormError(null);
    setJustCreatedLabel(null);
    if (next === "local") {
      // provider_type='local' requires api_key_source='none'
      // (db/schema.sql's llm_vendors_local_has_no_key_source CHECK) --
      // secret hygiene: drop anything already typed into either key path
      // the instant it stops being reachable through this form.
      setApiKeyRaw("");
      setEnvVarName("");
    }
  }

  function handleKeyChoiceChange(next) {
    setKeyChoice(next);
    setFormError(null);
    // Never leave a previously-typed secret sitting in this component's
    // own state once the form has moved off the path that would submit
    // it -- not just "not sent", actually cleared from the input.
    if (next !== "encrypted") setApiKeyRaw("");
    if (next !== "env_var") setEnvVarName("");
  }

  function validate() {
    if (!vendorLabel.trim()) return "Vendor label is required.";
    if (!isLocal) {
      if (keyChoice === "env_var") {
        const name = envVarName.trim();
        if (!name) return "An environment variable name is required.";
        if (!ENV_VAR_PATTERN.test(name)) {
          return "Environment variable name must match ^[A-Z_][A-Z0-9_]*$ (e.g. GROQ_API_1).";
        }
        if (isForbiddenEnvVar(name)) {
          return `${name} is one of this dashboard's own control-plane secrets and is refused as a vendor key reference -- see dashboard/vendors.py.`;
        }
      } else if (!apiKeyRaw) {
        return "An API key value is required to encrypt and store.";
      }
      if (baseUrl.trim() && !modelDefault.trim()) {
        return (
          "model_default is required whenever base_url is set (e.g. for Groq/NVIDIA NIM): this " +
          "vendor's own default model name cannot be guessed for a non-default endpoint."
        );
      }
    }
    return null;
  }

  async function handleSubmit(e) {
    e.preventDefault();
    const validationError = validate();
    if (validationError) {
      setFormError(validationError);
      setJustCreatedLabel(null);
      return;
    }
    setFormError(null);
    setSubmitting(true);

    const payload = {
      vendor_label: vendorLabel.trim(),
      provider_type: providerType,
      api_key_source: isLocal ? "none" : keyChoice,
      enabled,
    };
    if (baseUrl.trim()) payload.base_url = baseUrl.trim();
    if (modelDefault.trim()) payload.model_default = modelDefault.trim();
    if (poolGroup.trim()) payload.pool_group = poolGroup.trim();
    if (!isLocal && keyChoice === "env_var") payload.api_key_env_var = envVarName.trim();
    if (!isLocal && keyChoice === "encrypted") payload.api_key = apiKeyRaw;

    try {
      const created = await createVendor(payload);
      onCreated(created);
      setJustCreatedLabel(created.vendor_label);
      // Reset the whole form -- and ESPECIALLY the raw key field, which
      // must never be left sitting in this component's state (visible or
      // not) once it has been successfully sent and encrypted server-side.
      setVendorLabel("");
      setBaseUrl("");
      setModelDefault("");
      setEnvVarName("");
      setApiKeyRaw("");
      setPoolGroup("");
      setEnabled(true);
      setKeyChoice("env_var");
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        onUnauthorized("Admin token rejected while creating a vendor -- please sign in again.");
      } else {
        setFormError(apiErrorText(err));
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <form className="add-vendor-form" onSubmit={handleSubmit}>
      <label>
        Vendor label
        <input
          type="text"
          value={vendorLabel}
          onChange={(e) => setVendorLabel(e.target.value)}
          placeholder='e.g. "groq", "nvidia_nim", "openai-prod", "my-anthropic-key"'
        />
      </label>

      <label>
        Provider type
        <select value={providerType} onChange={(e) => handleProviderTypeChange(e.target.value)}>
          <option value="local">local (Ollama -- no key needed)</option>
          <option value="openai">openai (incl. OpenAI-compatible: Groq, NVIDIA NIM, etc.)</option>
          <option value="anthropic">anthropic</option>
        </select>
      </label>

      {isLocal ? (
        <>
          <label>
            Base URL (optional -- defaults to http://localhost:11434)
            <input type="text" value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} placeholder="http://localhost:11434" />
          </label>
          <p className="hint">Ollama needs no API key at all -- that is the one provider type with zero BYOK concept.</p>
        </>
      ) : (
        <>
          <label>
            Base URL{" "}
            {providerType === "openai"
              ? "(leave blank for OpenAI itself; set this for an OpenAI-compatible vendor like Groq or NVIDIA NIM)"
              : "(leave blank for Anthropic itself)"}
            <input
              type="text"
              value={baseUrl}
              onChange={(e) => setBaseUrl(e.target.value)}
              placeholder={providerType === "openai" ? "https://api.groq.com/openai/v1" : "https://api.anthropic.com/v1"}
            />
          </label>
          <label>
            Model default {baseUrl.trim() ? "(required once base_url is set)" : "(optional -- provider default used otherwise)"}
            <input
              type="text"
              value={modelDefault}
              onChange={(e) => setModelDefault(e.target.value)}
              placeholder={providerType === "openai" ? "e.g. llama-3.3-70b-versatile" : "e.g. claude-sonnet-4-5"}
            />
          </label>

          <fieldset>
            <legend>API key source</legend>
            <label className="radio-option">
              <input
                type="radio"
                name="vendor-key-choice"
                checked={keyChoice === "env_var"}
                onChange={() => handleKeyChoiceChange("env_var")}
              />
              Reference an existing environment variable (preferred -- zero-storage, nothing
              encrypted or persisted here at all)
            </label>
            {keyChoice === "env_var" && (
              <input
                type="text"
                value={envVarName}
                onChange={(e) => setEnvVarName(e.target.value)}
                placeholder="GROQ_API_1"
              />
            )}
            <label className="radio-option">
              <input
                type="radio"
                name="vendor-key-choice"
                checked={keyChoice === "encrypted"}
                onChange={() => handleKeyChoiceChange("encrypted")}
              />
              Paste an API key (Fernet-encrypted at rest; never shown or returned again after saving)
            </label>
            {keyChoice === "encrypted" && (
              <span className="inline-field">
                <input
                  type="password"
                  autoComplete="off"
                  value={apiKeyRaw}
                  onChange={(e) => setApiKeyRaw(e.target.value)}
                  placeholder="paste the raw key"
                />
                {apiKeyRaw && (
                  <button type="button" onClick={() => setApiKeyRaw("")}>
                    Clear
                  </button>
                )}
              </span>
            )}
          </fieldset>
          <p className="hint security-note">
            Security note: an admin-token holder can use a vendor's "Test connection" button to make
            this server read <em>any</em> environment variable it can see (other than this
            dashboard's own <code>DASHBOARD_ADMIN_TOKEN</code>/<code>DASHBOARD_ENCRYPTION_KEY</code>/
            <code>POSTGRES_*</code>) and send it to an attacker-controlled base_url -- treat the
            admin token itself with the same care as a credential with broad read access to this
            process's environment. See <code>dashboard/vendors.py</code>'s module docstring for the
            full writeup of this residual risk.
          </p>
        </>
      )}

      <label>
        Pool group (optional)
        <input
          type="text"
          value={poolGroup}
          onChange={(e) => setPoolGroup(e.target.value)}
          placeholder="optional free-form grouping label"
        />
      </label>

      <label className="checkbox-option">
        <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
        Enabled
      </label>

      {formError && <p className="error">{formError}</p>}
      {justCreatedLabel && !formError && <p className="success">Vendor "{justCreatedLabel}" created.</p>}
      <button type="submit" disabled={submitting}>
        {submitting ? "Adding..." : "Add vendor"}
      </button>
    </form>
  );
}

function VendorsSection({ onUnauthorized }) {
  const [vendors, setVendors] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const refresh = useCallback(() => {
    setLoading(true);
    listVendors()
      .then((data) => {
        setVendors(data.items);
        setError(null);
      })
      .catch((err) => {
        if (err instanceof ApiError && err.status === 401) {
          onUnauthorized("Admin token rejected while loading vendors -- please sign in again.");
          return;
        }
        setError(apiErrorText(err));
      })
      .finally(() => setLoading(false));
  }, [onUnauthorized]);

  useEffect(refresh, [refresh]);

  async function withUnauthorizedHandling(action, unauthorizedMessage) {
    try {
      return await action();
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        onUnauthorized(unauthorizedMessage);
      }
      throw err;
    }
  }

  async function handleToggleEnabled(vendor) {
    try {
      const updated = await withUnauthorizedHandling(
        () => updateVendor(vendor.id, { enabled: !vendor.enabled }),
        "Admin token rejected while updating a vendor -- please sign in again.",
      );
      setVendors((prev) => prev.map((v) => (v.id === updated.id ? updated : v)));
      setError(null);
    } catch (err) {
      setError(apiErrorText(err));
    }
  }

  async function handleDelete(vendor) {
    try {
      await withUnauthorizedHandling(
        () => deleteVendor(vendor.id),
        "Admin token rejected while deleting a vendor -- please sign in again.",
      );
      setVendors((prev) => prev.filter((v) => v.id !== vendor.id));
      setError(null);
    } catch (err) {
      setError(apiErrorText(err));
    }
  }

  function handleTest(vendorId) {
    return withUnauthorizedHandling(
      () => testVendorConnection(vendorId),
      "Admin token rejected while testing a vendor -- please sign in again.",
    );
  }

  function handleCreated(vendor) {
    setVendors((prev) => [...prev, vendor].sort((a, b) => a.vendor_label.localeCompare(b.vendor_label)));
  }

  return (
    <section>
      <h3>Vendors / API keys</h3>
      <p className="hint">
        Registering a vendor here only writes it into this dashboard's own registry. Nothing in the
        scan pipeline (the orchestrator or its agents) reads from this table yet -- this is the
        storage/management half of "add more API keys or vendors", not a live routing switch for an
        in-progress or future scan.
      </p>
      {error && <p className="error">{error}</p>}
      {loading ? (
        <p>Loading...</p>
      ) : vendors.length === 0 ? (
        <p>No vendors registered yet.</p>
      ) : (
        <table>
          <thead>
            <tr>
              <th>Label</th>
              <th>Provider</th>
              <th>Base URL</th>
              <th>Model</th>
              <th>Key</th>
              <th>Enabled</th>
              <th>Test</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {vendors.map((vendor) => (
              <VendorRow
                key={vendor.id}
                vendor={vendor}
                onToggleEnabled={handleToggleEnabled}
                onDelete={handleDelete}
                onTest={handleTest}
              />
            ))}
          </tbody>
        </table>
      )}
      <h4>Add vendor</h4>
      <AddVendorForm onCreated={handleCreated} onUnauthorized={onUnauthorized} />
    </section>
  );
}

/** Config page -- admin-token gate, guardrail-policy (read-only) view, and
 * the vendor/API-key registry. This task's "neat and proper config page". */
export default function ConfigPage() {
  const [authed, setAuthed] = useState(() => !!getAdminToken());
  const [authBanner, setAuthBanner] = useState(null);

  function handleAuthenticated(token) {
    setAdminToken(token);
    setAuthBanner(null);
    setAuthed(true);
  }

  // Shared by every section below: on a 401 from ANY /config/* call (not
  // just the first page load), forget the stored token and show the
  // prompt again with a specific reason, instead of leaving a half-broken
  // page where every table/form silently fails.
  const handleUnauthorized = useCallback((message) => {
    clearAdminToken();
    setAuthed(false);
    setAuthBanner(message);
  }, []);

  function handleSignOut() {
    clearAdminToken();
    setAuthed(false);
    setAuthBanner(null);
  }

  if (!authed) {
    return <TokenGate onAuthenticated={handleAuthenticated} banner={authBanner} />;
  }

  return (
    <section>
      <h2>Configuration</h2>
      <p>
        <button onClick={handleSignOut}>Sign out</button>
      </p>
      {authBanner && <p className="error">{authBanner}</p>}
      <GuardrailPolicySection onUnauthorized={handleUnauthorized} />
      <hr />
      <VendorsSection onUnauthorized={handleUnauthorized} />
    </section>
  );
}
