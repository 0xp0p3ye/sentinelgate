// src/api.js -- thin fetch() wrapper against dashboard/api.py.
//
// Base URL is an env var (VITE_API_BASE, see ../.env.example), not
// hardcoded, since dashboard/api.py's own port (8090 by default) is
// configurable and distinct from the orchestrator API (8080) and
// mitmproxy's web UI (8081).
//
// This module is intentionally the ONLY place that knows dashboard/api.py's
// URL shape -- every component below calls these functions, never fetch()
// directly, so the base URL and error-shape handling stay in one place.

const API_BASE = import.meta.env.VITE_API_BASE || "http://localhost:8090";

/** Mirrors dashboard/api.py's ErrorResponse shape ({code, message, details}). */
export class ApiError extends Error {
  constructor(status, body) {
    super((body && body.message) || `Request failed with status ${status}`);
    this.status = status;
    this.code = body && body.code;
    this.details = body && body.details;
  }
}

async function request(path, options = {}) {
  // `headers` is pulled out and merged LAST, not spread via `...options`
  // ahead of it: `{ headers: merged, ...options }` would let a caller's
  // own `options.headers` (e.g. ConfigPage's `Authorization: Bearer ...`)
  // silently overwrite the merged object wholesale -- dropping
  // `Content-Type: application/json` entirely, which turns every JSON
  // POST/PUT body into a `text/plain` request FastAPI won't parse,
  // surfacing as a confusing 422. Every existing caller below (none of
  // which ever passed `options.headers`) is unaffected by this ordering.
  const { headers, ...rest } = options;
  const res = await fetch(`${API_BASE}${path}`, {
    ...rest,
    headers: { "Content-Type": "application/json", ...(headers || {}) },
  });
  const text = await res.text();
  const body = text ? JSON.parse(text) : null;
  if (!res.ok) {
    throw new ApiError(res.status, body);
  }
  return body;
}

// ============================================================================
// Admin bearer token (dashboard/auth.py's DASHBOARD_ADMIN_TOKEN gate) --
// every /config/* route, read AND write, requires this. Held in
// sessionStorage ONLY (never localStorage): it must not outlive this
// browser tab's session/restart, consistent with treating it as a
// genuine credential, not a UI preference.
// ============================================================================

const ADMIN_TOKEN_STORAGE_KEY = "sentinelgate_admin_token";

export function getAdminToken() {
  try {
    return sessionStorage.getItem(ADMIN_TOKEN_STORAGE_KEY) || "";
  } catch {
    return ""; // sessionStorage unavailable (e.g. privacy mode) -- fail to "no token", never throw
  }
}

export function hasAdminToken() {
  return getAdminToken().length > 0;
}

export function setAdminToken(token) {
  try {
    sessionStorage.setItem(ADMIN_TOKEN_STORAGE_KEY, token);
  } catch {
    /* best-effort only */
  }
}

export function clearAdminToken() {
  try {
    sessionStorage.removeItem(ADMIN_TOKEN_STORAGE_KEY);
  } catch {
    /* best-effort only */
  }
}

/**
 * Same as `request`, with `Authorization: Bearer <admin token>` attached --
 * every `/config/*` call below goes through this, never plain `request`.
 * Does NOT itself clear the token or redirect on a 401: ConfigPage.jsx
 * catches `ApiError` with `status === 401` at each call site and decides
 * there (clear + re-prompt), since only a component can update the UI
 * state that controls whether the token prompt is shown.
 */
function adminRequest(path, options = {}) {
  return request(path, {
    ...options,
    headers: { Authorization: `Bearer ${getAdminToken()}`, ...(options.headers || {}) },
  });
}

/** GET /scans?limit=&offset= -- paginated scan history. */
export function listScans({ limit = 20, offset = 0 } = {}) {
  return request(`/scans?limit=${limit}&offset=${offset}`);
}

/** GET /scans/{scan_id} -- one scan's own status + (if stored) its report. */
export function getScan(scanId) {
  return request(`/scans/${encodeURIComponent(scanId)}`);
}

/**
 * GET /scans/{scan_id}/trace -- the recorded LLM tool-calling transcript for
 * this scan's agents (dashboard/api.py, appended by the same later task that
 * added AgentTrace.jsx). A 404 ApiError is the EXPECTED, normal shape for any
 * scan that predates this field, or whose trace was never written for some
 * other reason -- callers should treat `err.status === 404` as "no trace
 * recorded", never as an unexpected failure to surface as a generic error.
 */
export function getScanTrace(scanId) {
  return request(`/scans/${encodeURIComponent(scanId)}/trace`);
}

/** GET /reports/by-build?commit_sha=&image_digest= -- full report by build. */
export function getReportByBuild({ commitSha, imageDigest } = {}) {
  const params = new URLSearchParams();
  if (commitSha) params.set("commit_sha", commitSha);
  if (imageDigest) params.set("image_digest", imageDigest);
  return request(`/reports/by-build?${params.toString()}`);
}

/** GET /reviews/pending -- reviewable findings with no recorded decision yet. */
export function listPendingReviews() {
  return request("/reviews/pending");
}

/**
 * POST /reviews -- the one write endpoint (guardrails/POLICY.md Sec6.3).
 * `decision` is exactly "confirm_exploitable" | "confirm_not_exploitable"
 * (named by judgment, never "approve"/"reject" -- POLICY.md Sec6.1/6.2
 * deliberately avoids a verb that would read as a blanket "ship it").
 */
export function submitReview({ commitSha, imageDigest, findingId, decision, reviewerIdentity, reason }) {
  return request("/reviews", {
    method: "POST",
    body: JSON.stringify({
      ...(commitSha ? { commit_sha: commitSha } : {}),
      ...(imageDigest ? { image_digest: imageDigest } : {}),
      finding_id: findingId,
      decision,
      reviewer_identity: reviewerIdentity,
      ...(reason ? { reason } : {}),
    }),
  });
}

// ============================================================================
// /config/* -- admin-gated vendor/API-key registry + read-only guardrail
// policy view (dashboard/auth.py, dashboard/vendors.py). Every function
// below goes through adminRequest, never plain request.
// ============================================================================

/** GET /config -- read-only guardrails/default_config.json view. Admin. */
export function getGuardrailConfig() {
  return adminRequest("/config");
}

/** GET /config/vendors -- the LLM vendor/API-key registry. Never includes a decrypted key. Admin. */
export function listVendors() {
  return adminRequest("/config/vendors");
}

/**
 * POST /config/vendors -- register a new vendor. `payload` keys match
 * dashboard/api.py's VendorCreateRequest exactly: vendor_label,
 * provider_type, api_key_source, and optionally base_url, model_default,
 * api_key_env_var, api_key, pool_group, enabled. Callers should OMIT (not
 * send empty-string/null for) any field that does not apply -- e.g.
 * api_key_env_var when api_key_source is not 'env_var' -- since
 * dashboard/vendors.py's validation treats "sent but irrelevant" as a 422,
 * not a silent ignore.
 */
export function createVendor(payload) {
  return adminRequest("/config/vendors", { method: "POST", body: JSON.stringify(payload) });
}

/**
 * PUT /config/vendors/{id} -- partial update. `updates` should contain
 * ONLY the fields actually being changed: VendorUpdateRequest forbids
 * unknown fields (`extra="forbid"`), so e.g. echoing a full vendor row
 * (including `id`/`configured`/`masked_api_key`/`created_at` from a GET
 * /config/vendors response) back as the body of a PUT fails with 422 --
 * send just `{ enabled: false }` for an enable/disable toggle, for example.
 */
export function updateVendor(vendorId, updates) {
  return adminRequest(`/config/vendors/${encodeURIComponent(vendorId)}`, {
    method: "PUT",
    body: JSON.stringify(updates),
  });
}

/** DELETE /config/vendors/{id} -- 204 empty body on success, or 404. Admin. */
export function deleteVendor(vendorId) {
  return adminRequest(`/config/vendors/${encodeURIComponent(vendorId)}`, { method: "DELETE" });
}

/**
 * POST /config/vendors/{id}/test -- one real, cheap connectivity check.
 * Always resolves to `{ok, message}` (HTTP 200 even when `ok` is false --
 * a failed connectivity check is not itself a request error). Can take
 * close to dashboard/vendor_test.py's CONNECTION_TEST_TIMEOUT_SECONDS
 * (10s) when the vendor endpoint is slow/unreachable -- callers should
 * show a pending state, not assume this resolves instantly.
 */
export function testVendorConnection(vendorId) {
  return adminRequest(`/config/vendors/${encodeURIComponent(vendorId)}/test`, { method: "POST" });
}

// ============================================================================
// /analytics/* -- open, read-only reporting (dashboard/analytics.py). No
// admin token required -- exactly as open as /scans*/reviews*.
// ============================================================================

/** GET /analytics/summary -- aggregate scan/finding/budget/time-to-verdict stats. */
export function getAnalyticsSummary() {
  return request("/analytics/summary");
}

/** GET /analytics/timeseries?bucket=&days= -- day/week-bucketed verdict-count trend. */
export function getAnalyticsTimeseries({ bucket = "day", days = 30 } = {}) {
  return request(`/analytics/timeseries?bucket=${encodeURIComponent(bucket)}&days=${encodeURIComponent(days)}`);
}

/**
 * GET /analytics/stream's full URL (text/event-stream) -- NOT fetched via
 * `request()`: a browser `EventSource` opens this URL itself and does not
 * go through fetch() or this module's JSON parsing at all. Exposed as a
 * function, not a hardcoded string, so API_BASE stays the single
 * source of truth for this service's origin (the same convention every
 * other function in this file already follows).
 */
export function analyticsStreamUrl() {
  return `${API_BASE}/analytics/stream`;
}
