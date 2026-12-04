// src/lib/api.ts -- thin fetch() wrapper against dashboard/api.py.
//
// Ported from the existing, proven dashboard/frontend/src/api.js (Vite app)
// -- same request shapes, same error handling, same admin-token storage
// convention -- re-skinned for Next.js's NEXT_PUBLIC_ env var convention and
// typed against the real dashboard/api.py response shapes (verified against
// live sample responses captured from http://localhost:8090 during this
// build, not just inferred from the schema).
//
// This module is intentionally the ONLY place that knows dashboard/api.py's
// URL shape -- every page/component calls these functions, never fetch()
// directly, so the base URL and error-shape handling stay in one place.

// NEXT_PUBLIC_ env vars are inlined at build time by Next.js -- this must be
// a literal `process.env.NEXT_PUBLIC_API_BASE` access (not destructured or
// computed) for that static replacement to actually happen.
// In the browser, default to the same-origin "/api" path, which
// next.config.mjs rewrites to the FastAPI backend. This keeps the UI and its
// API on one origin so a single public URL (e.g. an ngrok tunnel) serves both.
// During server-side rendering there is no origin and Node's fetch rejects a
// relative URL, so fall back to the backend's absolute address there (the same
// target next.config.mjs proxies to). Override with NEXT_PUBLIC_API_BASE to
// point the browser directly at another host.
const API_BASE =
  process.env.NEXT_PUBLIC_API_BASE ||
  (typeof window === "undefined"
    ? process.env.DASHBOARD_API_PROXY_TARGET || "http://localhost:8090"
    : "/api");

/** Mirrors dashboard/api.py's ErrorResponse shape ({code, message, details}). */
export class ApiError extends Error {
  status: number;
  code?: string;
  details?: string[];

  constructor(status: number, body: { code?: string; message?: string; details?: string[] } | null) {
    super((body && body.message) || `Request failed with status ${status}`);
    this.status = status;
    this.code = body?.code;
    this.details = body?.details;
  }
}

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  // `headers` is pulled out and merged LAST, not spread via `...options`
  // ahead of it: `{ headers: merged, ...options }` would let a caller's own
  // `options.headers` (e.g. an admin Authorization header) silently
  // overwrite the merged object wholesale -- dropping
  // `Content-Type: application/json` entirely, which turns every JSON
  // POST/PUT body into a `text/plain` request FastAPI won't parse,
  // surfacing as a confusing 422.
  const { headers, ...rest } = options;
  const res = await fetch(`${API_BASE}${path}`, {
    ...rest,
    headers: { "Content-Type": "application/json", ...((headers as Record<string, string>) || {}) },
  });
  const text = await res.text();
  const body = text ? JSON.parse(text) : null;
  if (!res.ok) {
    throw new ApiError(res.status, body);
  }
  return body as T;
}

// ============================================================================
// Admin bearer token (dashboard/auth.py's DASHBOARD_ADMIN_TOKEN gate) --
// every /config/* route, read AND write, requires this. Held in
// sessionStorage ONLY (never localStorage): it must not outlive this
// browser tab's session/restart, consistent with treating it as a genuine
// credential, not a UI preference. These raw helpers are wrapped by a
// reactive Zustand store (src/stores/admin-session-store.ts) for components
// to subscribe to -- they are not called directly from JSX.
// ============================================================================

const ADMIN_TOKEN_STORAGE_KEY = "sentinelgate_admin_token";

export function getAdminToken(): string {
  if (typeof window === "undefined") return ""; // SSR/server-render: no session yet
  try {
    return window.sessionStorage.getItem(ADMIN_TOKEN_STORAGE_KEY) || "";
  } catch {
    return ""; // sessionStorage unavailable (e.g. privacy mode) -- fail to "no token", never throw
  }
}

export function setAdminToken(token: string): void {
  if (typeof window === "undefined") return;
  try {
    window.sessionStorage.setItem(ADMIN_TOKEN_STORAGE_KEY, token);
  } catch {
    /* best-effort only */
  }
}

export function clearAdminToken(): void {
  if (typeof window === "undefined") return;
  try {
    window.sessionStorage.removeItem(ADMIN_TOKEN_STORAGE_KEY);
  } catch {
    /* best-effort only */
  }
}

/**
 * Same as `request`, with the admin token attached as `X-Admin-Token` --
 * every `/config/*` call below goes through this, never plain `request`.
 *
 * The token rides in the custom `X-Admin-Token` header (not
 * `Authorization: Bearer`) so it never collides with the optional
 * dashboard-wide HTTP Basic password gate (src/proxy.ts): once a browser has
 * authenticated that gate it adds `Authorization: Basic ...` to every
 * same-origin request automatically, and these config calls must not overwrite
 * it. dashboard/auth.py accepts either header.
 *
 * Does NOT itself clear the token or redirect on a 401: callers catch
 * `ApiError` with `status === 401` and decide there (clear + re-prompt via
 * useAdminSessionStore), since only a component can update the UI state
 * that controls whether the token prompt is shown.
 */
function adminRequest<T>(path: string, options: RequestInit = {}): Promise<T> {
  return request<T>(path, {
    ...options,
    headers: { "X-Admin-Token": getAdminToken(), ...((options.headers as Record<string, string>) || {}) },
  });
}

// ============================================================================
// Types -- verified against real dashboard/api.py response samples captured
// from the live backend at http://localhost:8090 during this build, not
// just inferred from the schema/docstrings.
// ============================================================================

export type GateVerdict = "pass" | "block" | "inconclusive";
export type FindingVerdict = "confirmed_exploitable" | "not_exploitable" | "inconclusive";
export type ReviewDecision = "confirm_exploitable" | "confirm_not_exploitable";

export interface ScanSummary {
  scan_id: string;
  commit_sha: string | null;
  image_digest: string | null;
  target_ref: string;
  target_name: string | null;
  vuln_classes_requested: string[];
  llm_provider: string | null;
  llm_model: string | null;
  status: string;
  gate_verdict: GateVerdict | null;
  inconclusive_reason: string | null;
  started_at: string | null;
  finished_at: string | null;
  created_at: string;
}

export interface ScansListResponse {
  items: ScanSummary[];
  total: number;
  limit: number;
  offset: number;
}

export interface TelemetryEvidence {
  type: string;
  timestamp: string;
  raw_data_ref: string;
  description?: string | null;
}

export interface HumanReview {
  decision: ReviewDecision;
  reviewer_identity: string;
  recorded_at: string;
  reason?: string | null;
}

export interface Finding {
  id: string;
  summary: string;
  verdict: FindingVerdict;
  agent_type: string;
  confidence: number;
  vuln_class: string;
  coverage_ref?: string | null;
  review_status: string;
  affected_endpoint?: string | null;
  telemetry_evidence: TelemetryEvidence[];
  human_review?: HumanReview | null;
}

export interface SandboxIsolation {
  level: string;
  targets?: string[];
  mechanism: string;
}

export interface BudgetUsage {
  steps_used: number;
  tokens_used: number;
  spend_usd_used: number;
  wall_clock_seconds_used: number;
}

export interface EvidenceReport {
  scan_id: string;
  commit_sha?: string | null;
  image_digest?: string | null;
  findings: Finding[];
  sandbox_isolation: SandboxIsolation;
  budget_usage: BudgetUsage;
  gate_verdict: GateVerdict;
  inconclusive_reason?: string | null;
  started_at: string;
  finished_at: string;
  schema_version: string;
  vuln_classes_requested: string[];
  confidence_threshold_applied?: number;
  confidence_review_lower_bound_applied?: number;
  agent_trace_ref?: string;
  llm?: Record<string, unknown>;
  target?: { ref: string; name?: string | null };
}

export interface ScanDetailResponse {
  scan: ScanSummary;
  report: EvidenceReport | null;
  is_latest_reported: boolean;
  latest_scan_id: string | null;
}

export interface PendingReviewItem {
  scan_id: string;
  finding_id: string;
  vuln_class: string;
  verdict: FindingVerdict;
  confidence: number;
  summary: string;
  agent_type: string;
  coverage_ref?: string | null;
  commit_sha: string | null;
  image_digest: string | null;
  automatic_outcome: string;
}

export interface PendingReviewsResponse {
  items: PendingReviewItem[];
}

export interface SubmitReviewInput {
  commitSha?: string;
  imageDigest?: string;
  findingId: string;
  decision: ReviewDecision;
  reviewerIdentity: string;
  reason?: string;
}

export interface VerdictCount {
  count: number;
  rate: number;
}

export interface AnalyticsSummary {
  total_scans: number;
  gate_verdict_distribution: Record<string, VerdictCount>;
  vuln_class_verdict_distribution: Record<string, Record<string, number>>;
  avg_confidence_by_vuln_class: Record<string, number | null>;
  avg_budget_usage: {
    steps_used: number | null;
    tokens_used: number | null;
    wall_clock_seconds_used: number | null;
    spend_usd_used: number | null;
  };
  time_to_verdict_seconds: {
    count: number;
    avg: number | null;
    min: number | null;
    max: number | null;
    p50: number | null;
    p95: number | null;
  };
  recent_scans: ScanSummary[];
}

export interface TimeseriesPoint {
  period: string;
  pass: number;
  block: number;
  inconclusive: number;
  total: number;
}

export interface AnalyticsTimeseries {
  bucket: "day" | "week";
  since: string;
  points: TimeseriesPoint[];
}

export interface VendorRecord {
  id: string;
  vendor_label: string;
  provider_type: "local" | "openai" | "anthropic";
  base_url: string | null;
  model_default: string | null;
  api_key_source: "none" | "env_var" | "encrypted";
  api_key_env_var: string | null;
  masked_api_key: string | null;
  pool_group: string | null;
  enabled: boolean;
  configured: boolean;
  created_at?: string;
  updated_at?: string;
}

export interface VendorCreateInput {
  vendor_label: string;
  provider_type: "local" | "openai" | "anthropic";
  api_key_source: "none" | "env_var" | "encrypted";
  base_url?: string;
  model_default?: string;
  api_key_env_var?: string;
  api_key?: string;
  pool_group?: string;
  enabled?: boolean;
}

export type VendorUpdateInput = Partial<Omit<VendorCreateInput, "vendor_label">> & { vendor_label?: string };

export interface VendorTestResult {
  ok: boolean;
  message: string;
}

/** GET /config's response -- guardrails/default_config.json, schema-validated
 * and default-resolved. Deliberately loose (`Record<string, unknown>`): this
 * dashboard only ever DISPLAYS this shape, generically and recursively, so a
 * future config key never silently disappears just because this type wasn't
 * updated to know its name. */
export type GuardrailConfig = Record<string, unknown>;

// ============================================================================
// GET /scans, GET /scans/{scan_id}
// ============================================================================

/** GET /scans?limit=&offset= -- paginated scan history. */
export function listScans({ limit = 20, offset = 0 }: { limit?: number; offset?: number } = {}) {
  return request<ScansListResponse>(`/scans?limit=${limit}&offset=${offset}`);
}

/** GET /scans/{scan_id} -- one scan's own status + (if stored) its report. */
export function getScan(scanId: string) {
  return request<ScanDetailResponse>(`/scans/${encodeURIComponent(scanId)}`);
}

export interface TraceToolCall {
  id?: string;
  function?: { name?: string; arguments?: unknown };
}

export interface TraceMessage {
  role: string;
  content?: unknown;
  name?: string;
  tool_call_id?: string;
  tool_calls?: TraceToolCall[] | null;
}

export interface AgentRunTrace {
  agent_id: string;
  vuln_class: string;
  target_id: string;
  stopped_reason: string;
  inconclusive_reason?: string | null;
  affected_endpoint?: string | null;
  agent_self_report?: { verdict_hint?: string; confidence_hint?: number; rationale?: string } | null;
  budget_usage?: Record<string, unknown> | null;
  http_calls?: {
    payload_id?: string | null;
    method: string;
    url: string;
    status_code?: number | null;
    elapsed_ms?: number | null;
    error?: string | null;
  }[];
  transcript?: TraceMessage[];
}

/** `error` without `agent_run_results` means the scan failed before any agent ran. */
export interface ScanTrace {
  agent_run_results?: AgentRunTrace[];
  agent_errors?: { vuln_class: string; error: string }[];
  finding_outcomes?: {
    rule_id: string;
    automatic_outcome: string;
    effective_verdict: string;
    reviewable: boolean;
    inconclusive_reason?: string | null;
  }[];
  error?: string;
}

/** GET /scans/{scan_id}/trace -- the agents' recorded LLM transcripts; 404 when none was recorded. */
export function getScanTrace(scanId: string) {
  return request<ScanTrace>(`/scans/${encodeURIComponent(scanId)}/trace`);
}

// ============================================================================
// GET /reviews/pending, POST /reviews
// ============================================================================

/** GET /reviews/pending -- reviewable findings with no recorded decision yet. */
export function listPendingReviews() {
  return request<PendingReviewsResponse>("/reviews/pending");
}

/**
 * POST /reviews -- the one write endpoint (guardrails/POLICY.md Sec6.3).
 * `decision` is exactly "confirm_exploitable" | "confirm_not_exploitable"
 * (named by judgment, never "approve"/"reject" -- POLICY.md Sec6.1/6.2
 * deliberately avoids a verb that would read as a blanket "ship it").
 * Sends BOTH commit_sha and image_digest when the caller has both, never
 * just whichever one happens to be set first, so the decision binds exactly
 * as it was looked up (POLICY.md Sec6.2.4's replay-protection key).
 */
export function submitReview({
  commitSha,
  imageDigest,
  findingId,
  decision,
  reviewerIdentity,
  reason,
}: SubmitReviewInput) {
  return request<{ finding_id: string; decision: ReviewDecision; reviewer_identity: string; recorded_at: string }>(
    "/reviews",
    {
      method: "POST",
      body: JSON.stringify({
        ...(commitSha ? { commit_sha: commitSha } : {}),
        ...(imageDigest ? { image_digest: imageDigest } : {}),
        finding_id: findingId,
        decision,
        reviewer_identity: reviewerIdentity,
        ...(reason ? { reason } : {}),
      }),
    },
  );
}

// ============================================================================
// /config/* -- admin-gated vendor/API-key registry + read-only guardrail
// policy view (dashboard/auth.py, dashboard/vendors.py). Every function
// below goes through adminRequest, never plain request.
// ============================================================================

/** GET /config -- read-only guardrails/default_config.json view. Admin. */
export function getGuardrailConfig() {
  return adminRequest<GuardrailConfig>("/config");
}

/** GET /config/vendors -- the LLM vendor/API-key registry. Never includes a decrypted key. Admin. */
export function listVendors() {
  return adminRequest<{ items: VendorRecord[] }>("/config/vendors");
}

/**
 * POST /config/vendors -- register a new vendor. Callers should OMIT (not
 * send empty-string/null for) any field that does not apply -- e.g.
 * api_key_env_var when api_key_source is not 'env_var' -- since
 * dashboard/vendors.py's validation treats "sent but irrelevant" as a 422,
 * not a silent ignore.
 */
export function createVendor(payload: VendorCreateInput) {
  return adminRequest<VendorRecord>("/config/vendors", { method: "POST", body: JSON.stringify(payload) });
}

/**
 * PUT /config/vendors/{id} -- partial update. `updates` should contain ONLY
 * the fields actually being changed: VendorUpdateRequest forbids unknown
 * fields (`extra="forbid"`), so e.g. echoing a full vendor row back as the
 * body of a PUT fails with 422 -- send just `{ enabled: false }` for an
 * enable/disable toggle, for example.
 */
export function updateVendor(vendorId: string, updates: VendorUpdateInput) {
  return adminRequest<VendorRecord>(`/config/vendors/${encodeURIComponent(vendorId)}`, {
    method: "PUT",
    body: JSON.stringify(updates),
  });
}

/** DELETE /config/vendors/{id} -- 204 empty body on success, or 404. Admin. */
export function deleteVendor(vendorId: string) {
  return adminRequest<null>(`/config/vendors/${encodeURIComponent(vendorId)}`, { method: "DELETE" });
}

/**
 * POST /config/vendors/{id}/test -- one real, cheap connectivity check.
 * Always resolves to `{ok, message}` (HTTP 200 even when `ok` is false -- a
 * failed connectivity check is not itself a request error). Can take close
 * to dashboard/vendor_test.py's CONNECTION_TEST_TIMEOUT_SECONDS (10s) when
 * the vendor endpoint is slow/unreachable -- callers should show a pending
 * state, not assume this resolves instantly.
 */
export function testVendorConnection(vendorId: string) {
  return adminRequest<VendorTestResult>(`/config/vendors/${encodeURIComponent(vendorId)}/test`, { method: "POST" });
}

// ============================================================================
// /analytics/* -- open, read-only reporting (dashboard/analytics.py). No
// admin token required -- exactly as open as /scans*/reviews*.
// ============================================================================

/** GET /analytics/summary -- aggregate scan/finding/budget/time-to-verdict stats. */
export function getAnalyticsSummary() {
  return request<AnalyticsSummary>("/analytics/summary");
}

/** GET /analytics/timeseries?bucket=&days= -- day/week-bucketed verdict-count trend. */
export function getAnalyticsTimeseries({ bucket = "day", days = 30 }: { bucket?: "day" | "week"; days?: number } = {}) {
  return request<AnalyticsTimeseries>(
    `/analytics/timeseries?bucket=${encodeURIComponent(bucket)}&days=${encodeURIComponent(days)}`,
  );
}

/**
 * GET /analytics/stream's full URL (text/event-stream) -- NOT fetched via
 * `request()`: a browser `EventSource` opens this URL itself and does not
 * go through fetch() or this module's JSON parsing at all. Exposed as a
 * function, not a hardcoded string, so API_BASE stays the single source of
 * truth for this service's origin.
 */
export function analyticsStreamUrl(): string {
  return `${API_BASE}/analytics/stream`;
}

export { API_BASE };
