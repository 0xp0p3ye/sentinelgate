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
  const res = await fetch(`${API_BASE}${path}`, {
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
  });
  const text = await res.text();
  const body = text ? JSON.parse(text) : null;
  if (!res.ok) {
    throw new ApiError(res.status, body);
  }
  return body;
}

/** GET /scans?limit=&offset= -- paginated scan history. */
export function listScans({ limit = 20, offset = 0 } = {}) {
  return request(`/scans?limit=${limit}&offset=${offset}`);
}

/** GET /scans/{scan_id} -- one scan's own status + (if stored) its report. */
export function getScan(scanId) {
  return request(`/scans/${encodeURIComponent(scanId)}`);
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
