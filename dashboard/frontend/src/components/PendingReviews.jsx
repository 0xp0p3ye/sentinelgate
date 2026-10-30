import React, { useEffect, useState } from "react";
import { listPendingReviews, submitReview, ApiError } from "../api.js";

/**
 * One pending-review card with its own approve/reject form.
 *
 * Button labels and decision verbs deliberately match guardrails/POLICY.md
 * Sec6.1/6.2 exactly -- "confirm_exploitable" / "confirm_not_exploitable",
 * named by the reviewer's own judgment, never "approve"/"reject": POLICY.md
 * is explicit that neither name should read as a blanket "ship it" in a
 * release-gate UI. `reason` is required client-side for
 * confirm_not_exploitable (Sec6.2.5) -- this is a UX nicety only; the
 * server (dashboard/api.py -> db/repository.py) is the actual authority
 * and re-validates this regardless.
 */
function PendingReviewCard({ row, onDecided }) {
  const [reviewerIdentity, setReviewerIdentity] = useState("");
  const [reason, setReason] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState(null);

  const buildLabel = row.commit_sha || row.image_digest;

  async function handleSubmit(decision) {
    setError(null);
    if (!reviewerIdentity.trim()) {
      setError("reviewer identity is required");
      return;
    }
    if (decision === "confirm_not_exploitable" && !reason.trim()) {
      setError(
        "a non-empty reason is required for 'confirm not exploitable' -- this is the only " +
          "decision that can turn a BLOCK/INCONCLUSIVE outcome into PASS (POLICY.md Sec6.2.5)",
      );
      return;
    }
    setSubmitting(true);
    try {
      await submitReview({
        // Send BOTH identifiers when the pending row carries both -- never
        // just whichever one the UI happens to have picked -- so the
        // decision binds exactly as it was looked up (guardrails/POLICY.md
        // Sec6.2.4's replay-protection key).
        commitSha: row.commit_sha || undefined,
        imageDigest: row.image_digest || undefined,
        findingId: row.finding_id,
        decision,
        reviewerIdentity: reviewerIdentity.trim(),
        reason: reason.trim() || undefined,
      });
      onDecided(row);
    } catch (err) {
      setError(err instanceof ApiError ? `${err.code}: ${err.message}` : err.message);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="pending-card">
      <p>
        <strong>{row.vuln_class}</strong> finding <code>{row.finding_id}</code> on build{" "}
        <code>{buildLabel}</code>
      </p>
      <p>{row.summary}</p>
      <p>
        {/* "Verifier verdict", not "agent-reported": POLICY.md Sec0 and
            Finding.verdict's own description are explicit that this value
            is the Verifier's telemetry-based determination, never an
            agent's self-report -- mislabeling it here, the one screen
            where a human actually weighs it, would invite under-trusting
            (or over-trusting) a value that already went through the one
            guardrail this whole project is built around. */}
        Verifier verdict: {row.verdict} (confidence {row.confidence}) &mdash; automatic outcome
        already applied: <strong>{row.automatic_outcome.toUpperCase()}</strong> (review can only
        affirm it or walk it back; the scan already exited with this outcome -- POLICY.md
        Sec6.2.1)
      </p>
      {row.coverage_ref && (
        <p>
          Coverage proof: <code>{row.coverage_ref}</code>
        </p>
      )}

      <label>
        Reviewer identity
        <input
          type="text"
          value={reviewerIdentity}
          onChange={(e) => setReviewerIdentity(e.target.value)}
          placeholder="your name or id"
        />
      </label>
      <br />
      <label>
        Reason (required for "confirm not exploitable")
        <textarea rows={2} value={reason} onChange={(e) => setReason(e.target.value)} />
      </label>
      <br />
      <button disabled={submitting} onClick={() => handleSubmit("confirm_exploitable")}>
        Confirm exploitable
      </button>{" "}
      <button disabled={submitting} onClick={() => handleSubmit("confirm_not_exploitable")}>
        Confirm not exploitable
      </button>
      {error && <p className="error">{error}</p>}
    </div>
  );
}

/** Pending-reviews view -- list + approve/reject form posting to POST /reviews. */
export default function PendingReviews() {
  const [items, setItems] = useState([]);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(true);

  function refresh() {
    setLoading(true);
    listPendingReviews()
      .then((data) => {
        setItems(data.items);
        setError(null);
      })
      .catch((err) => setError(err.message))
      .finally(() => setLoading(false));
  }

  useEffect(refresh, []);

  function handleDecided(decidedRow) {
    // Optimistic removal -- the server is the authority; a stale/failed
    // removal just means the row reappears on the next manual refresh.
    setItems((prev) =>
      prev.filter(
        (row) =>
          !(
            row.finding_id === decidedRow.finding_id &&
            row.commit_sha === decidedRow.commit_sha &&
            row.image_digest === decidedRow.image_digest
          ),
      ),
    );
  }

  return (
    <section>
      <h2>Pending human reviews</h2>
      <p>
        <button onClick={refresh}>Refresh</button>
      </p>
      {error && <p className="error">Failed to load pending reviews: {error}</p>}
      {loading ? (
        <p>Loading...</p>
      ) : items.length === 0 ? (
        <p>No findings awaiting review.</p>
      ) : (
        items.map((row) => (
          <PendingReviewCard
            key={`${row.commit_sha || row.image_digest}:${row.finding_id}`}
            row={row}
            onDecided={handleDecided}
          />
        ))
      )}
    </section>
  );
}
