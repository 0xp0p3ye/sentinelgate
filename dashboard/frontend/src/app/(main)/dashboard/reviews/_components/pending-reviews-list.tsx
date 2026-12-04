"use client";

import * as React from "react";

import { RefreshCw } from "lucide-react";

import { Button } from "@/components/ui/button";
import { ApiError, listPendingReviews, type PendingReviewItem } from "@/lib/api";

import { PendingReviewCard } from "./pending-review-card";

/** Pending-reviews list view -- ported from the existing
 * dashboard/frontend/src/components/PendingReviews.jsx. Optimistic removal
 * on a successful decision -- the server is the authority; a stale/failed
 * removal just means the row reappears on the next manual refresh. */
export function PendingReviewsList() {
  const [items, setItems] = React.useState<PendingReviewItem[]>([]);
  const [error, setError] = React.useState<string | null>(null);
  const [loading, setLoading] = React.useState(true);

  const refresh = React.useCallback(() => {
    setLoading(true);
    listPendingReviews()
      .then((data) => {
        setItems(data.items);
        setError(null);
      })
      .catch((err) => setError(err instanceof ApiError ? err.message : String(err)))
      .finally(() => setLoading(false));
  }, []);

  React.useEffect(refresh, [refresh]);

  function handleDecided(decidedRow: PendingReviewItem) {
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
    <div className="space-y-4">
      <Button variant="outline" size="sm" onClick={refresh} disabled={loading}>
        <RefreshCw className={loading ? "animate-spin" : ""} />
        Refresh
      </Button>
      {error && <p className="text-destructive text-sm">Failed to load pending reviews: {error}</p>}
      {loading && items.length === 0 ? (
        <p className="text-muted-foreground text-sm">Loading...</p>
      ) : items.length === 0 ? (
        <p className="text-muted-foreground text-sm">No findings awaiting review.</p>
      ) : (
        <div className="space-y-3">
          {items.map((row) => (
            <PendingReviewCard
              key={`${row.commit_sha || row.image_digest}:${row.finding_id}`}
              row={row}
              onDecided={handleDecided}
            />
          ))}
        </div>
      )}
    </div>
  );
}
