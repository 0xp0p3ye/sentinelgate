"use client";

import * as React from "react";

import { zodResolver } from "@hookform/resolvers/zod";
import { useForm } from "react-hook-form";
import z from "zod";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Field, FieldError, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { ApiError, type PendingReviewItem, type ReviewDecision, submitReview } from "@/lib/api";

/**
 * Button labels and decision verbs deliberately match guardrails/POLICY.md
 * Sec6.1/6.2 exactly -- "confirm_exploitable" / "confirm_not_exploitable",
 * named by the reviewer's own judgment, never "approve"/"reject": POLICY.md
 * is explicit that neither name should read as a blanket "ship it" in a
 * release-gate UI. `reason` is required client-side for
 * confirm_not_exploitable (Sec6.2.5) -- this is a UX nicety only; the
 * server (dashboard/api.py -> db/repository.py) is the actual authority and
 * re-validates this regardless. Ported from the existing
 * dashboard/frontend/src/components/PendingReviews.jsx, rebuilt on React
 * Hook Form + Zod.
 */
const reviewFormSchema = z.object({
  reviewerIdentity: z.string().trim().min(1, "Reviewer identity is required."),
  reason: z.string().trim(),
});
type ReviewFormValues = z.infer<typeof reviewFormSchema>;

export function PendingReviewCard({
  row,
  onDecided,
}: {
  row: PendingReviewItem;
  onDecided: (row: PendingReviewItem) => void;
}) {
  const [submitting, setSubmitting] = React.useState<ReviewDecision | null>(null);
  const [apiError, setApiError] = React.useState<string | null>(null);
  const form = useForm<ReviewFormValues>({
    resolver: zodResolver(reviewFormSchema),
    defaultValues: { reviewerIdentity: "", reason: "" },
  });

  const buildLabel = row.commit_sha || row.image_digest;

  async function onSubmit(values: ReviewFormValues, decision: ReviewDecision) {
    if (decision === "confirm_not_exploitable" && !values.reason.trim()) {
      form.setError("reason", {
        message:
          'A non-empty reason is required for "confirm not exploitable" -- this is the only decision that can ' +
          "turn a BLOCK/INCONCLUSIVE outcome into PASS (POLICY.md Sec6.2.5).",
      });
      return;
    }
    setApiError(null);
    setSubmitting(decision);
    try {
      await submitReview({
        // Send BOTH identifiers when the pending row carries both -- never
        // just whichever one the UI happens to have picked -- so the
        // decision binds exactly as it was looked up (POLICY.md Sec6.2.4's
        // replay-protection key).
        commitSha: row.commit_sha || undefined,
        imageDigest: row.image_digest || undefined,
        findingId: row.finding_id,
        decision,
        reviewerIdentity: values.reviewerIdentity.trim(),
        reason: values.reason.trim() || undefined,
      });
      onDecided(row);
    } catch (err) {
      setApiError(err instanceof ApiError ? `${err.code ?? "error"}: ${err.message}` : String(err));
    } finally {
      setSubmitting(null);
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex flex-wrap items-center gap-2 text-sm">
          <span className="font-semibold">{row.vuln_class}</span>
          <span className="text-muted-foreground font-normal">finding</span>
          <code className="text-xs">{row.finding_id}</code>
          <span className="text-muted-foreground font-normal">on build</span>
          <code className="text-xs">{buildLabel}</code>
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-4 text-sm">
        <p>{row.summary}</p>
        {/* "Verifier verdict", not "agent-reported": POLICY.md Sec0 and
            Finding.verdict's own description are explicit that this value
            is the Verifier's telemetry-based determination, never an
            agent's self-report. */}
        <p className="text-muted-foreground">
          Verifier verdict: <span className="text-foreground font-medium">{row.verdict}</span> (confidence{" "}
          {row.confidence}) &mdash; automatic outcome already applied:{" "}
          <Badge variant="outline" className="uppercase">
            {row.automatic_outcome}
          </Badge>{" "}
          (review can only affirm it or walk it back; the scan already exited with this outcome -- POLICY.md Sec6.2.1)
        </p>
        {row.coverage_ref && (
          <p className="text-muted-foreground">
            Coverage proof: <code className="text-xs">{row.coverage_ref}</code>
          </p>
        )}

        <FieldGroup>
          <Field>
            <FieldLabel htmlFor={`reviewer-${row.finding_id}`}>Reviewer identity</FieldLabel>
            <Input
              id={`reviewer-${row.finding_id}`}
              placeholder="your name or id"
              {...form.register("reviewerIdentity")}
            />
            <FieldError errors={[form.formState.errors.reviewerIdentity]} />
          </Field>
          <Field>
            <FieldLabel htmlFor={`reason-${row.finding_id}`}>
              Reason (required for &quot;confirm not exploitable&quot;)
            </FieldLabel>
            <Textarea id={`reason-${row.finding_id}`} rows={2} {...form.register("reason")} />
            <FieldError errors={[form.formState.errors.reason]} />
          </Field>
        </FieldGroup>

        <div className="flex flex-wrap gap-2">
          <Button
            type="button"
            variant="destructive"
            disabled={submitting !== null}
            onClick={form.handleSubmit((values) => onSubmit(values, "confirm_exploitable"))}
          >
            {submitting === "confirm_exploitable" ? "Submitting..." : "Confirm exploitable"}
          </Button>
          <Button
            type="button"
            variant="outline"
            disabled={submitting !== null}
            onClick={form.handleSubmit((values) => onSubmit(values, "confirm_not_exploitable"))}
          >
            {submitting === "confirm_not_exploitable" ? "Submitting..." : "Confirm not exploitable"}
          </Button>
        </div>
        {apiError && <p className="text-destructive text-sm">{apiError}</p>}
      </CardContent>
    </Card>
  );
}
