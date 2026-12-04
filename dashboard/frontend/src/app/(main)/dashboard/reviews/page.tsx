import { PendingReviewsList } from "./_components/pending-reviews-list";

export default function Page() {
  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Pending Reviews</h1>
        <p className="text-muted-foreground text-sm">
          Reviewable findings with no recorded human decision yet. Submitting a decision here is the dashboard&apos;s
          one write path (<code>POST /reviews</code>) -- a successful submission removes that item from this list.
        </p>
      </div>
      <PendingReviewsList />
    </div>
  );
}
