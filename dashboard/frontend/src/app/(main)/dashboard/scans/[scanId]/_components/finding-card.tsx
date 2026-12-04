import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import type { Finding } from "@/lib/api";
import { formatConfidence, vulnClassLabel } from "@/lib/vuln-class";

import { FindingVerdictBadge } from "../../_components/verdict-badge";

/** One finding card -- verdict, confidence, telemetry evidence, coverage
 * proof, and any recorded human_review -- ported from the existing
 * dashboard/frontend/src/components/ScanDetail.jsx's `Finding` component. */
export function FindingCard({ finding }: { finding: Finding }) {
  return (
    <Card size="sm">
      <CardHeader>
        <CardTitle className="flex flex-wrap items-center gap-2 text-sm">
          <span className="font-semibold">{vulnClassLabel(finding.vuln_class)}</span>
          <FindingVerdictBadge verdict={finding.verdict} />
          <span className="text-muted-foreground font-normal">confidence {formatConfidence(finding.confidence)}</span>
          <Badge variant="outline" className="text-muted-foreground">
            agent_type: {finding.agent_type}
          </Badge>
          <Badge variant="outline" className="text-muted-foreground">
            review_status: {finding.review_status}
          </Badge>
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-2 text-sm">
        <p>{finding.summary}</p>

        {finding.affected_endpoint && (
          <p>
            <span className="text-muted-foreground">Affected endpoint: </span>
            <code className="text-xs">{finding.affected_endpoint}</code>
          </p>
        )}

        {finding.coverage_ref && (
          <p>
            <span className="text-muted-foreground">Coverage proof (baseline payload set sent): </span>
            <code className="text-xs">{finding.coverage_ref}</code>
          </p>
        )}

        {finding.telemetry_evidence && finding.telemetry_evidence.length > 0 && (
          <div>
            <p className="text-muted-foreground">Telemetry evidence (verifier-collected, never agent self-report):</p>
            <ul className="ml-4 list-disc space-y-0.5">
              {finding.telemetry_evidence.map((ev) => (
                <li key={`${ev.type}-${ev.timestamp}-${ev.raw_data_ref}`} className="text-xs">
                  <span className="font-medium">[{ev.type}]</span> {ev.timestamp} &mdash; <code>{ev.raw_data_ref}</code>
                  {ev.description ? ` -- ${ev.description}` : ""}
                </li>
              ))}
            </ul>
          </div>
        )}

        {finding.human_review && (
          <div className="bg-muted/40 rounded-md border p-2 text-xs">
            <p>
              <span className="font-medium">Human review recorded:</span> {finding.human_review.decision} by{" "}
              {finding.human_review.reviewer_identity} at {finding.human_review.recorded_at}
              {finding.human_review.reason ? ` -- "${finding.human_review.reason}"` : ""}
            </p>
            <p className="text-muted-foreground mt-1">
              Note: this dashboard has no &quot;recheck&quot; endpoint that re-derives the scan&apos;s gate_verdict from
              this decision (guardrails/POLICY.md Sec6.2.3 describes that re-derivation; it is not built here). The
              gate_verdict shown above for this scan is still its original, automatic outcome -- recording this decision
              did not change it.
            </p>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
