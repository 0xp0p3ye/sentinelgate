import { Card, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { formatDuration, formatPercent, weightedAvgConfidence } from "@/lib/analytics-data";
import type { AnalyticsSummary } from "@/lib/api";

/** Ported from the existing dashboard/frontend/src/components/AnalyticsPage.jsx's
 * `SummaryCards`. */
export function SummaryCards({ summary, error }: { summary: AnalyticsSummary | null; error: string | null }) {
  if (error) return <p className="text-destructive text-sm">Failed to load analytics summary: {error}</p>;
  if (!summary) return <p className="text-muted-foreground text-sm">Loading summary...</p>;

  const verdicts = summary.gate_verdict_distribution || {};
  const totalTerminal = Object.values(verdicts).reduce((acc, v) => acc + (v.count || 0), 0);
  const avgConfidence = weightedAvgConfidence(summary);
  const ttv = summary.time_to_verdict_seconds || ({} as AnalyticsSummary["time_to_verdict_seconds"]);

  const cards = [
    { label: "Total scans recorded", value: String(summary.total_scans) },
    {
      label: `Pass rate (${verdicts.pass?.count ?? 0} of ${totalTerminal} terminal scans)`,
      value: formatPercent(verdicts.pass?.rate),
      accent: "text-green-600 dark:text-green-400",
    },
    {
      label: `Block rate (${verdicts.block?.count ?? 0} of ${totalTerminal} terminal scans)`,
      value: formatPercent(verdicts.block?.rate),
      accent: "text-destructive",
    },
    {
      label: `Inconclusive rate (${verdicts.inconclusive?.count ?? 0} of ${totalTerminal} terminal scans)`,
      value: formatPercent(verdicts.inconclusive?.rate),
      accent: "text-amber-600 dark:text-amber-400",
    },
    {
      label: "Avg. confidence (count-weighted across vuln classes)",
      value: avgConfidence != null ? avgConfidence.toFixed(2) : "n/a",
    },
    {
      label: `Avg. time-to-verdict (p50 ${formatDuration(ttv.p50)}, p95 ${formatDuration(ttv.p95)}, n=${ttv.count ?? 0})`,
      value: formatDuration(ttv.avg),
    },
  ];

  return (
    <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6">
      {cards.map((card) => (
        <Card key={card.label} size="sm">
          <CardHeader>
            <CardTitle className={`text-2xl ${card.accent ?? ""}`}>{card.value}</CardTitle>
            <CardDescription>{card.label}</CardDescription>
          </CardHeader>
        </Card>
      ))}
    </div>
  );
}
