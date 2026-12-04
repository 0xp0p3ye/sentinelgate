"use client";

import { Bar, BarChart, CartesianGrid, XAxis, YAxis } from "recharts";

import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import type { ChartConfig } from "@/components/ui/chart";
import {
  ChartContainer,
  ChartLegend,
  ChartLegendContent,
  ChartTooltip,
  ChartTooltipContent,
} from "@/components/ui/chart";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { buildVulnClassRows, formatPercent } from "@/lib/analytics-data";
import type { AnalyticsSummary } from "@/lib/api";

/** Ported from the existing dashboard/frontend/src/components/AnalyticsPage.jsx's
 * `ConfidenceByVulnClassChart`. Both series are per-finding outcomes (the
 * Verifier's own telemetry-based verdict on each finding), not the
 * per-scan gate_verdict used in the trend chart -- not directly comparable
 * to it. Computed from GET /analytics/summary, which carries no
 * per-vuln-class breakdown on GET /analytics/timeseries. */
const chartConfig: ChartConfig = {
  avg_confidence: { label: "Avg. confidence", color: "var(--color-blue-600)" },
  confirmed_exploitable_rate: { label: "Confirmed-exploitable rate", color: "var(--color-violet-600)" },
};

export function ConfidenceByVulnClassChart({
  summary,
  error,
}: {
  summary: AnalyticsSummary | null;
  error: string | null;
}) {
  if (error) return <p className="text-destructive text-sm">Failed to load per-vuln-class analytics: {error}</p>;
  if (!summary) return <p className="text-muted-foreground text-sm">Loading per-vuln-class analytics...</p>;

  const rows = buildVulnClassRows(summary);

  return (
    <Card>
      <CardHeader>
        <CardTitle>Confidence &amp; confirmed-exploitable rate by vulnerability class</CardTitle>
        <CardDescription>
          Per-finding outcomes, not the per-scan gate_verdict in the trend chart above -- not directly comparable to it.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        {rows.length === 0 ? (
          <p className="text-muted-foreground text-sm">No findings recorded yet.</p>
        ) : (
          <>
            <ChartContainer config={chartConfig} className="aspect-auto h-70 w-full">
              <BarChart
                data={rows}
                role="img"
                aria-label="Average confidence and confirmed-exploitable rate per vulnerability class"
              >
                <CartesianGrid strokeDasharray="3 3" vertical={false} />
                <XAxis dataKey="vuln_class" tickLine={false} axisLine={false} tickMargin={8} />
                <YAxis domain={[0, 1]} tickLine={false} axisLine={false} />
                <ChartTooltip
                  content={
                    <ChartTooltipContent formatter={(value) => (value == null ? "n/a" : Number(value).toFixed(2))} />
                  }
                />
                <ChartLegend content={<ChartLegendContent />} />
                <Bar dataKey="avg_confidence" fill="var(--color-avg_confidence)" radius={[2, 2, 0, 0]} />
                <Bar
                  dataKey="confirmed_exploitable_rate"
                  fill="var(--color-confirmed_exploitable_rate)"
                  radius={[2, 2, 0, 0]}
                />
              </BarChart>
            </ChartContainer>
            <details>
              <summary className="text-muted-foreground cursor-pointer text-sm">
                Table (text alternative to the chart above)
              </summary>
              <Table className="mt-2">
                <TableHeader>
                  <TableRow>
                    <TableHead>Vuln class</TableHead>
                    <TableHead>Avg. confidence</TableHead>
                    <TableHead>Confirmed-exploitable rate</TableHead>
                    <TableHead>Findings</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {rows.map((r) => (
                    <TableRow key={r.vuln_class}>
                      <TableCell>{r.vuln_class}</TableCell>
                      <TableCell>{r.avg_confidence != null ? r.avg_confidence.toFixed(2) : "n/a"}</TableCell>
                      <TableCell>{formatPercent(r.confirmed_exploitable_rate)}</TableCell>
                      <TableCell>{r.total_findings}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </details>
          </>
        )}
      </CardContent>
    </Card>
  );
}
