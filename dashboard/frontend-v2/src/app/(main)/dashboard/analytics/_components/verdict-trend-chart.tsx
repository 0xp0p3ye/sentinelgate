"use client";

import { Bar, BarChart, CartesianGrid, XAxis, YAxis } from "recharts";

import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import type { ChartConfig } from "@/components/ui/chart";
import {
  ChartContainer,
  ChartLegend,
  ChartLegendContent,
  ChartTooltip,
  ChartTooltipContent,
} from "@/components/ui/chart";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { buildTimeseriesChartRows } from "@/lib/analytics-data";
import type { AnalyticsTimeseries } from "@/lib/api";

/**
 * Gate verdict trend -- a stacked bar chart (never a line: a line would
 * visually imply a continuous trend between two bucket centers that a
 * sparse, count-bucketed series does not actually have), zero-filled so an
 * empty period reads as "zero", not as a gap that looks like missing data.
 * Reuses this app's own verdict color vocabulary (green/red/amber via named
 * Tailwind palette colors, see verdict-badge.tsx) so the same verdict
 * always means the same color everywhere in this UI. Ported from the
 * existing dashboard/frontend/src/components/AnalyticsPage.jsx's
 * `VerdictTrendChart`, re-skinned onto this template's shadcn chart
 * wrapper.
 */
const chartConfig: ChartConfig = {
  pass: { label: "Pass", color: "var(--color-green-600)" },
  block: { label: "Block", color: "var(--color-red-600)" },
  inconclusive: { label: "Inconclusive", color: "var(--color-amber-600)" },
};

export function VerdictTrendChart({
  timeseries,
  error,
  bucket,
  days,
  onBucketChange,
  onDaysChange,
}: {
  timeseries: AnalyticsTimeseries | null;
  error: string | null;
  bucket: "day" | "week";
  days: number;
  onBucketChange: (value: "day" | "week") => void;
  onDaysChange: (value: number) => void;
}) {
  const rows = timeseries ? buildTimeseriesChartRows(timeseries) : [];

  return (
    <Card>
      <CardHeader className="flex-row items-center justify-between gap-4">
        <CardTitle>Gate verdict trend</CardTitle>
        <div className="flex items-center gap-2">
          <Select value={bucket} onValueChange={(v) => onBucketChange(v as "day" | "week")}>
            <SelectTrigger size="sm" className="w-24">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="day">Day</SelectItem>
              <SelectItem value="week">Week</SelectItem>
            </SelectContent>
          </Select>
          <Select value={String(days)} onValueChange={(v) => onDaysChange(Number(v))}>
            <SelectTrigger size="sm" className="w-28">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="7">7 days</SelectItem>
              <SelectItem value="30">30 days</SelectItem>
              <SelectItem value="90">90 days</SelectItem>
              <SelectItem value="365">365 days</SelectItem>
            </SelectContent>
          </Select>
        </div>
      </CardHeader>
      <CardContent className="space-y-3">
        {error && <p className="text-destructive text-sm">Failed to load verdict trend: {error}</p>}
        {!error && !timeseries && <p className="text-muted-foreground text-sm">Loading verdict trend...</p>}
        {timeseries && (
          <>
            <ChartContainer config={chartConfig} className="aspect-auto h-70 w-full">
              <BarChart
                data={rows}
                role="img"
                aria-label="Gate verdict counts over time, stacked by pass, block, and inconclusive"
              >
                <CartesianGrid strokeDasharray="3 3" vertical={false} />
                <XAxis dataKey="label" tickLine={false} axisLine={false} tickMargin={8} minTickGap={16} />
                <YAxis allowDecimals={false} tickLine={false} axisLine={false} />
                <ChartTooltip content={<ChartTooltipContent />} />
                <ChartLegend content={<ChartLegendContent />} />
                <Bar dataKey="pass" stackId="verdict" fill="var(--color-pass)" radius={[0, 0, 0, 0]} />
                <Bar dataKey="block" stackId="verdict" fill="var(--color-block)" radius={[0, 0, 0, 0]} />
                <Bar dataKey="inconclusive" stackId="verdict" fill="var(--color-inconclusive)" radius={[2, 2, 0, 0]} />
              </BarChart>
            </ChartContainer>
            <details>
              <summary className="text-muted-foreground cursor-pointer text-sm">
                Table (text alternative to the chart above)
              </summary>
              <Table className="mt-2">
                <TableHeader>
                  <TableRow>
                    <TableHead>Period (UTC)</TableHead>
                    <TableHead>Pass</TableHead>
                    <TableHead>Block</TableHead>
                    <TableHead>Inconclusive</TableHead>
                    <TableHead>Total</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {rows.map((p) => (
                    <TableRow key={p.period}>
                      <TableCell>{p.label}</TableCell>
                      <TableCell>{p.pass}</TableCell>
                      <TableCell>{p.block}</TableCell>
                      <TableCell>{p.inconclusive}</TableCell>
                      <TableCell>{p.total}</TableCell>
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
