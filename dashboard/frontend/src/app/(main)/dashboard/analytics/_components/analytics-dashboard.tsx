"use client";

import * as React from "react";

import { useAnalyticsStream } from "@/hooks/use-analytics-stream";
import {
  type AnalyticsSummary,
  type AnalyticsTimeseries,
  ApiError,
  getAnalyticsSummary,
  getAnalyticsTimeseries,
} from "@/lib/api";

import { ConfidenceByVulnClassChart } from "./confidence-by-vuln-class-chart";
import { LiveFeed } from "./live-feed";
import { SummaryCards } from "./summary-cards";
import { VerdictTrendChart } from "./verdict-trend-chart";

/** Analytics page orchestrator -- summary cards, verdict-trend + per-vuln-
 * class charts, and a live SSE feed that drives both of the above to
 * refresh on their own. Ported from the existing
 * dashboard/frontend/src/components/AnalyticsPage.jsx's top-level
 * component. */
export function AnalyticsDashboard() {
  const [summary, setSummary] = React.useState<AnalyticsSummary | null>(null);
  const [summaryError, setSummaryError] = React.useState<string | null>(null);
  const [timeseries, setTimeseries] = React.useState<AnalyticsTimeseries | null>(null);
  const [timeseriesError, setTimeseriesError] = React.useState<string | null>(null);
  const [bucket, setBucket] = React.useState<"day" | "week">("day");
  const [days, setDays] = React.useState(30);
  const refetchTimerRef = React.useRef<ReturnType<typeof setTimeout> | null>(null);

  const loadSummary = React.useCallback(() => {
    getAnalyticsSummary()
      .then((data) => {
        setSummary(data);
        setSummaryError(null);
      })
      .catch((err) => setSummaryError(err instanceof ApiError ? err.message : String(err)));
  }, []);

  const loadTimeseries = React.useCallback(() => {
    getAnalyticsTimeseries({ bucket, days })
      .then((data) => {
        setTimeseries(data);
        setTimeseriesError(null);
      })
      .catch((err) => setTimeseriesError(err instanceof ApiError ? err.message : String(err)));
  }, [bucket, days]);

  React.useEffect(loadSummary, [loadSummary]);
  React.useEffect(loadTimeseries, [loadTimeseries]);

  // Several SSE events (e.g. a scan_queued followed quickly by its own
  // report_updated) commonly arrive within the same second or two --
  // debounced so one burst of events triggers one refresh of each
  // endpoint, not one fetch per individual event.
  const handleLiveEvent = React.useCallback(() => {
    if (refetchTimerRef.current) clearTimeout(refetchTimerRef.current);
    refetchTimerRef.current = setTimeout(() => {
      loadSummary();
      loadTimeseries();
    }, 1500);
  }, [loadSummary, loadTimeseries]);

  React.useEffect(() => {
    return () => {
      if (refetchTimerRef.current) clearTimeout(refetchTimerRef.current);
    };
  }, []);

  const { status: liveStatus, events: liveEvents } = useAnalyticsStream(handleLiveEvent);

  return (
    <div className="space-y-4">
      <SummaryCards summary={summary} error={summaryError} />
      <VerdictTrendChart
        timeseries={timeseries}
        error={timeseriesError}
        bucket={bucket}
        days={days}
        onBucketChange={setBucket}
        onDaysChange={setDays}
      />
      <ConfidenceByVulnClassChart summary={summary} error={summaryError} />
      <LiveFeed status={liveStatus} events={liveEvents} />
    </div>
  );
}
