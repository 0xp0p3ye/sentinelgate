import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { analyticsStreamUrl, getAnalyticsSummary, getAnalyticsTimeseries } from "../api.js";
import {
  buildVulnClassRows,
  formatDuration,
  formatPercent,
  formatPeriodLabel,
  weightedAvgConfidence,
  zeroFillPoints,
} from "../analyticsData.js";

/**
 * Analytics page -- realtime reporting over GET /analytics/summary,
 * GET /analytics/timeseries, and GET /analytics/stream (Server-Sent
 * Events). Open endpoints, same as /scans*, /reviews* -- no admin token
 * needed here, unlike ConfigPage.
 *
 * DATAVIZ NOTE: this project names a "dataviz" skill in its own brief for
 * chart-building guidance. It was searched for on this machine (the
 * skills directory and every project file) and is not installed anywhere
 * -- there is nothing to load. What follows instead applies standard,
 * documented chart practice by hand: reuse this app's own existing
 * pass/block/inconclusive colors (App.css) for the one chart that shares
 * that exact vocabulary, so the same verdict always means the same color
 * everywhere in this UI; never rely on color alone (every chart below
 * also has a Legend, a Tooltip, and a same-data `<details>` table); pick
 * chart types by what the data actually is (a stacked bar for a sparse,
 * bucketed count -- not a line, which would visually imply interpolation
 * between buckets that did not happen); and zero-fill the verdict-trend
 * buckets so an empty period reads as "zero", not as a gap that looks
 * like missing data.
 */

const VERDICT_COLORS = { pass: "#0a7a0a", block: "#b00020", inconclusive: "#b06a00" };
const CONFIDENCE_BAR_COLOR = "#1f6feb";
const EXPLOITABLE_RATE_BAR_COLOR = "#6f42c1";

// formatPercent/formatDuration/weightedAvgConfidence/zeroFillPoints/
// formatPeriodLabel/buildVulnClassRows all live in ../analyticsData.js,
// not here -- see that module's own header comment for why (importable
// and runnable with plain Node, no JSX/React/recharts, which is how this
// project verified the zero-fill fix against a real backend-shaped
// fixture without a browser).

function SummaryCards({ summary, error }) {
  if (error) return <p className="error">Failed to load analytics summary: {error}</p>;
  if (!summary) return <p>Loading summary...</p>;

  const verdicts = summary.gate_verdict_distribution || {};
  const totalTerminal = Object.values(verdicts).reduce((acc, v) => acc + (v.count || 0), 0);
  const avgConfidence = weightedAvgConfidence(summary);
  const ttv = summary.time_to_verdict_seconds || {};

  return (
    <div className="summary-cards">
      <div className="summary-card">
        <div className="summary-value">{summary.total_scans}</div>
        <div className="summary-label">Total scans recorded</div>
      </div>
      <div className="summary-card verdict-pass">
        <div className="summary-value">{formatPercent(verdicts.pass?.rate)}</div>
        <div className="summary-label">
          Pass rate ({verdicts.pass?.count ?? 0} of {totalTerminal} terminal scans)
        </div>
      </div>
      <div className="summary-card verdict-block">
        <div className="summary-value">{formatPercent(verdicts.block?.rate)}</div>
        <div className="summary-label">
          Block rate ({verdicts.block?.count ?? 0} of {totalTerminal} terminal scans)
        </div>
      </div>
      <div className="summary-card verdict-inconclusive">
        <div className="summary-value">{formatPercent(verdicts.inconclusive?.rate)}</div>
        <div className="summary-label">
          Inconclusive rate ({verdicts.inconclusive?.count ?? 0} of {totalTerminal} terminal scans)
        </div>
      </div>
      <div className="summary-card">
        <div className="summary-value">{avgConfidence != null ? avgConfidence.toFixed(2) : "n/a"}</div>
        <div className="summary-label">Avg. confidence (count-weighted across vuln classes)</div>
      </div>
      <div className="summary-card">
        <div className="summary-value">{formatDuration(ttv.avg)}</div>
        <div className="summary-label">
          Avg. time-to-verdict (p50 {formatDuration(ttv.p50)}, p95 {formatDuration(ttv.p95)}, n={ttv.count ?? 0})
        </div>
      </div>
    </div>
  );
}

function VerdictTrendChart({ timeseries, error, bucket, days, onBucketChange, onDaysChange }) {
  return (
    <section className="chart-section">
      <h3>Gate verdict trend</h3>
      <div className="chart-controls">
        <label>
          Bucket{" "}
          <select value={bucket} onChange={(e) => onBucketChange(e.target.value)}>
            <option value="day">Day</option>
            <option value="week">Week</option>
          </select>
        </label>{" "}
        <label>
          Window{" "}
          <select value={days} onChange={(e) => onDaysChange(Number(e.target.value))}>
            <option value={7}>7 days</option>
            <option value={30}>30 days</option>
            <option value={90}>90 days</option>
            <option value={365}>365 days</option>
          </select>
        </label>
      </div>
      {error && <p className="error">Failed to load verdict trend: {error}</p>}
      {!error && !timeseries && <p>Loading verdict trend...</p>}
      {timeseries && (
        <>
          {(() => {
            // Sourced from the RESPONSE's own `bucket`/`since`, not this
            // component's `bucket`/`days` selector state -- see
            // zeroFillPoints's own docstring for why: using the selector
            // state here would zero-fill the previous response's points
            // onto the newly-selected grid shape for one render, in the
            // gap between flipping the selector and the matching new
            // response actually arriving.
            const points = zeroFillPoints(timeseries.points, timeseries.bucket, timeseries.since).map(
              (p) => ({
                ...p,
                label: formatPeriodLabel(p.period, timeseries.bucket),
              }),
            );
            return (
              <>
                <ResponsiveContainer width="100%" height={280}>
                  <BarChart
                    data={points}
                    role="img"
                    aria-label="Gate verdict counts over time, stacked by pass, block, and inconclusive"
                  >
                    <CartesianGrid strokeDasharray="3 3" />
                    <XAxis dataKey="label" tick={{ fontSize: 11 }} minTickGap={16} />
                    <YAxis allowDecimals={false} />
                    <Tooltip />
                    <Legend />
                    <Bar dataKey="pass" stackId="verdict" fill={VERDICT_COLORS.pass} name="Pass" />
                    <Bar dataKey="block" stackId="verdict" fill={VERDICT_COLORS.block} name="Block" />
                    <Bar
                      dataKey="inconclusive"
                      stackId="verdict"
                      fill={VERDICT_COLORS.inconclusive}
                      name="Inconclusive"
                    />
                  </BarChart>
                </ResponsiveContainer>
                <details>
                  <summary>Table (text alternative to the chart above)</summary>
                  <table>
                    <thead>
                      <tr>
                        <th>Period (UTC)</th>
                        <th>Pass</th>
                        <th>Block</th>
                        <th>Inconclusive</th>
                        <th>Total</th>
                      </tr>
                    </thead>
                    <tbody>
                      {points.map((p) => (
                        <tr key={p.period}>
                          <td>{p.label}</td>
                          <td>{p.pass}</td>
                          <td>{p.block}</td>
                          <td>{p.inconclusive}</td>
                          <td>{p.total}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </details>
              </>
            );
          })()}
        </>
      )}
    </section>
  );
}

function ConfidenceByVulnClassChart({ summary, error }) {
  if (error) return <p className="error">Failed to load per-vuln-class analytics: {error}</p>;
  if (!summary) return <p>Loading per-vuln-class analytics...</p>;

  const rows = buildVulnClassRows(summary);

  return (
    <section className="chart-section">
      <h3>Confidence &amp; confirmed-exploitable rate by vulnerability class</h3>
      <p className="hint">
        Both series are per-finding outcomes (the Verifier's own telemetry-based verdict on each
        finding), not the per-scan gate_verdict used in the trend chart above -- not directly
        comparable to it. Computed from GET /analytics/summary, not /analytics/timeseries, which
        carries no per-vuln-class breakdown.
      </p>
      {rows.length === 0 ? (
        <p>No findings recorded yet.</p>
      ) : (
        <>
          <ResponsiveContainer width="100%" height={280}>
            <BarChart
              data={rows}
              role="img"
              aria-label="Average confidence and confirmed-exploitable rate per vulnerability class"
            >
              <CartesianGrid strokeDasharray="3 3" />
              <XAxis dataKey="vuln_class" tick={{ fontSize: 11 }} />
              <YAxis domain={[0, 1]} />
              <Tooltip formatter={(value) => (value == null ? "n/a" : Number(value).toFixed(2))} />
              <Legend />
              <Bar dataKey="avg_confidence" fill={CONFIDENCE_BAR_COLOR} name="Avg. confidence" />
              <Bar
                dataKey="confirmed_exploitable_rate"
                fill={EXPLOITABLE_RATE_BAR_COLOR}
                name="Confirmed-exploitable rate"
              />
            </BarChart>
          </ResponsiveContainer>
          <details>
            <summary>Table (text alternative to the chart above)</summary>
            <table>
              <thead>
                <tr>
                  <th>Vuln class</th>
                  <th>Avg. confidence</th>
                  <th>Confirmed-exploitable rate</th>
                  <th>Findings</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((r) => (
                  <tr key={r.vuln_class}>
                    <td>{r.vuln_class}</td>
                    <td>{r.avg_confidence != null ? r.avg_confidence.toFixed(2) : "n/a"}</td>
                    <td>{formatPercent(r.confirmed_exploitable_rate)}</td>
                    <td>{r.total_findings}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </details>
        </>
      )}
    </section>
  );
}

const LIVE_STATUS_LABELS = {
  connecting: "Connecting...",
  open: "Live",
  reconnecting: "Reconnecting...",
  closed: "Disconnected",
};

function describeEvent(event) {
  switch (event.type) {
    case "snapshot":
      return `Connected -- showing ${event.recent_scans?.length ?? 0} recent scan(s) as of this connection`;
    case "scan_queued":
      return `Scan queued: ${(event.commit_sha || event.image_digest || "(unknown build)").slice(0, 16)} -- status ${event.status}`;
    case "report_updated":
      return `Report updated: ${(event.commit_sha || event.image_digest || "(unknown build)").slice(0, 16)} -- gate_verdict: ${event.gate_verdict ?? "(pending)"}`;
    case "review_recorded":
      return `Human review recorded: finding ${event.finding_id} -- ${event.decision}`;
    default:
      return JSON.stringify(event);
  }
}

/**
 * Opens one EventSource against GET /analytics/stream and keeps a
 * deduped, capped feed of events. Does NOT close() on an "error" event:
 * the server intentionally ends the stream after
 * DASHBOARD_SSE_MAX_STREAM_SECONDS (default 600s, dashboard/api.py) and
 * on any transient network blip, and the browser's own EventSource
 * reconnects automatically in both cases (it only stops retrying once
 * readyState is CLOSED, which this hook never forces) -- calling close()
 * here would turn a normal, expected reconnect into a permanently dead
 * feed. Cleanup DOES close() on unmount, which matters under React
 * StrictMode's dev-only double-mount (the first effect instance's cleanup
 * must actually release its EventSource, or two live connections would
 * stack up silently).
 */
function useLiveAnalyticsStream(onEvent) {
  const [status, setStatus] = useState("connecting");
  const [events, setEvents] = useState([]);
  const seenRef = useRef(new Set());
  const onEventRef = useRef(onEvent);
  onEventRef.current = onEvent;

  useEffect(() => {
    const source = new EventSource(analyticsStreamUrl());
    let openedOnce = false;

    function acceptEvent(type, data) {
      // dashboard/api.py's own dedup key shape, reused here: every
      // reconnect re-sends a fresh `snapshot` and the server's trailing
      // re-scan window can repeat an event already seen -- this key is
      // what keeps the rendered feed from growing duplicates forever.
      const key = `${type}:${data.scan_id || data.finding_id || ""}:${data.at || data.connected_at || ""}`;
      if (seenRef.current.has(key)) return;
      seenRef.current.add(key);
      if (seenRef.current.size > 500) seenRef.current.clear();
      setEvents((prev) => [{ ...data, type, _key: key }, ...prev].slice(0, 50));
      if (type !== "snapshot") onEventRef.current?.(type, data);
    }

    source.addEventListener("open", () => {
      openedOnce = true;
      setStatus("open");
    });
    source.addEventListener("error", () => {
      // EventSource.readyState distinguishes a normal, automatic
      // reconnect-in-progress (CONNECTING, readyState 0) from a
      // PERMANENTLY closed connection (CLOSED, readyState 2 -- the
      // browser gives up retrying on its own, e.g. a CORS origin
      // mismatch or a non-2xx/non-event-stream response on a reconnect
      // attempt) -- without this check, a permanently dead feed would
      // sit at "Reconnecting..." forever instead of ever telling the
      // viewer it actually stopped.
      if (source.readyState === EventSource.CLOSED) {
        setStatus("closed");
        return;
      }
      setStatus(openedOnce ? "reconnecting" : "connecting");
    });
    // Every event dashboard/api.py's `_sse_format` sends is NAMED
    // (`event: snapshot`, `event: scan_queued`, ...) -- a plain
    // `onmessage`/`addEventListener("message", ...)` only ever fires for
    // UNNAMED `message` events and would silently never fire at all here.
    source.addEventListener("snapshot", (e) => acceptEvent("snapshot", JSON.parse(e.data)));
    for (const type of ["scan_queued", "report_updated", "review_recorded"]) {
      source.addEventListener(type, (e) => acceptEvent(type, JSON.parse(e.data)));
    }

    return () => {
      source.close();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps -- intentionally
    // one connection per mount; onEvent is read through onEventRef so it
    // can change across renders without tearing down the EventSource.
  }, []);

  return { status, events };
}

function LiveFeed({ status, events }) {
  return (
    <section className="chart-section">
      <h3>
        Live feed <span className={`live-status live-status-${status}`}>{LIVE_STATUS_LABELS[status] || status}</span>
      </h3>
      <p className="hint">
        Server-Sent Events from <code>GET /analytics/stream</code>. dashboard/api.py builds this
        with a documented polling-and-diff pump (checking for new/changed rows roughly every 2s
        server-side), not Postgres LISTEN/NOTIFY -- see that file's own module docstring for why.
        The summary cards and charts above automatically refresh a short moment after each new scan
        /report/review event below arrives, so this feed is not just a log -- it drives the rest of
        this page updating without a manual reload.
      </p>
      {status === "closed" && (
        <p className="error">
          This stream will not reconnect on its own. Check that the dashboard backend
          (VITE_API_BASE) is reachable and that this origin is listed in its
          DASHBOARD_CORS_ORIGINS, then reload this page.
        </p>
      )}
      {events.length === 0 ? (
        <p>Waiting for the first event...</p>
      ) : (
        <ul className="live-feed">
          {events.map((event) => (
            <li key={event._key}>
              <code>{new Date(event.at || event.connected_at).toLocaleTimeString()}</code> &mdash;{" "}
              {describeEvent(event)}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

/** Analytics page -- summary cards, verdict-trend + per-vuln-class charts,
 * and a live SSE feed that drives both of the above to refresh on their
 * own. This task's "neat and proper analytics page to view all the
 * details in realtime". */
export default function AnalyticsPage() {
  const [summary, setSummary] = useState(null);
  const [summaryError, setSummaryError] = useState(null);
  const [timeseries, setTimeseries] = useState(null);
  const [timeseriesError, setTimeseriesError] = useState(null);
  const [bucket, setBucket] = useState("day");
  const [days, setDays] = useState(30);
  const refetchTimerRef = useRef(null);

  const loadSummary = useCallback(() => {
    getAnalyticsSummary()
      .then((data) => {
        setSummary(data);
        setSummaryError(null);
      })
      .catch((err) => setSummaryError(err.message));
  }, []);

  const loadTimeseries = useCallback(() => {
    getAnalyticsTimeseries({ bucket, days })
      .then((data) => {
        setTimeseries(data);
        setTimeseriesError(null);
      })
      .catch((err) => setTimeseriesError(err.message));
  }, [bucket, days]);

  useEffect(loadSummary, [loadSummary]);
  useEffect(loadTimeseries, [loadTimeseries]);

  // Several SSE events (e.g. a scan_queued followed quickly by its own
  // report_updated) commonly arrive within the same second or two --
  // debounced so one burst of events triggers one refresh of each
  // endpoint, not one fetch per individual event.
  const handleLiveEvent = useCallback(() => {
    if (refetchTimerRef.current) clearTimeout(refetchTimerRef.current);
    refetchTimerRef.current = setTimeout(() => {
      loadSummary();
      loadTimeseries();
    }, 1500);
  }, [loadSummary, loadTimeseries]);

  useEffect(() => {
    return () => {
      if (refetchTimerRef.current) clearTimeout(refetchTimerRef.current);
    };
  }, []);

  const { status: liveStatus, events: liveEvents } = useLiveAnalyticsStream(handleLiveEvent);

  return (
    <section>
      <h2>Analytics</h2>
      <p className="hint">
        Read-only reporting over every scan this dashboard has stored (<code>GET /analytics/*</code>
        , no admin token required) -- the Live feed below keeps everything on this page current
        without a manual refresh.
      </p>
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
    </section>
  );
}
