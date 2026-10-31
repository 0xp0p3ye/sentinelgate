// src/analyticsData.js -- pure data-transform helpers for AnalyticsPage.jsx,
// deliberately split into a plain .js module (no JSX, no React, no
// recharts import) so they can be exercised directly with a plain Node
// script against a real backend-shaped fixture, independent of a browser
// or a JSX transform -- this is what this session's own verification
// used (see the "dataviz"/AnalyticsPage entry in to-do.md for the real
// bug this caught before it ever reached a live Postgres instance to
// prove it visually: an earlier version of zeroFillPoints compared raw
// ISO period strings directly, which never matched a single real
// backend point because Python's `datetime.isoformat()` and JS's
// `Date.toISOString()` render the same UTC instant as two different
// strings -- "+00:00" vs ".000Z").
//
// This frontend has no JS test runner configured at all (no vitest/jest
// in package.json, same baseline as ScanList/ScanDetail/PendingReviews,
// none of which have JS tests either) -- moving these helpers here does
// not, by itself, add one. It does make them independently
// `node --input-type=module`-able, which is how this session verified
// the zero-fill fix for real, and leaves a clean seam for a real test
// file later if this project ever adds one.

/** `null`/`NaN`-safe rate -> "NN.N%" formatter, shared by the summary
 * cards and the per-vuln-class table. */
export function formatPercent(rate) {
  if (rate == null || Number.isNaN(rate)) return "n/a";
  return `${(rate * 100).toFixed(1)}%`;
}

export function formatDuration(seconds) {
  if (seconds == null || Number.isNaN(seconds)) return "n/a";
  if (seconds < 60) return `${seconds.toFixed(1)}s`;
  const minutes = Math.floor(seconds / 60);
  const remainder = Math.round(seconds % 60);
  return `${minutes}m ${remainder}s`;
}

/** GET /analytics/summary has no single "average confidence" field --
 * only one average PER vuln class. An unweighted mean of those class
 * averages would silently misrepresent a vuln class with 2 findings as
 * equal in weight to one with 200. This computes a count-weighted mean
 * instead (weights from vuln_class_verdict_distribution's own per-class
 * counts); the caller labels it as such rather than implying a field
 * the backend does not actually return. */
export function weightedAvgConfidence(summary) {
  if (!summary) return null;
  let totalWeight = 0;
  let totalWeighted = 0;
  for (const [vulnClass, avgConfidence] of Object.entries(summary.avg_confidence_by_vuln_class || {})) {
    if (avgConfidence == null) continue;
    const verdictCounts = summary.vuln_class_verdict_distribution?.[vulnClass] || {};
    const weight = Object.values(verdictCounts).reduce((a, b) => a + b, 0);
    if (weight <= 0) continue;
    totalWeight += weight;
    totalWeighted += avgConfidence * weight;
  }
  return totalWeight > 0 ? totalWeighted / totalWeight : null;
}

/** Backend only returns buckets that actually have data (dashboard/analytics.py's
 * `timeseries`, GROUP BY with no calendar spine). Zero-filling every
 * expected bucket in [since, now] means an empty day/week renders as a
 * visible zero-height bar, not a gap indistinguishable from "we don't
 * know" -- AnalyticsPage.jsx picks a stacked BAR chart, not a line, for
 * the same reason: a line would visually imply a continuous trend
 * between two bucket centers that a sparse, count-bucketed series does
 * not actually have.
 *
 * `bucket`/`sinceIso` must be the RESPONSE's own `timeseries.bucket`/
 * `timeseries.since`, not a caller's separate request-state selector:
 * using stale request state here would briefly zero-fill the PREVIOUS
 * response's data onto the NEWLY selected grid shape for one render,
 * between flipping a bucket/window selector and the new response
 * actually arriving.
 *
 * Keys the grid and every real point by PARSED MILLISECOND TIMESTAMP
 * (`Date.parse`), never by comparing the raw period strings: confirmed
 * empirically (this project's own session, both sides run for real) that
 * dashboard/analytics.py's own
 * `period_naive_utc.replace(tzinfo=timezone.utc).isoformat()` and a
 * client-built `new Date(...).toISOString()` render the exact same UTC
 * instant as two DIFFERENT strings --
 * `datetime(2026,10,30,tzinfo=timezone.utc).isoformat()` ->
 * "2026-10-30T00:00:00+00:00" (Python's own "+00:00" suffix) vs.
 * `new Date(Date.UTC(2026,9,30)).toISOString()` ->
 * "2026-10-30T00:00:00.000Z" ("Z" suffix, fixed 3-digit milliseconds). An
 * earlier version of this function compared the raw strings directly and
 * so never matched a single real backend point -- every bucket silently
 * came out zero, with the real data appended as extra, duplicate-looking
 * bars alongside its own zero. */
export function zeroFillPoints(points, bucket, sinceIso) {
  const stepMs = (bucket === "week" ? 7 : 1) * 86400000;
  const now = Date.now();
  const byTime = new Map(points.map((p) => [Date.parse(p.period), p]));

  const start = new Date(Date.parse(sinceIso));
  let cursor = Date.UTC(start.getUTCFullYear(), start.getUTCMonth(), start.getUTCDate());
  if (bucket === "week") {
    // Postgres date_trunc('week', ...) truncates to that ISO week's own
    // Monday -- rewind the starting cursor to match, so generated grid
    // buckets land on the exact same boundaries the backend emits.
    const isoDow = (new Date(cursor).getUTCDay() + 6) % 7; // Mon=0 .. Sun=6
    cursor -= isoDow * 86400000;
  }

  const filled = [];
  const seenTimes = new Set();
  while (cursor <= now) {
    seenTimes.add(cursor);
    const existing = byTime.get(cursor);
    filled.push(
      existing || {
        period: new Date(cursor).toISOString(),
        pass: 0,
        block: 0,
        inconclusive: 0,
        total: 0,
      },
    );
    cursor += stepMs;
  }
  // Belt-and-suspenders: a real backend point whose timestamp didn't
  // land exactly on this generated grid (should not normally happen,
  // but silently dropping real data on a mismatch would be worse than
  // one extra, slightly-out-of-grid bar) is still included, not
  // discarded.
  for (const p of points) {
    if (!seenTimes.has(Date.parse(p.period))) filled.push(p);
  }
  return filled.sort((a, b) => Date.parse(a.period) - Date.parse(b.period));
}

export function formatPeriodLabel(iso, bucket) {
  const d = new Date(iso);
  // Explicit timeZone: "UTC" -- dashboard/analytics.py buckets on
  // `finished_at AT TIME ZONE 'UTC'` deliberately so day/week boundaries
  // are server/session-independent; formatting in the viewer's own local
  // zone here would shift which calendar day a bucket appears to fall on
  // for anyone west of UTC.
  const formatted = d.toLocaleDateString(undefined, { timeZone: "UTC", month: "short", day: "numeric" });
  return bucket === "week" ? `wk of ${formatted}` : formatted;
}

/** GET /analytics/timeseries carries no per-vuln-class breakdown at all
 * (dashboard/analytics.py's own `timeseries` query groups by gate_verdict
 * only) -- AnalyticsPage.jsx's second chart is instead built from GET
 * /analytics/summary's `avg_confidence_by_vuln_class` and
 * `vuln_class_verdict_distribution`, which this task's own brief did not
 * anticipate when it named /analytics/timeseries as the source for both
 * charts. Both series computed here are FINDING-level verdicts
 * (confirmed_exploitable/not_exploitable/inconclusive from
 * api/evidence_report.schema.json's Finding.verdict), not the scan-level
 * gate_verdict zeroFillPoints/timeseries deal with -- a different
 * vocabulary; the caller is responsible for not presenting the two as
 * directly comparable. */
export function buildVulnClassRows(summary) {
  if (!summary) return [];
  const classes = new Set([
    ...Object.keys(summary.avg_confidence_by_vuln_class || {}),
    ...Object.keys(summary.vuln_class_verdict_distribution || {}),
  ]);
  return Array.from(classes)
    .map((vulnClass) => {
      const verdictCounts = summary.vuln_class_verdict_distribution?.[vulnClass] || {};
      const totalFindings = Object.values(verdictCounts).reduce((a, b) => a + b, 0);
      const confirmedExploitable = verdictCounts.confirmed_exploitable || 0;
      return {
        vuln_class: vulnClass,
        avg_confidence: summary.avg_confidence_by_vuln_class?.[vulnClass] ?? null,
        confirmed_exploitable_rate: totalFindings > 0 ? confirmedExploitable / totalFindings : null,
        total_findings: totalFindings,
      };
    })
    .sort((a, b) => a.vuln_class.localeCompare(b.vuln_class));
}
