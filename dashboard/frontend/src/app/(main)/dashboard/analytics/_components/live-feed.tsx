import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import type { LiveStreamEvent, LiveStreamStatus } from "@/hooks/use-analytics-stream";

const LIVE_STATUS_LABELS: Record<LiveStreamStatus, string> = {
  connecting: "Connecting...",
  open: "Live",
  reconnecting: "Reconnecting...",
  closed: "Disconnected",
};

const LIVE_STATUS_VARIANT: Record<LiveStreamStatus, "outline" | "destructive" | "secondary"> = {
  connecting: "secondary",
  open: "outline",
  reconnecting: "secondary",
  closed: "destructive",
};

function describeEvent(event: LiveStreamEvent): string {
  switch (event.type) {
    case "snapshot": {
      const recentScans = event.recent_scans as unknown[] | undefined;
      return `Connected -- showing ${recentScans?.length ?? 0} recent scan(s) as of this connection`;
    }
    case "scan_queued": {
      const build = ((event.commit_sha as string) || (event.image_digest as string) || "(unknown build)").slice(0, 16);
      return `Scan queued: ${build} -- status ${event.status}`;
    }
    case "report_updated": {
      const build = ((event.commit_sha as string) || (event.image_digest as string) || "(unknown build)").slice(0, 16);
      return `Report updated: ${build} -- gate_verdict: ${event.gate_verdict ?? "(pending)"}`;
    }
    case "review_recorded":
      return `Human review recorded: finding ${event.finding_id} -- ${event.decision}`;
    default:
      return JSON.stringify(event);
  }
}

/** Server-Sent Events feed from GET /analytics/stream -- this is the single
 * most important "live interactive" piece of the whole dashboard. Ported
 * from the existing dashboard/frontend/src/components/AnalyticsPage.jsx's
 * `LiveFeed`. The summary cards and charts on this page automatically
 * refresh a short moment after each new scan/report/review event below
 * arrives (see analytics-dashboard.tsx's debounced refetch), so this feed
 * is not just a log -- it drives the rest of this page updating without a
 * manual reload. */
export function LiveFeed({ status, events }: { status: LiveStreamStatus; events: LiveStreamEvent[] }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          Live feed
          <Badge variant={LIVE_STATUS_VARIANT[status]}>{LIVE_STATUS_LABELS[status]}</Badge>
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-2">
        <p className="text-muted-foreground text-sm">
          Server-Sent Events from <code>GET /analytics/stream</code>. dashboard/api.py builds this with a documented
          polling-and-diff pump (checking for new/changed rows roughly every 2s server-side), not Postgres
          LISTEN/NOTIFY.
        </p>
        {status === "closed" && (
          <p className="text-destructive text-sm">
            This stream will not reconnect on its own. Check that the dashboard backend (NEXT_PUBLIC_API_BASE) is
            reachable and that this origin is listed in its DASHBOARD_CORS_ORIGINS, then reload this page.
          </p>
        )}
        {events.length === 0 ? (
          <p className="text-muted-foreground text-sm">Waiting for the first event...</p>
        ) : (
          <ul className="max-h-80 space-y-1 overflow-y-auto text-sm">
            {events.map((event) => (
              <li key={event._key} className="border-b py-1 last:border-b-0">
                <code className="text-muted-foreground text-xs">
                  {new Date((event.at as string) || (event.connected_at as string)).toLocaleTimeString()}
                </code>{" "}
                &mdash; {describeEvent(event)}
              </li>
            ))}
          </ul>
        )}
      </CardContent>
    </Card>
  );
}
