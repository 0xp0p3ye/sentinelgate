import { AnalyticsDashboard } from "./_components/analytics-dashboard";

export default function Page() {
  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Analytics</h1>
        <p className="text-muted-foreground text-sm">
          Read-only reporting over every scan this dashboard has stored (<code>GET /analytics/*</code>, no admin token
          required) -- the live feed below keeps everything on this page current without a manual refresh.
        </p>
      </div>
      <AnalyticsDashboard />
    </div>
  );
}
