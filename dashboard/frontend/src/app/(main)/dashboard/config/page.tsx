import { ConfigGate } from "./_components/config-gate";

export default function Page() {
  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Config</h1>
        <p className="text-muted-foreground text-sm">
          Scan execution configuration (target selection, budgets, LLM routing) stays entirely CI-workflow-file driven
          -- this section can only display the guardrail policy, never edit it. What it DOES let an admin edit is the
          separate LLM vendor/API-key registry, gated behind the <code>DASHBOARD_ADMIN_TOKEN</code> bearer token.
        </p>
      </div>
      <ConfigGate />
    </div>
  );
}
