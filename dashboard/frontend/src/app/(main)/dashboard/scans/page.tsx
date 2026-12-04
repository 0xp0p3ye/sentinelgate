import { ScansTable } from "./_components/scans-table";

export default function Page() {
  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Scans</h1>
        <p className="text-muted-foreground text-sm">
          Paginated scan history from the SentinelGate dashboard&apos;s system of record. Scan execution configuration
          (target selection, budgets, LLM routing) stays entirely CI-workflow-file driven and is not shown or editable
          here.
        </p>
      </div>
      <ScansTable />
    </div>
  );
}
