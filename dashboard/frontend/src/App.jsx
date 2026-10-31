import React, { Suspense, lazy, useState } from "react";
import "./App.css";
import ScanList from "./components/ScanList.jsx";
import ScanDetail from "./components/ScanDetail.jsx";
import PendingReviews from "./components/PendingReviews.jsx";
import ConfigPage from "./components/ConfigPage.jsx";

// AnalyticsPage pulls in recharts, which alone accounts for most of this
// app's production bundle size (`npm run build`'s own chunk-size warning).
// Lazy-loaded so the Scans/Pending reviews/Config views -- used far more
// often, and with no chart dependency of their own -- stay on the small,
// fast-loading initial bundle; this is the vite-suggested fix for that
// warning (dynamic import()), not just a suppressed warning.
const AnalyticsPage = lazy(() => import("./components/AnalyticsPage.jsx"));

/**
 * SentinelGate dashboard: five views (scan list, evidence-report detail,
 * pending reviews, realtime analytics, and config/vendor-registry).
 * Scan EXECUTION configuration (target selection, budgets, LLM routing)
 * stays entirely CI-workflow-file/guardrails-policy driven
 * (docs/api-contract.md Sec3a) -- the Config view added here can only
 * display that policy, never edit it; what it DOES let an operator edit
 * is the separate LLM vendor/API-key registry (dashboard/vendors.py), a
 * genuinely new, dashboard-managed capability. Kept deliberately simple:
 * local state for tab/selection, no router library, no global state
 * manager -- a working, unstyled-but-correct UI beats a half-finished
 * polished one, same convention the first three views already established.
 */
export default function App() {
  const [view, setView] = useState("scans"); // "scans" | "pending" | "analytics" | "config"
  const [selectedScanId, setSelectedScanId] = useState(null);

  return (
    <div>
      <h1>SentinelGate Dashboard</h1>
      <p>
        Reporting system of record for evidence reports, plus one narrow write path for
        human_review decisions. Scan EXECUTION configuration (targets/budgets/LLM routing) is not
        controlled here -- see the CI workflow file and guardrails policy for that (the Config tab
        below can only display it). The Config tab's own LLM vendor/API-key registry is a separate,
        genuinely dashboard-editable capability -- see that page for the scope boundary on what
        "add more API keys or vendors" means today.
      </p>
      <nav>
        <button
          aria-current={view === "scans"}
          onClick={() => {
            setView("scans");
            setSelectedScanId(null);
          }}
        >
          Scans
        </button>
        <button aria-current={view === "pending"} onClick={() => setView("pending")}>
          Pending reviews
        </button>
        <button aria-current={view === "analytics"} onClick={() => setView("analytics")}>
          Analytics
        </button>
        <button aria-current={view === "config"} onClick={() => setView("config")}>
          Config
        </button>
      </nav>
      <hr />
      {view === "scans" &&
        (selectedScanId ? (
          <ScanDetail scanId={selectedScanId} onBack={() => setSelectedScanId(null)} />
        ) : (
          <ScanList onSelectScan={setSelectedScanId} />
        ))}
      {view === "pending" && <PendingReviews />}
      {view === "analytics" && (
        <Suspense fallback={<p>Loading analytics...</p>}>
          <AnalyticsPage />
        </Suspense>
      )}
      {view === "config" && <ConfigPage />}
    </div>
  );
}
