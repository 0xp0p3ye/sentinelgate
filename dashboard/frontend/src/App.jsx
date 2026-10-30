import React, { useState } from "react";
import "./App.css";
import ScanList from "./components/ScanList.jsx";
import ScanDetail from "./components/ScanDetail.jsx";
import PendingReviews from "./components/PendingReviews.jsx";

/**
 * SentinelGate dashboard: three views (scan list, evidence-report detail,
 * pending reviews). No scan configuration here at all -- target selection,
 * budgets, and LLM routing stay entirely CI-workflow-file driven
 * (docs/api-contract.md Sec3a). Kept deliberately simple: local state for
 * tab/selection, no router library, no global state manager -- a working,
 * unstyled-but-correct UI beats a half-finished polished one.
 */
export default function App() {
  const [view, setView] = useState("scans"); // "scans" | "pending"
  const [selectedScanId, setSelectedScanId] = useState(null);

  return (
    <div>
      <h1>SentinelGate Dashboard</h1>
      <p>
        Reporting system of record for evidence reports, plus one narrow write path for
        human_review decisions. Scan configuration (targets/budgets/LLM routing) is not
        controlled here -- see the CI workflow file for that.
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
      </nav>
      <hr />
      {view === "scans" &&
        (selectedScanId ? (
          <ScanDetail scanId={selectedScanId} onBack={() => setSelectedScanId(null)} />
        ) : (
          <ScanList onSelectScan={setSelectedScanId} />
        ))}
      {view === "pending" && <PendingReviews />}
    </div>
  );
}
