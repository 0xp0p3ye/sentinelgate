import React, { useEffect, useState } from "react";
import { listScans } from "../api.js";

const PAGE_SIZE = 20;

function verdictClass(verdict) {
  if (verdict === "block") return "verdict-block";
  if (verdict === "pass") return "verdict-pass";
  if (verdict === "inconclusive") return "verdict-inconclusive";
  return "";
}

/** Scan history list/table view -- this task's "scan list/history table". */
export default function ScanList({ onSelectScan }) {
  const [items, setItems] = useState([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    listScans({ limit: PAGE_SIZE, offset })
      .then((data) => {
        if (cancelled) return;
        setItems(data.items);
        setTotal(data.total);
        setError(null);
      })
      .catch((err) => !cancelled && setError(err.message))
      .finally(() => !cancelled && setLoading(false));
    return () => {
      cancelled = true;
    };
  }, [offset]);

  return (
    <section>
      <h2>Scan history</h2>
      {error && <p className="error">Failed to load scans: {error}</p>}
      {loading ? (
        <p>Loading...</p>
      ) : items.length === 0 ? (
        <p>No scans recorded yet.</p>
      ) : (
        <table>
          <thead>
            <tr>
              <th>Scan ID</th>
              <th>Build</th>
              <th>Target</th>
              <th>Vuln classes</th>
              <th>Status</th>
              <th>Gate verdict</th>
              <th>Created</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {items.map((scan) => (
              <tr key={scan.scan_id}>
                <td>
                  <code>{scan.scan_id.slice(0, 8)}</code>
                </td>
                <td>{scan.commit_sha || scan.image_digest || "(none)"}</td>
                <td>{scan.target_name || scan.target_ref}</td>
                <td>{(scan.vuln_classes_requested || []).join(", ")}</td>
                <td>{scan.status}</td>
                <td className={verdictClass(scan.gate_verdict)}>
                  {scan.gate_verdict || "(pending)"}
                  {scan.inconclusive_reason ? ` (${scan.inconclusive_reason})` : ""}
                </td>
                <td>{scan.created_at ? new Date(scan.created_at).toLocaleString() : ""}</td>
                <td>
                  <button onClick={() => onSelectScan(scan.scan_id)}>View</button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <p>
        <button disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}>
          Previous
        </button>{" "}
        <button disabled={offset + PAGE_SIZE >= total} onClick={() => setOffset(offset + PAGE_SIZE)}>
          Next
        </button>{" "}
        <span>
          {total === 0 ? "0" : `${offset + 1}-${Math.min(offset + PAGE_SIZE, total)}`} of {total}
        </span>
      </p>
    </section>
  );
}
