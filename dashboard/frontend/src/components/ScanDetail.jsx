import React, { useEffect, useState } from "react";
import { getScan } from "../api.js";
import AgentTrace from "./AgentTrace.jsx";

/** For the scan's own gate_verdict (pass/block/inconclusive) -- this IS the
 * fully-derived, authoritative outcome (docs/api-contract.md Sec3), so
 * green/red/amber is accurate here. */
function gateVerdictClass(verdict) {
  if (verdict === "block") return "verdict-block";
  if (verdict === "pass") return "verdict-pass";
  if (verdict === "inconclusive") return "verdict-inconclusive";
  return "";
}

/** For a single Finding.verdict -- deliberately NOT the same mapping as
 * gateVerdictClass. "not_exploitable" alone does not mean "safe": whether
 * it actually contributes a PASS (R4) or stays held INCONCLUSIVE (R5/R6/R7/
 * R8 -- guardrails/POLICY.md Sec6.1) depends on confidence, coverage, and
 * agent_type together, which this dashboard deliberately does not
 * re-derive (see the "no recheck endpoint" scope boundary in this task's
 * own write-up). Painting it green here would misrepresent an R5/R6 held
 * finding as a clean pass. Only confirmed_exploitable (always BLOCK,
 * unconditionally -- R1-R3) is painted with any confidence. */
function findingVerdictClass(verdict) {
  if (verdict === "confirmed_exploitable") return "verdict-block";
  if (verdict === "inconclusive") return "verdict-inconclusive";
  return ""; // not_exploitable: neutral -- see review_status/coverage_ref alongside it instead
}

function Finding({ finding }) {
  return (
    <div className="pending-card">
      <p>
        <strong>{finding.vuln_class}</strong> &mdash;{" "}
        <span className={findingVerdictClass(finding.verdict)}>{finding.verdict}</span>
        {" "}(confidence {finding.confidence}) &mdash; agent_type: {finding.agent_type} &mdash;
        review_status: {finding.review_status}
      </p>
      <p>{finding.summary}</p>
      {finding.affected_endpoint && (
        <p>
          <em>Affected endpoint:</em> <code>{finding.affected_endpoint}</code>
        </p>
      )}
      {finding.coverage_ref && (
        <p>
          <em>Coverage proof (baseline payload set sent):</em> <code>{finding.coverage_ref}</code>
        </p>
      )}
      {finding.telemetry_evidence && finding.telemetry_evidence.length > 0 && (
        <>
          <p>
            <em>Telemetry evidence (verifier-collected, never agent self-report):</em>
          </p>
          <ul>
            {finding.telemetry_evidence.map((ev, i) => (
              <li key={i}>
                [{ev.type}] {ev.timestamp} &mdash; <code>{ev.raw_data_ref}</code>
                {ev.description ? ` -- ${ev.description}` : ""}
              </li>
            ))}
          </ul>
        </>
      )}
      {finding.human_review && (
        <p>
          <em>Human review recorded:</em> {finding.human_review.decision} by{" "}
          {finding.human_review.reviewer_identity} at {finding.human_review.recorded_at}
          {finding.human_review.reason ? ` -- "${finding.human_review.reason}"` : ""}
          <br />
          <small>
            Note: this dashboard has no "recheck" endpoint that re-derives the scan's gate_verdict
            from this decision (guardrails/POLICY.md Sec6.2.3 describes that re-derivation; it is
            not built here). The gate_verdict shown above for this scan is still its original,
            automatic outcome -- recording this decision did not change it.
          </small>
        </p>
      )}
    </div>
  );
}

/** Evidence report detail view -- findings, telemetry evidence references,
 * gate verdict. This task's "evidence report detail view". */
export default function ScanDetail({ scanId, onBack }) {
  const [detail, setDetail] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(true);
  // "findings" | "trace" -- the new "Agent trace" tab (model-thinking visibility, APPENDED BY A
  // LATER TASK) is lazily fetched: AgentTrace only mounts (and only then calls GET
  // /scans/{scan_id}/trace) once a reader actually selects it, same convention App.jsx already
  // uses for its own heavier Analytics view.
  const [tab, setTab] = useState("findings");

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    getScan(scanId)
      .then((data) => !cancelled && (setDetail(data), setError(null)))
      .catch((err) => !cancelled && setError(err.message))
      .finally(() => !cancelled && setLoading(false));
    return () => {
      cancelled = true;
    };
  }, [scanId]);

  return (
    <section>
      <button onClick={onBack}>&larr; Back to scan list</button>
      <h2>Scan detail</h2>
      <p>
        <code>{scanId}</code>
      </p>
      {error && <p className="error">Failed to load scan: {error}</p>}
      {loading && <p>Loading...</p>}
      {detail && (
        <>
          <section>
            <h3>Status</h3>
            <ul>
              <li>Target: {detail.scan.target_name || detail.scan.target_ref}</li>
              <li>Build: {detail.scan.commit_sha || detail.scan.image_digest}</li>
              <li>Status: {detail.scan.status}</li>
              <li>
                Gate verdict:{" "}
                <span className={gateVerdictClass(detail.scan.gate_verdict)}>
                  {detail.scan.gate_verdict || "(pending)"}
                </span>
                {detail.scan.inconclusive_reason ? ` -- ${detail.scan.inconclusive_reason}` : ""}
              </li>
              <li>LLM: {detail.scan.llm_provider} / {detail.scan.llm_model}</li>
            </ul>
          </section>

          {/* "Findings" vs "Agent trace" tab -- the latter (model-thinking visibility,
              APPENDED BY A LATER TASK) is lazily fetched: AgentTrace only mounts, and only
              then calls GET /scans/{scan_id}/trace, once a reader actually selects it. */}
          <nav>
            <button aria-current={tab === "findings"} onClick={() => setTab("findings")}>
              Findings
            </button>
            <button aria-current={tab === "trace"} onClick={() => setTab("trace")}>
              Agent trace
            </button>
          </nav>

          {tab === "findings" && (
            <>
              {!detail.report && <p>No evidence report stored yet for this scan (still queued/running, or the orchestrator's dashboard POST has not arrived).</p>}

              {detail.report && !detail.is_latest_reported && (
                <p className="error">
                  A newer scan of this build has since reported ({detail.latest_scan_id}). This is this
                  scan's own, unmerged report -- any recorded human_review decision is bound to the newer
                  scan's report, not shown here, to avoid attributing a decision to the wrong finding (a
                  finding id is only unique within one scan).
                </p>
              )}

              {detail.report && (
                <section>
                  <h3>Evidence report</h3>
                  <p>
                    Sandbox isolation: <strong>{detail.report.sandbox_isolation?.level}</strong> (
                    {detail.report.sandbox_isolation?.mechanism}).{" "}
                    {detail.report.sandbox_isolation?.level === "none" ? (
                      <>
                        No isolation claim at all -- this target was an external HTTP oracle (e.g. a
                        hosted PortSwigger lab), not a container SentinelGate controls.
                      </>
                    ) : (
                      <>
                        Container-level only, exactly as Docker itself provides it -- no
                        gVisor/Firecracker/eBPF in this prototype. Do not read this as a stronger
                        (kernel/VM-level) guarantee.
                      </>
                    )}
                  </p>
                  <p>
                    Budget used: {detail.report.budget_usage?.steps_used} steps,{" "}
                    {detail.report.budget_usage?.tokens_used} tokens,{" "}
                    {detail.report.budget_usage?.wall_clock_seconds_used}s, $
                    {detail.report.budget_usage?.spend_usd_used}
                  </p>
                  <h4>Findings</h4>
                  {(detail.report.findings || []).map((finding) => (
                    <Finding key={finding.id} finding={finding} />
                  ))}
                </section>
              )}
            </>
          )}

          {tab === "trace" && (
            <section>
              <h3>Agent trace</h3>
              <p className="hint">
                Per-agent LLM tool-calling transcript -- what the model actually saw and did
                during this scan's adaptive phase, not just the final self-report shown here.
                guardrails/POLICY.md Sec0: this view is informational/debugging only, same as
                each agent's own self-report inside it -- it is never the authoritative verdict
                (the Findings tab is).
              </p>
              <AgentTrace scanId={scanId} />
            </section>
          )}
        </>
      )}
    </section>
  );
}
