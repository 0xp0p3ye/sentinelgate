"use client";

import * as React from "react";

import Link from "next/link";

import { ArrowLeft, Box, Loader2, ShieldAlert } from "lucide-react";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Separator } from "@/components/ui/separator";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { ApiError, getScan, type ScanDetailResponse } from "@/lib/api";

import { GateVerdictBadge } from "../../_components/verdict-badge";
import { AgentTrace } from "./agent-trace";
import { ProgressiveFindings } from "./progressive-findings";

/** Evidence report detail view -- status, sandbox isolation, budget usage,
 * and every finding with its telemetry evidence -- ported from the
 * existing dashboard/frontend/src/components/ScanDetail.jsx. */
export function ScanDetailView({ scanId }: { scanId: string }) {
  const [detail, setDetail] = React.useState<ScanDetailResponse | null>(null);
  const [error, setError] = React.useState<string | null>(null);
  const [loading, setLoading] = React.useState(true);
  // True once any poll has seen this scan running. Drives the one-time finding
  // reveal: it plays on the running -> completed transition the viewer actually
  // watched, and a later refresh (sawRunning resets to false) renders statically.
  const sawRunningRef = React.useRef(false);
  const [sawRunning, setSawRunning] = React.useState(false);

  React.useEffect(() => {
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;

    const tick = () => {
      getScan(scanId)
        .then((data) => {
          if (cancelled) return;
          setDetail(data);
          setError(null);
          if (data.scan.status === "running" && !sawRunningRef.current) {
            sawRunningRef.current = true;
            setSawRunning(true);
          }
          // Poll only while the scan is still running; stop at a terminal status.
          if (data.scan.status === "running") {
            timer = setTimeout(tick, 2000);
          }
        })
        .catch((err) => !cancelled && setError(err instanceof ApiError ? err.message : String(err)))
        .finally(() => !cancelled && setLoading(false));
    };

    setLoading(true);
    tick();
    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
    };
  }, [scanId]);

  return (
    <div className="space-y-4">
      <div className="flex items-center gap-2">
        <Button variant="outline" size="sm" asChild>
          <Link href="/dashboard/scans">
            <ArrowLeft />
            Back to scan list
          </Link>
        </Button>
        <code className="text-muted-foreground text-xs">{scanId}</code>
      </div>

      {error && (
        <Alert variant="destructive">
          <ShieldAlert />
          <AlertTitle>Failed to load scan</AlertTitle>
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}
      {loading && !detail && <p className="text-muted-foreground text-sm">Loading...</p>}

      {detail && (
        <>
          <Card>
            <CardHeader>
              <CardTitle>Status</CardTitle>
            </CardHeader>
            <CardContent className="grid gap-2 text-sm sm:grid-cols-2">
              <div>
                <span className="text-muted-foreground">Target: </span>
                {detail.scan.target_name || detail.scan.target_ref}
              </div>
              <div>
                <span className="text-muted-foreground">Build: </span>
                <code className="text-xs">{detail.scan.commit_sha || detail.scan.image_digest}</code>
              </div>
              <div>
                <span className="text-muted-foreground">Status: </span>
                {detail.scan.status}
              </div>
              <div className="flex items-center gap-2">
                <span className="text-muted-foreground">Gate verdict: </span>
                <GateVerdictBadge verdict={detail.scan.gate_verdict} reason={detail.scan.inconclusive_reason} />
              </div>
              <div>
                <span className="text-muted-foreground">LLM: </span>
                {detail.scan.llm_provider} / {detail.scan.llm_model}
              </div>
            </CardContent>
          </Card>

          <Tabs defaultValue="findings">
            <TabsList>
              <TabsTrigger value="findings">Findings</TabsTrigger>
              <TabsTrigger value="trace">Agent trace</TabsTrigger>
            </TabsList>
            <TabsContent value="findings" className="space-y-4">
              {!detail.report && detail.scan.status === "running" && (
                <Alert>
                  <Loader2 className="size-4 animate-spin" />
                  <AlertTitle>Running exploit agents on {detail.scan.target_name || "the target"}&hellip;</AlertTitle>
                  <AlertDescription>
                    The scan is live. Findings appear here the moment the pipeline confirms them.
                  </AlertDescription>
                </Alert>
              )}

              {!detail.report && detail.scan.status !== "running" && (
                <Alert>
                  <AlertTitle>No evidence report stored yet for this scan</AlertTitle>
                  <AlertDescription>
                    Still queued, or the orchestrator&apos;s dashboard POST has not arrived.
                  </AlertDescription>
                </Alert>
              )}

              {detail.report && !detail.is_latest_reported && (
                <Alert variant="destructive">
                  <ShieldAlert />
                  <AlertTitle>A newer scan of this build has since reported ({detail.latest_scan_id})</AlertTitle>
                  <AlertDescription>
                    This is this scan&apos;s own, unmerged report -- any recorded human_review decision is bound to the
                    newer scan&apos;s report, not shown here, to avoid attributing a decision to the wrong finding (a
                    finding id is only unique within one scan).
                  </AlertDescription>
                </Alert>
              )}

              {detail.report && (
                <>
                  <Card>
                    <CardHeader>
                      <CardTitle className="flex items-center gap-2">
                        <Box className="size-4" />
                        Sandbox isolation &amp; budget
                      </CardTitle>
                    </CardHeader>
                    <CardContent className="space-y-3 text-sm">
                      <p>
                        <span className="font-medium">{detail.report.sandbox_isolation?.level}</span> (
                        {detail.report.sandbox_isolation?.mechanism})
                      </p>
                      <Alert>
                        <AlertDescription>
                          {detail.report.sandbox_isolation?.level === "none" ? (
                            <>
                              No isolation claim at all -- this target was an external HTTP oracle (e.g. a hosted
                              PortSwigger lab), not a container SentinelGate controls.
                            </>
                          ) : (
                            <>
                              Container-level only, exactly as Docker itself provides it -- no gVisor/Firecracker/eBPF
                              in this prototype. Do not read this as a stronger (kernel/VM-level) guarantee.
                            </>
                          )}
                        </AlertDescription>
                      </Alert>
                      <Separator />
                      <p className="text-muted-foreground">
                        Budget used: {detail.report.budget_usage?.steps_used} steps,{" "}
                        {detail.report.budget_usage?.tokens_used} tokens,{" "}
                        {detail.report.budget_usage?.wall_clock_seconds_used}s, $
                        {detail.report.budget_usage?.spend_usd_used}
                      </p>
                    </CardContent>
                  </Card>

                  <div>
                    <h3 className="mb-2 text-lg font-semibold tracking-tight">Findings</h3>
                    <ProgressiveFindings
                      findings={detail.report.findings || []}
                      verdict={detail.scan.gate_verdict}
                      scanId={scanId}
                      live={sawRunning}
                    />
                  </div>
                </>
              )}
            </TabsContent>
            <TabsContent value="trace">
              <AgentTrace scanId={scanId} />
            </TabsContent>
          </Tabs>
        </>
      )}
    </div>
  );
}
