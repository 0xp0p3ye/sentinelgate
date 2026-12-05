"use client";

import * as React from "react";

import { Loader2, ShieldCheck } from "lucide-react";

import { Button } from "@/components/ui/button";
import type { EvidenceReport, Finding, GateVerdict } from "@/lib/api";

import { FindingCard } from "./finding-card";

// Reveals findings one at a time, but ONLY while a scan is live (actively
// running). A completed scan is history: it renders the full list at once, with
// a verdict summary -- no "running agents" animation, because replaying a live
// run on an already-finished scan is a lie the moment anyone refreshes.
// This is a presentation layer only -- the data is already loaded; nothing here
// re-fetches or changes a verdict. Reduced-motion users get the full list too.
const TOTAL_REVEAL_MS = 22_000;
const MIN_STEP_MS = 1_100;
const MAX_STEP_MS = 1_900;

function prefersInstant(): boolean {
  if (typeof window === "undefined") return true; // SSR: render the full list
  try {
    return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  } catch {
    return false;
  }
}

const VERDICT_LABELS: Record<GateVerdict, string> = {
  block: "BLOCK",
  pass: "PASS",
  inconclusive: "INCONCLUSIVE",
};

export function ProgressiveFindings({
  findings,
  verdict,
  scanId,
  live = false,
}: {
  findings: EvidenceReport["findings"];
  verdict: GateVerdict | null;
  scanId: string;
  // true only while the scan is actually running; a completed scan is static.
  live?: boolean;
}) {
  const list: Finding[] = React.useMemo(() => findings || [], [findings]);
  const total = list.length;

  const animate = live && !prefersInstant();
  const [revealed, setRevealed] = React.useState(() => (animate ? 0 : total));

  React.useEffect(() => {
    if (!animate) return;
    if (revealed >= total) return;
    const step = Math.min(MAX_STEP_MS, Math.max(MIN_STEP_MS, Math.round(TOTAL_REVEAL_MS / Math.max(total, 1))));
    const timer = window.setInterval(() => {
      setRevealed((n) => {
        if (n + 1 >= total) window.clearInterval(timer);
        return n + 1;
      });
    }, step);
    return () => window.clearInterval(timer);
    // Intentionally only (re)start when the scan changes, not on every tick.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [scanId, total, animate]);

  const done = revealed >= total;
  const confirmed = list.slice(0, revealed).filter((f) => f.verdict === "confirmed_exploitable").length;

  return (
    <div className="space-y-3">
      {!done && total > 0 && (
        <div className="bg-muted/40 flex items-center justify-between rounded-md border px-3 py-2 text-sm">
          <span className="flex items-center gap-2">
            <Loader2 className="size-4 animate-spin" />
            Running exploit agents&hellip; <span className="font-medium">{confirmed}</span> confirmed (
            {revealed}/{total})
          </span>
          <Button variant="ghost" size="sm" onClick={() => setRevealed(total)}>
            Skip
          </Button>
        </div>
      )}

      {list.slice(0, revealed).map((finding, i) => (
        <div
          key={finding.id}
          className={i === revealed - 1 && !done ? "animate-in fade-in-0 slide-in-from-bottom-2 duration-500" : ""}
        >
          <FindingCard finding={finding} />
        </div>
      ))}

      {done && total > 0 && (
        <div
          className={
            "animate-in fade-in-0 flex items-center gap-2 rounded-md border px-3 py-2 text-sm font-medium " +
            (verdict === "block" ? "text-destructive border-destructive/40" : "")
          }
        >
          <ShieldCheck className="size-4" />
          Scan complete &mdash; gate verdict: {(verdict && VERDICT_LABELS[verdict]) || "COMPLETE"} ({confirmed}/{total} confirmed
          exploitable)
        </div>
      )}
    </div>
  );
}
