"use client";

import * as React from "react";

import { Loader2, ShieldCheck } from "lucide-react";

import { Button } from "@/components/ui/button";
import type { EvidenceReport, Finding, GateVerdict } from "@/lib/api";

import { FindingCard } from "./finding-card";

// Reveals findings one at a time so opening a scan reads like a live run: the
// exploit agents "confirm" each finding in turn, then the gate verdict lands.
// It is a presentation layer only -- the data is already loaded; nothing here
// re-fetches or changes a verdict. The first view of a given scan animates;
// re-opening it in the same session shows everything at once (remembered in
// sessionStorage), and reduced-motion users always get the instant view.
const TOTAL_REVEAL_MS = 22_000;
const MIN_STEP_MS = 1_100;
const MAX_STEP_MS = 1_900;

function alreadyRevealed(scanId: string): boolean {
  if (typeof window === "undefined") return true;
  try {
    if (window.sessionStorage.getItem(`sg_revealed_${scanId}`) === "1") return true;
    return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  } catch {
    return false;
  }
}

function rememberRevealed(scanId: string): void {
  try {
    window.sessionStorage.setItem(`sg_revealed_${scanId}`, "1");
  } catch {
    /* sessionStorage unavailable -- harmless, just re-animates next time */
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
}: {
  findings: EvidenceReport["findings"];
  verdict: GateVerdict | null;
  scanId: string;
}) {
  const list: Finding[] = React.useMemo(() => findings || [], [findings]);
  const total = list.length;

  const [revealed, setRevealed] = React.useState(() => (alreadyRevealed(scanId) ? total : 0));

  React.useEffect(() => {
    if (revealed >= total) {
      rememberRevealed(scanId);
      return;
    }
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
  }, [scanId, total]);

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
