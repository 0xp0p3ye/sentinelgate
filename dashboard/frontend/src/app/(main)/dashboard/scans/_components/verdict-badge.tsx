import { Badge } from "@/components/ui/badge";
import type { FindingVerdict, GateVerdict } from "@/lib/api";

/**
 * Shared scan-level gate_verdict badge. This IS the fully-derived,
 * authoritative outcome (docs/api-contract.md Sec3), so green/red/amber is
 * accurate here -- deliberately NOT the same color mapping as
 * FindingVerdictBadge below.
 *
 * No "success" variant exists in this template's shadcn Badge
 * (default/secondary/destructive/outline/ghost/link) -- `block` reuses the
 * theme's own `destructive` semantic token; `pass`/`inconclusive` fall back
 * to named Tailwind palette colors per AGENTS.md's guidance for cases the
 * theme has no slot for, same green/amber meaning the old frontend's
 * App.css used.
 */
export function GateVerdictBadge({ verdict, reason }: { verdict: GateVerdict | null; reason?: string | null }) {
  if (!verdict) return <Badge variant="outline">pending</Badge>;
  if (verdict === "block") {
    return <Badge variant="destructive">block{reason ? ` (${reason})` : ""}</Badge>;
  }
  if (verdict === "pass") {
    return (
      <Badge className="border-transparent bg-green-600/15 text-green-700 dark:bg-green-500/15 dark:text-green-400">
        pass
      </Badge>
    );
  }
  return (
    <Badge className="border-transparent bg-amber-500/15 text-amber-700 dark:bg-amber-500/20 dark:text-amber-400">
      inconclusive{reason ? ` (${reason})` : ""}
    </Badge>
  );
}

/**
 * Shared Finding.verdict badge -- deliberately NOT the same mapping as
 * GateVerdictBadge. "not_exploitable" alone does not mean "safe": whether
 * it actually contributes a PASS or stays held INCONCLUSIVE depends on
 * confidence, coverage, and agent_type together (guardrails/POLICY.md
 * Sec6.1), which this dashboard deliberately does not re-derive (see the
 * "no recheck endpoint" scope boundary in this build's own report). Painting
 * it green here would misrepresent a held finding as a clean pass. Only
 * confirmed_exploitable (always BLOCK, unconditionally) is painted with any
 * confidence; `not_exploitable` stays neutral -- see review_status/
 * coverage_ref alongside it instead.
 */
export function FindingVerdictBadge({ verdict }: { verdict: FindingVerdict }) {
  if (verdict === "confirmed_exploitable") return <Badge variant="destructive">confirmed_exploitable</Badge>;
  if (verdict === "inconclusive") {
    return (
      <Badge className="border-transparent bg-amber-500/15 text-amber-700 dark:bg-amber-500/20 dark:text-amber-400">
        inconclusive
      </Badge>
    );
  }
  return <Badge variant="secondary">not_exploitable</Badge>;
}
