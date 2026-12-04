"use client";

import Link from "next/link";

import type { ColumnDef } from "@tanstack/react-table";
import { Eye } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import type { ScanSummary } from "@/lib/api";
import type { DataTableFeatures } from "@/lib/data-table-features";
import { vulnClassShort } from "@/lib/vuln-class";

import { GateVerdictBadge } from "./verdict-badge";

export const scansColumns: ColumnDef<DataTableFeatures, ScanSummary>[] = [
  {
    accessorKey: "scan_id",
    header: "Scan ID",
    cell: ({ row }) => <code className="text-xs">{row.original.scan_id.slice(0, 8)}</code>,
  },
  {
    id: "build",
    header: "Build",
    cell: ({ row }) => {
      const build = row.original.commit_sha || row.original.image_digest;
      return build ? (
        <code className="text-xs">{build.slice(0, 12)}</code>
      ) : (
        <span className="text-muted-foreground">(none)</span>
      );
    },
  },
  {
    id: "target",
    header: "Target",
    cell: ({ row }) => (
      <span className="block max-w-56 truncate" title={row.original.target_name ?? row.original.target_ref}>
        {row.original.target_name || row.original.target_ref}
      </span>
    ),
  },
  {
    id: "vuln_classes",
    header: "Vuln classes",
    cell: ({ row }) => (
      <div className="flex max-w-64 flex-wrap gap-1">
        {(row.original.vuln_classes_requested || []).map((vc) => (
          <Badge variant="outline" key={vc} className="text-muted-foreground" title={vc}>
            {vulnClassShort(vc)}
          </Badge>
        ))}
      </div>
    ),
  },
  {
    accessorKey: "status",
    header: "Status",
  },
  {
    id: "gate_verdict",
    header: "Gate verdict",
    cell: ({ row }) => (
      <GateVerdictBadge verdict={row.original.gate_verdict} reason={row.original.inconclusive_reason} />
    ),
  },
  {
    id: "created_at",
    header: "Created",
    cell: ({ row }) => (
      <span className="text-muted-foreground text-xs">
        {row.original.created_at ? new Date(row.original.created_at).toLocaleString() : ""}
      </span>
    ),
  },
  {
    id: "actions",
    header: "",
    cell: ({ row }) => (
      <Button variant="ghost" size="sm" asChild>
        <Link href={`/dashboard/scans/${row.original.scan_id}`}>
          <Eye />
          View
        </Link>
      </Button>
    ),
  },
];
