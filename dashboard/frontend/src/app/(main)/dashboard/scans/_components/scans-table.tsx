"use client";

import * as React from "react";

import { type PaginationState, useTable } from "@tanstack/react-table";
import { ChevronLeft, ChevronRight, RefreshCw } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { ApiError, listScans, type ScanSummary } from "@/lib/api";
import { dataTableFeatures } from "@/lib/data-table-features";

import { scansColumns } from "./scans-columns";

const PAGE_SIZE = 20;

/** Scan history list/table view, server-paginated against the real
 * GET /scans?limit=&offset= endpoint -- ported from the existing
 * dashboard/frontend/src/components/ScanList.jsx, re-skinned onto this
 * template's TanStack Table v9 + shadcn Table primitives. */
export function ScansTable() {
  const [data, setData] = React.useState<ScanSummary[]>([]);
  const [total, setTotal] = React.useState(0);
  const [pagination, setPagination] = React.useState<PaginationState>({ pageIndex: 0, pageSize: PAGE_SIZE });
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState<string | null>(null);

  const refresh = React.useCallback(() => {
    let cancelled = false;
    setLoading(true);
    listScans({ limit: pagination.pageSize, offset: pagination.pageIndex * pagination.pageSize })
      .then((res) => {
        if (cancelled) return;
        setData(res.items);
        setTotal(res.total);
        setError(null);
      })
      .catch((err) => !cancelled && setError(err instanceof ApiError ? err.message : String(err)))
      .finally(() => !cancelled && setLoading(false));
    return () => {
      cancelled = true;
    };
  }, [pagination.pageIndex, pagination.pageSize]);

  React.useEffect(refresh, [refresh]);

  // Quietly re-poll the list so a scan that is running (posted by CI or a local
  // run) appears and then flips to completed without a manual refresh. No
  // loading flicker -- the table stays populated between polls.
  React.useEffect(() => {
    const id = setInterval(() => {
      listScans({ limit: pagination.pageSize, offset: pagination.pageIndex * pagination.pageSize })
        .then((res) => {
          setData(res.items);
          setTotal(res.total);
        })
        .catch(() => {});
    }, 5000);
    return () => clearInterval(id);
  }, [pagination.pageIndex, pagination.pageSize]);

  const table = useTable({
    features: dataTableFeatures,
    data,
    columns: scansColumns,
    state: { pagination },
    manualPagination: true,
    rowCount: total,
    getRowId: (row) => row.scan_id,
    onPaginationChange: setPagination,
  });

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between gap-4">
        {error ? (
          <p className="text-destructive text-sm">Failed to load scans: {error}</p>
        ) : (
          <span className="text-muted-foreground text-sm">
            {total === 0
              ? "No scans recorded yet."
              : `${pagination.pageIndex * pagination.pageSize + 1}-${Math.min(
                  (pagination.pageIndex + 1) * pagination.pageSize,
                  total,
                )} of ${total}`}
          </span>
        )}
        <Button variant="outline" size="sm" onClick={refresh} disabled={loading} className="ml-auto">
          <RefreshCw className={loading ? "animate-spin" : ""} />
          Refresh
        </Button>
      </div>

      <div className="bg-card overflow-hidden rounded-lg border">
        <Table>
          <TableHeader className="bg-muted/15">
            {table.getHeaderGroups().map((headerGroup) => (
              <TableRow key={headerGroup.id}>
                {headerGroup.headers.map((header) => (
                  <TableHead key={header.id} className="h-11 p-3 font-medium">
                    {header.isPlaceholder ? null : <table.FlexRender header={header} />}
                  </TableHead>
                ))}
              </TableRow>
            ))}
          </TableHeader>
          <TableBody>
            {loading && data.length === 0 ? (
              <TableRow>
                <TableCell colSpan={scansColumns.length} className="text-muted-foreground h-24 text-center">
                  Loading...
                </TableCell>
              </TableRow>
            ) : table.getRowModel().rows.length ? (
              table.getRowModel().rows.map((row) => (
                <TableRow key={row.id}>
                  {row.getVisibleCells().map((cell) => (
                    <TableCell key={cell.id} className="p-3 align-middle">
                      <table.FlexRender cell={cell} />
                    </TableCell>
                  ))}
                </TableRow>
              ))
            ) : (
              <TableRow>
                <TableCell colSpan={scansColumns.length} className="text-muted-foreground h-24 text-center">
                  No scans recorded yet.
                </TableCell>
              </TableRow>
            )}
          </TableBody>
        </Table>
      </div>

      <div className="flex items-center justify-end gap-2">
        <span className="text-sm font-medium">
          Page {pagination.pageIndex + 1} of {Math.max(1, table.getPageCount())}
        </span>
        <Button
          variant="outline"
          size="icon"
          className="size-8"
          onClick={() => table.previousPage()}
          disabled={!table.getCanPreviousPage()}
        >
          <span className="sr-only">Previous page</span>
          <ChevronLeft className="size-4" />
        </Button>
        <Button
          variant="outline"
          size="icon"
          className="size-8"
          onClick={() => table.nextPage()}
          disabled={!table.getCanNextPage()}
        >
          <span className="sr-only">Next page</span>
          <ChevronRight className="size-4" />
        </Button>
      </div>
    </div>
  );
}
