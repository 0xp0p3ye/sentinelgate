"use client";

import * as React from "react";

import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { ApiError, deleteVendor, listVendors, testVendorConnection, updateVendor, type VendorRecord } from "@/lib/api";

import { AddVendorForm } from "./add-vendor-form";
import { VendorRow } from "./vendor-row";

/** Vendors / API keys section -- the LLM vendor/API-key registry
 * (dashboard/vendors.py), full CRUD + a connectivity-test button. Ported
 * from the existing dashboard/frontend/src/components/ConfigPage.jsx's
 * `VendorsSection`. */
export function VendorsSection({ onUnauthorized }: { onUnauthorized: (message: string) => void }) {
  const [vendors, setVendors] = React.useState<VendorRecord[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState<string | null>(null);

  const refresh = React.useCallback(() => {
    setLoading(true);
    listVendors()
      .then((data) => {
        setVendors(data.items);
        setError(null);
      })
      .catch((err) => {
        if (err instanceof ApiError && err.status === 401) {
          onUnauthorized("Admin token rejected while loading vendors -- please sign in again.");
          return;
        }
        setError(err instanceof ApiError ? err.message : String(err));
      })
      .finally(() => setLoading(false));
  }, [onUnauthorized]);

  React.useEffect(refresh, [refresh]);

  async function withUnauthorizedHandling<T>(action: () => Promise<T>, unauthorizedMessage: string): Promise<T> {
    try {
      return await action();
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        onUnauthorized(unauthorizedMessage);
      }
      throw err;
    }
  }

  async function handleToggleEnabled(vendor: VendorRecord) {
    try {
      const updated = await withUnauthorizedHandling(
        () => updateVendor(vendor.id, { enabled: !vendor.enabled }),
        "Admin token rejected while updating a vendor -- please sign in again.",
      );
      setVendors((prev) => prev.map((v) => (v.id === updated.id ? updated : v)));
      setError(null);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : String(err));
    }
  }

  async function handleDelete(vendor: VendorRecord) {
    try {
      await withUnauthorizedHandling(
        () => deleteVendor(vendor.id),
        "Admin token rejected while deleting a vendor -- please sign in again.",
      );
      setVendors((prev) => prev.filter((v) => v.id !== vendor.id));
      setError(null);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : String(err));
    }
  }

  function handleTest(vendorId: string) {
    return withUnauthorizedHandling(
      () => testVendorConnection(vendorId),
      "Admin token rejected while testing a vendor -- please sign in again.",
    );
  }

  function handleCreated(vendor: VendorRecord) {
    setVendors((prev) => [...prev, vendor].sort((a, b) => a.vendor_label.localeCompare(b.vendor_label)));
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>Vendors / API keys</CardTitle>
        <CardDescription>
          Registering a vendor here only writes it into this dashboard&apos;s own registry. Nothing in the scan pipeline
          (the orchestrator or its agents) reads from this table yet -- this is the storage/management half of &quot;add
          more API keys or vendors&quot;, not a live routing switch for an in-progress or future scan.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-6">
        {error && <p className="text-destructive text-sm">{error}</p>}
        {loading ? (
          <p className="text-muted-foreground text-sm">Loading...</p>
        ) : vendors.length === 0 ? (
          <p className="text-muted-foreground text-sm">No vendors registered yet.</p>
        ) : (
          <div className="overflow-hidden rounded-lg border">
            <Table>
              <TableHeader className="bg-muted/15">
                <TableRow>
                  <TableHead>Label</TableHead>
                  <TableHead>Provider</TableHead>
                  <TableHead>Base URL</TableHead>
                  <TableHead>Model</TableHead>
                  <TableHead>Key</TableHead>
                  <TableHead>Enabled</TableHead>
                  <TableHead>Test</TableHead>
                  <TableHead />
                </TableRow>
              </TableHeader>
              <TableBody>
                {vendors.map((vendor) => (
                  <VendorRow
                    key={vendor.id}
                    vendor={vendor}
                    onToggleEnabled={handleToggleEnabled}
                    onDelete={handleDelete}
                    onTest={handleTest}
                  />
                ))}
              </TableBody>
            </Table>
          </div>
        )}
        <div>
          <h4 className="mb-3 text-sm font-semibold">Add vendor</h4>
          <AddVendorForm onCreated={handleCreated} onUnauthorized={onUnauthorized} />
        </div>
      </CardContent>
    </Card>
  );
}
