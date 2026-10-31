"use client";

import * as React from "react";

import { Trash2 } from "lucide-react";

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import { TableCell, TableRow } from "@/components/ui/table";
import { ApiError, type VendorRecord } from "@/lib/api";

const PROVIDER_LABELS: Record<string, string> = {
  local: "local (Ollama)",
  openai: "openai (incl. OpenAI-compatible: Groq, NVIDIA NIM, etc.)",
  anthropic: "anthropic",
};

function apiErrorText(err: unknown): string {
  if (err instanceof ApiError) {
    return err.details && err.details.length ? `${err.message} -- ${err.details.join("; ")}` : err.message;
  }
  return String(err);
}

/** One vendor registry row -- enable/disable toggle, a real connectivity
 * test, and delete (behind a confirmation dialog). Ported from the
 * existing dashboard/frontend/src/components/ConfigPage.jsx's `VendorRow`. */
export function VendorRow({
  vendor,
  onToggleEnabled,
  onDelete,
  onTest,
}: {
  vendor: VendorRecord;
  onToggleEnabled: (vendor: VendorRecord) => Promise<void>;
  onDelete: (vendor: VendorRecord) => Promise<void>;
  onTest: (vendorId: string) => Promise<{ ok: boolean; message: string }>;
}) {
  const [toggling, setToggling] = React.useState(false);
  const [deleting, setDeleting] = React.useState(false);
  const [testing, setTesting] = React.useState(false);
  const [testResult, setTestResult] = React.useState<{ ok: boolean; message: string } | null>(null);

  async function handleToggle() {
    setToggling(true);
    try {
      await onToggleEnabled(vendor);
    } finally {
      setToggling(false);
    }
  }

  async function handleDelete() {
    setDeleting(true);
    try {
      await onDelete(vendor);
    } finally {
      setDeleting(false);
    }
  }

  async function handleTest() {
    setTesting(true);
    setTestResult(null);
    try {
      setTestResult(await onTest(vendor.id));
    } catch (err) {
      setTestResult({ ok: false, message: apiErrorText(err) });
    } finally {
      setTesting(false);
    }
  }

  const keySummary =
    vendor.api_key_source === "none"
      ? "(none needed)"
      : vendor.api_key_source === "env_var"
        ? `via env: ${vendor.api_key_env_var}`
        : vendor.masked_api_key
          ? `encrypted -- ${vendor.masked_api_key}`
          : "encrypted (no preview stored)";

  return (
    <TableRow>
      <TableCell className="font-medium">{vendor.vendor_label}</TableCell>
      <TableCell>{PROVIDER_LABELS[vendor.provider_type] || vendor.provider_type}</TableCell>
      <TableCell>{vendor.base_url || <em className="text-muted-foreground">(provider default)</em>}</TableCell>
      <TableCell>{vendor.model_default || <em className="text-muted-foreground">(provider default)</em>}</TableCell>
      <TableCell className="text-xs">{keySummary}</TableCell>
      <TableCell>
        <div className="flex items-center gap-2">
          <Switch checked={!!vendor.enabled} disabled={toggling} onCheckedChange={handleToggle} />
          <span className="text-muted-foreground text-xs">{vendor.enabled ? "Enabled" : "Disabled"}</span>
        </div>
      </TableCell>
      <TableCell>
        <div className="space-y-1">
          <Button variant="outline" size="sm" disabled={testing} onClick={handleTest}>
            {testing ? "Testing..." : "Test connection"}
          </Button>
          {testResult && (
            <p className={testResult.ok ? "text-xs text-green-700 dark:text-green-400" : "text-destructive text-xs"}>
              {testResult.ok ? "OK" : "Failed"}: {testResult.message}
            </p>
          )}
        </div>
      </TableCell>
      <TableCell>
        <AlertDialog>
          <AlertDialogTrigger asChild>
            <Button
              variant="ghost"
              size="icon"
              className="text-destructive size-8"
              aria-label={`Delete vendor ${vendor.vendor_label}`}
            >
              <Trash2 className="size-4" />
            </Button>
          </AlertDialogTrigger>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>Delete vendor &quot;{vendor.vendor_label}&quot;?</AlertDialogTitle>
              <AlertDialogDescription>
                This permanently removes this vendor entry from the registry. This cannot be undone.
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel disabled={deleting}>Cancel</AlertDialogCancel>
              <AlertDialogAction disabled={deleting} onClick={handleDelete}>
                {deleting ? "Deleting..." : "Delete"}
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      </TableCell>
    </TableRow>
  );
}
