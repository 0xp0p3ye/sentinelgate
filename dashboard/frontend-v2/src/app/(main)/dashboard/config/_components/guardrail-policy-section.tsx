"use client";

import * as React from "react";

import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { ApiError, type GuardrailConfig, getGuardrailConfig } from "@/lib/api";

import { ConfigValue } from "./config-value";

const CONFIG_SECTION_LABELS: Record<string, string> = {
  version: "Version",
  mode: "Mode",
  budgets: "Budgets",
  fail_safe: "Fail-safe",
  target_allowlist: "Target allowlist",
  llm_routing: "LLM routing",
  hitl: "Human-in-the-loop (HITL)",
  prompt_injection_defense: "Prompt-injection defense",
};

/** Read-only view of the currently-loaded guardrail-policy config
 * (GET /config, admin-gated) -- ported from the existing
 * dashboard/frontend/src/components/ConfigPage.jsx's `GuardrailPolicySection`.
 * This dashboard can only DISPLAY these values; there is deliberately no
 * edit control on this page for any of them -- target selection, budgets,
 * and LLM routing stay entirely CI-workflow/policy-file driven. */
export function GuardrailPolicySection({ onUnauthorized }: { onUnauthorized: (message: string) => void }) {
  const [config, setConfig] = React.useState<GuardrailConfig | null>(null);
  const [error, setError] = React.useState<string | null>(null);
  const [loading, setLoading] = React.useState(true);

  React.useEffect(() => {
    let cancelled = false;
    setLoading(true);
    getGuardrailConfig()
      .then((data) => {
        if (cancelled) return;
        setConfig(data);
        setError(null);
      })
      .catch((err) => {
        if (cancelled) return;
        if (err instanceof ApiError && err.status === 401) {
          onUnauthorized("Admin token rejected while loading the guardrail policy -- please sign in again.");
          return;
        }
        setError(err instanceof ApiError ? err.message : String(err));
      })
      .finally(() => !cancelled && setLoading(false));
    return () => {
      cancelled = true;
    };
  }, [onUnauthorized]);

  return (
    <Card>
      <CardHeader>
        <CardTitle>Guardrail policy (read-only)</CardTitle>
        <CardDescription>
          Budgets, confidence thresholds, the target allowlist, and HITL settings come from{" "}
          <code>guardrails/default_config.json</code> and the CI workflow file. This dashboard can only{" "}
          <strong>display</strong> them here. To change a value, edit that policy file or the workflow and redeploy.
        </CardDescription>
      </CardHeader>
      <CardContent>
        {loading && <p className="text-muted-foreground text-sm">Loading...</p>}
        {error && <p className="text-destructive text-sm">Failed to load guardrail policy: {error}</p>}
        {config && (
          <div className="grid gap-3 sm:grid-cols-2">
            {Object.entries(config).map(([key, value]) => (
              <div key={key} className="bg-muted/30 rounded-lg border p-3">
                <h4 className="mb-2 text-sm font-semibold">{CONFIG_SECTION_LABELS[key] || key}</h4>
                <ConfigValue value={value} />
              </div>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
