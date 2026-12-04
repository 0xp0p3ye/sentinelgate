"use client";

import * as React from "react";

import { LogOut } from "lucide-react";

import { Alert, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { useAdminSessionStore } from "@/stores/admin-session-store";

import { GuardrailPolicySection } from "./guardrail-policy-section";
import { TokenGate } from "./token-gate";
import { VendorsSection } from "./vendors-section";

/** Config page -- admin-token gate, guardrail-policy (read-only) view, and
 * the vendor/API-key registry. Ported from the existing
 * dashboard/frontend/src/components/ConfigPage.jsx's top-level component,
 * now backed by the shared useAdminSessionStore (src/stores/admin-session-
 * store.ts) instead of local component state, so the sidebar's admin
 * session footer and this page always agree on whether a session is
 * active. */
export function ConfigGate() {
  const { token, hasHydrated, hydrate, setToken, clearToken } = useAdminSessionStore();
  const [authBanner, setAuthBanner] = React.useState<string | null>(null);

  React.useEffect(() => {
    hydrate();
  }, [hydrate]);

  const handleUnauthorized = React.useCallback(
    (message: string) => {
      clearToken();
      setAuthBanner(message);
    },
    [clearToken],
  );

  function handleAuthenticated(nextToken: string) {
    setToken(nextToken);
    setAuthBanner(null);
  }

  function handleSignOut() {
    clearToken();
    setAuthBanner(null);
  }

  if (!hasHydrated) {
    // Neutral placeholder on the very first client render -- the server
    // always renders the token-less default, so this must match it
    // exactly until sessionStorage has actually been read (see
    // admin-session-store.ts's own header comment).
    return <div className="h-32" />;
  }

  if (!token) {
    return <TokenGate onAuthenticated={handleAuthenticated} banner={authBanner} />;
  }

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h2 className="text-lg font-semibold">Configuration</h2>
        <Button variant="outline" size="sm" onClick={handleSignOut}>
          <LogOut />
          Sign out
        </Button>
      </div>
      {authBanner && (
        <Alert variant="destructive">
          <AlertTitle>{authBanner}</AlertTitle>
        </Alert>
      )}
      <GuardrailPolicySection onUnauthorized={handleUnauthorized} />
      <VendorsSection onUnauthorized={handleUnauthorized} />
    </div>
  );
}
