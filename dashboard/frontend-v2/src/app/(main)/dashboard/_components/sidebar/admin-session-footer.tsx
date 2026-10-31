"use client";

import { useEffect } from "react";

import Link from "next/link";

import { KeyRound, LogOut, ShieldCheck } from "lucide-react";

import { Button } from "@/components/ui/button";
import { SidebarMenu, SidebarMenuItem } from "@/components/ui/sidebar";
import { useAdminSessionStore } from "@/stores/admin-session-store";

/**
 * Replaces the template's demo `<NavUser>` + `<SupportCard>` (a fake
 * multi-account switcher with non-functional "Account/Billing/
 * Notifications/Log out" menu items, plus a "have something in mind?
 * reach out on X" upsell card pointed at the template author's own
 * socials) -- neither applies to SentinelGate, which has no user-account
 * concept at all. The one real, cross-cutting credential this app actually
 * has is the Config section's admin bearer token
 * (dashboard/auth.py's DASHBOARD_ADMIN_TOKEN) -- this footer surfaces that
 * real state instead of a fake one, with a "Sign out" action that actually
 * clears the real session (src/stores/admin-session-store.ts), not a
 * decorative dead-end button.
 */
export function AdminSessionFooter() {
  const { token, hasHydrated, hydrate, clearToken } = useAdminSessionStore();

  useEffect(() => {
    hydrate();
  }, [hydrate]);

  const signedIn = hasHydrated && token.length > 0;

  return (
    <SidebarMenu>
      <SidebarMenuItem>
        <div className="flex items-center gap-2 px-2 py-1.5 text-sm">
          {signedIn ? (
            <>
              <ShieldCheck className="text-primary size-4 shrink-0" />
              <div className="grid min-w-0 flex-1 leading-tight">
                <span className="truncate font-medium">Admin session active</span>
                <span className="text-muted-foreground truncate text-xs">Config is unlocked</span>
              </div>
              <Button
                variant="ghost"
                size="icon"
                className="size-7"
                aria-label="Sign out of Config"
                onClick={clearToken}
              >
                <LogOut className="size-4" />
              </Button>
            </>
          ) : (
            <>
              <KeyRound className="text-muted-foreground size-4 shrink-0" />
              <div className="grid min-w-0 flex-1 leading-tight">
                <span className="truncate font-medium">Not signed in</span>
                <Link href="/dashboard/config" className="text-muted-foreground truncate text-xs hover:underline">
                  Sign in to Config
                </Link>
              </div>
            </>
          )}
        </div>
      </SidebarMenuItem>
    </SidebarMenu>
  );
}
