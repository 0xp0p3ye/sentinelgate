"use client";

import { create } from "zustand";

import { clearAdminToken, getAdminToken, setAdminToken } from "@/lib/api";

/**
 * Reactive wrapper around src/lib/api.ts's raw sessionStorage-backed admin
 * token helpers (ported from the existing dashboard/frontend/src/api.js).
 *
 * Deliberately NOT using zustand's `persist` middleware: persist's default
 * behavior reads its storage synchronously at store-creation time, and this
 * module is evaluated once on the SERVER during Next.js's initial render of
 * any Client Component that imports it (`sessionStorage` does not exist in
 * Node and would throw). Instead, the store starts in a known, SSR-safe
 * "not hydrated yet" state; `hydrate()` is called exactly once, from a
 * `useEffect` (client-only, post-mount) in the components that need this
 * session, and only THEN does this touch `sessionStorage` -- see
 * getAdminToken's own `typeof window === "undefined"` guard for the second,
 * belt-and-suspenders layer of that same protection.
 *
 * `hasHydrated` lets a consumer (TokenGate, the sidebar's admin-session
 * footer) render a neutral placeholder on the very first client render
 * instead of flashing "not signed in" and then immediately flipping to
 * "signed in" a moment later once sessionStorage is actually read -- and,
 * more importantly, avoids a hydration mismatch: the server always renders
 * the token-less default, so the first client render must match it exactly
 * before this effect is allowed to run.
 */
interface AdminSessionState {
  token: string;
  hasHydrated: boolean;
  hydrate: () => void;
  setToken: (token: string) => void;
  clearToken: () => void;
}

export const useAdminSessionStore = create<AdminSessionState>((set) => ({
  token: "",
  hasHydrated: false,
  hydrate: () => set({ token: getAdminToken(), hasHydrated: true }),
  setToken: (token: string) => {
    setAdminToken(token);
    set({ token });
  },
  clearToken: () => {
    clearAdminToken();
    set({ token: "" });
  },
}));
