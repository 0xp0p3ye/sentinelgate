"use client";

import { useParams } from "next/navigation";

import { ScanDetailView } from "./_components/scan-detail-view";

/**
 * Client Component page (not the usual Server Component default): reads
 * the dynamic `scanId` segment via `useParams()` rather than an async
 * `params` prop, and fetches GET /scans/{scan_id} client-side -- see
 * src/lib/api.ts's own header comment for why every data-fetching page in
 * this app is a Client Component.
 */
export default function Page() {
  const params = useParams<{ scanId: string }>();
  return <ScanDetailView scanId={params.scanId} />;
}
