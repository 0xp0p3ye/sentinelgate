import type { MetadataRoute } from "next";

import { APP_CONFIG } from "@/config/app-config";

// Internal tool, not meant for public search indexing (see root
// layout.tsx's `robots: { index: false, follow: false }`) -- kept accurate
// anyway rather than left pointing at deleted demo routes.
const PUBLIC_ROUTES = ["/dashboard/scans", "/dashboard/reviews", "/dashboard/analytics", "/dashboard/config"] as const;

export default function sitemap(): MetadataRoute.Sitemap {
  return PUBLIC_ROUTES.map((route) => ({
    url: `${APP_CONFIG.url}${route}`,
  }));
}
