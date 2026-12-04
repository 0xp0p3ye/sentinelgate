/** @type {import('next').NextConfig} */
const nextConfig = {
  reactCompiler: true,
  // `next dev` blocks cross-origin requests to dev-only assets by default, which
  // would stop the dashboard from hydrating when opened through a public tunnel.
  // ngrok issues a random hostname per session on the free plan, so allow its
  // tunnel domains by wildcard (only the Origin/Referer hostname is matched).
  allowedDevOrigins: [
    "**.ngrok-free.dev",
    "**.ngrok-free.app",
    "**.ngrok.io",
    "**.ngrok.app",
  ],
  compiler: {
    removeConsole: process.env.NODE_ENV === "production",
  },
  // Next's own dev-only build-activity indicator defaults to
  // position: "bottom-left" (confirmed in node_modules/next/dist/server/
  // config-shared.js), which visually collides with this app's own
  // sidebar footer (also bottom-left) in dev-mode screenshots. Moved, not
  // disabled -- it's a genuinely useful dev tool otherwise, and this never
  // appears in a production build either way.
  devIndicators: {
    position: "bottom-right",
  },
  async redirects() {
    return [
      {
        source: "/dashboard",
        destination: "/dashboard/scans",
        permanent: false,
      },
      {
        source: "/",
        destination: "/dashboard/scans",
        permanent: false,
      },
    ];
  },
  // Single-origin proxy: the browser calls the dashboard API at the SAME origin
  // under /api/* (src/lib/api.ts), and Next forwards those to the FastAPI
  // backend. This is what lets one public URL (e.g. an ngrok tunnel to this
  // dev server) serve both the UI and its API -- the browser never needs to
  // reach http://localhost:8090 itself. DASHBOARD_API_PROXY_TARGET overrides
  // the backend origin (default http://localhost:8090).
  async rewrites() {
    const backend = process.env.DASHBOARD_API_PROXY_TARGET || "http://localhost:8090";
    return [
      {
        source: "/api/:path*",
        destination: `${backend}/:path*`,
      },
    ];
  },
};

export default nextConfig;
