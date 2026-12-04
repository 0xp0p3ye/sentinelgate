/** @type {import('next').NextConfig} */
const nextConfig = {
  reactCompiler: true,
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
};

export default nextConfig;
