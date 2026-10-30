import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// SentinelGate dashboard frontend. Talks to dashboard/api.py (FastAPI,
// default port 8090 -- see that file's own module docstring for why 8080/
// 8081 are already taken by the orchestrator API and mitmproxy) via plain
// fetch(), using VITE_API_BASE (see .env.example). No dev proxy is
// configured here: dashboard/api.py already sets up CORS
// (DASHBOARD_CORS_ORIGINS, defaulting to this dev server's own default
// origin, http://localhost:5173) so a proxy isn't required, but one could
// be added here instead if preferred.
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
  },
});
