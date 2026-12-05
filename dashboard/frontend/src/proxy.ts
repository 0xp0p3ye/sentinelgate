import { NextResponse } from "next/server";
import type { NextRequest } from "next/server";

// Optional single-password gate for the whole dashboard (Next 16 "proxy", the
// renamed middleware). It is enabled only when DASHBOARD_PASSWORD is set in the
// server environment -- turn it on before exposing the dashboard on a public
// URL (for example an ngrok tunnel). When the variable is unset the dashboard
// is open, which keeps local development friction-free. The password is checked
// here, server-side, and is never sent to the browser.
//
// /api/* is intentionally gated too: it is the same-origin path next.config.mjs
// rewrites to the FastAPI backend, so gating it here protects the backend behind
// the same single public URL. A browser that has authenticated once sends the
// Basic credentials automatically on every same-origin request, including the
// dashboard's own fetch() calls.
export function proxy(request: NextRequest) {
  const password = process.env.DASHBOARD_PASSWORD;
  if (!password) {
    return NextResponse.next();
  }

  // The ingest write endpoints are called by CI (GitHub Actions) over the public
  // URL, which cannot send the interactive Basic password. They are exempt from
  // this gate and protected instead by the X-SentinelGate-Key header the backend
  // checks (SENTINELGATE_API_KEY). The browser UI never calls these paths.
  if (request.nextUrl.pathname.startsWith("/api/ingest")) {
    return NextResponse.next();
  }

  const header = request.headers.get("authorization") || "";
  const [scheme, encoded] = header.split(" ");
  if (scheme === "Basic" && encoded) {
    let decoded = "";
    try {
      decoded = atob(encoded);
    } catch {
      decoded = "";
    }
    const supplied = decoded.slice(decoded.indexOf(":") + 1);
    if (supplied && constantTimeEqual(supplied, password)) {
      return NextResponse.next();
    }
  }

  return new NextResponse("SentinelGate dashboard: authentication required.", {
    status: 401,
    headers: { "WWW-Authenticate": 'Basic realm="SentinelGate"' },
  });
}

function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) {
    return false;
  }
  let mismatch = 0;
  for (let i = 0; i < a.length; i++) {
    mismatch |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return mismatch === 0;
}

export const config = {
  // Run on every request except Next's own static assets / image optimizer, so
  // the auth prompt never blocks CSS, JS or images.
  matcher: ["/((?!_next/static|_next/image|favicon.ico).*)"],
};
