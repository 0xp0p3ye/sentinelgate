"use client";

import { useEffect, useRef, useState } from "react";

import { analyticsStreamUrl } from "@/lib/api";

/**
 * Opens one EventSource against GET /analytics/stream and keeps a deduped,
 * capped feed of events. Ported close to line-for-line from the existing
 * dashboard/frontend/src/components/AnalyticsPage.jsx's
 * `useLiveAnalyticsStream` hook (the proven, already-working implementation)
 * -- same event names, same dedup key, same reconnect semantics.
 *
 * Does NOT close() on an "error" event: the server intentionally ends the
 * stream after DASHBOARD_SSE_MAX_STREAM_SECONDS (default 600s,
 * dashboard/api.py) and on any transient network blip, and the browser's
 * own EventSource reconnects automatically in both cases (it only stops
 * retrying once readyState is CLOSED, which this hook never forces) --
 * calling close() here would turn a normal, expected reconnect into a
 * permanently dead feed. Cleanup DOES close() on unmount, which matters
 * under React's dev-only StrictMode double-mount (the first effect
 * instance's cleanup must actually release its EventSource, or two live
 * connections would stack up silently).
 */

export type LiveStreamStatus = "connecting" | "open" | "reconnecting" | "closed";

export interface LiveStreamEvent {
  type: string;
  _key: string;
  [key: string]: unknown;
}

const EVENT_TYPES = ["scan_queued", "report_updated", "review_recorded"] as const;

export function useAnalyticsStream(onEvent?: (type: string, data: Record<string, unknown>) => void) {
  const [status, setStatus] = useState<LiveStreamStatus>("connecting");
  const [events, setEvents] = useState<LiveStreamEvent[]>([]);
  const seenRef = useRef<Set<string>>(new Set());
  const onEventRef = useRef(onEvent);
  onEventRef.current = onEvent;

  useEffect(() => {
    const source = new EventSource(analyticsStreamUrl());
    let openedOnce = false;

    function acceptEvent(type: string, data: Record<string, unknown>) {
      // dashboard/api.py's own dedup key shape, reused here: every
      // reconnect re-sends a fresh `snapshot` and the server's trailing
      // re-scan window can repeat an event already seen -- this key is what
      // keeps the rendered feed from growing duplicates forever.
      const key = `${type}:${(data.scan_id as string) || (data.finding_id as string) || ""}:${
        (data.at as string) || (data.connected_at as string) || ""
      }`;
      if (seenRef.current.has(key)) return;
      seenRef.current.add(key);
      if (seenRef.current.size > 500) seenRef.current.clear();
      setEvents((prev) => [{ ...data, type, _key: key }, ...prev].slice(0, 50));
      if (type !== "snapshot") onEventRef.current?.(type, data);
    }

    source.addEventListener("open", () => {
      openedOnce = true;
      setStatus("open");
    });
    source.addEventListener("error", () => {
      // EventSource.readyState distinguishes a normal, automatic
      // reconnect-in-progress (CONNECTING, readyState 0) from a
      // PERMANENTLY closed connection (CLOSED, readyState 2 -- the browser
      // gives up retrying on its own, e.g. a CORS origin mismatch or a
      // non-2xx/non-event-stream response on a reconnect attempt) --
      // without this check, a permanently dead feed would sit at
      // "Reconnecting..." forever instead of ever telling the viewer it
      // actually stopped.
      if (source.readyState === EventSource.CLOSED) {
        setStatus("closed");
        return;
      }
      setStatus(openedOnce ? "reconnecting" : "connecting");
    });
    // Every event dashboard/api.py's `_sse_format` sends is NAMED
    // (`event: snapshot`, `event: scan_queued`, ...) -- a plain
    // `onmessage`/`addEventListener("message", ...)` only ever fires for
    // UNNAMED `message` events and would silently never fire at all here.
    source.addEventListener("snapshot", (e) => acceptEvent("snapshot", JSON.parse((e as MessageEvent).data)));
    for (const type of EVENT_TYPES) {
      source.addEventListener(type, (e) => acceptEvent(type, JSON.parse((e as MessageEvent).data)));
    }

    return () => {
      source.close();
    };
    // Intentionally one connection per mount; onEvent is read through
    // onEventRef so it can change across renders without tearing down the
    // EventSource.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return { status, events };
}
