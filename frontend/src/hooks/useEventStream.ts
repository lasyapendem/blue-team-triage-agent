import { useEffect, useRef, useState } from "react";

export type StreamStatus = "connected" | "connecting" | "offline";

export interface SseEventMessage {
  event: string;
  timestamp?: string;
  data: Record<string, unknown>;
}

interface UseEventStreamOptions {
  token: string | null;
  enabled: boolean;
  onEvent: (msg: SseEventMessage) => void;
}

/**
 * Authenticated Server-Sent Events (SSE) subscriber using fetch + ReadableStream
 * so Bearer JWTs remain cleanly inside the Authorization header (never in URLs).
 */
export function useEventStream({ token, enabled, onEvent }: UseEventStreamOptions): StreamStatus {
  const [status, setStatus] = useState<StreamStatus>("offline");
  const onEventRef = useRef(onEvent);
  onEventRef.current = onEvent;

  useEffect(() => {
    if (!enabled || !token) {
      setStatus("offline");
      return;
    }

    let cancelled = false;
    let activeController: AbortController | null = null;
    let retryTimer: number | null = null;
    let retryDelayMs = 2000;

    const connect = async () => {
      if (cancelled) return;
      setStatus("connecting");
      activeController = new AbortController();

      try {
        const resp = await fetch("/api/events/stream", {
          headers: {
            Accept: "text/event-stream",
            Authorization: `Bearer ${token}`,
          },
          signal: activeController.signal,
        });

        if (!resp.ok || !resp.body || typeof resp.body.getReader !== "function") {
          // Gracefully stop when running under simple jsdom mocks or expired auth
          setStatus("offline");
          return;
        }

        setStatus("connected");
        retryDelayMs = 2000;

        const reader = resp.body.getReader();
        const decoder = new TextDecoder();
        let buffer = "";

        while (!cancelled) {
          const { value, done } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });

          const frames = buffer.split("\n\n");
          buffer = frames.pop() ?? "";

          for (const frame of frames) {
            if (!frame.trim() || frame.startsWith(":")) continue;
            let eventName = "message";
            const dataLines: string[] = [];
            for (const line of frame.split("\n")) {
              if (line.startsWith("event:")) {
                eventName = line.slice(6).trim();
              } else if (line.startsWith("data:")) {
                dataLines.push(line.slice(5).trim());
              }
            }
            if (dataLines.length === 0) continue;
            try {
              const parsed = JSON.parse(dataLines.join("\n")) as {
                event?: string;
                timestamp?: string;
                data?: Record<string, unknown>;
              };
              const normalizedEvent = parsed.event ?? eventName;
              if (normalizedEvent !== "connected") {
                onEventRef.current({
                  event: normalizedEvent,
                  timestamp: parsed.timestamp,
                  data: parsed.data ?? parsed,
                });
              }
            } catch {
              // ignore malformed SSE JSON frame
            }
          }
        }
      } catch {
        // AbortError or temporary network disconnect
      }

      if (!cancelled) {
        setStatus("offline");
        retryTimer = window.setTimeout(() => {
          retryDelayMs = Math.min(10000, Math.round(retryDelayMs * 1.5));
          void connect();
        }, retryDelayMs);
      }
    };

    void connect();

    return () => {
      cancelled = true;
      if (retryTimer !== null) window.clearTimeout(retryTimer);
      activeController?.abort();
    };
  }, [token, enabled]);

  return status;
}
