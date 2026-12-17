import { useEffect, useRef } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { buildAdminUrl, buildAuthHeaders } from "./client";
import type { AdminStreamMessage } from "./types";
import { useGovernorStore } from "../store/useGovernorStore";

interface ParsedSseFrame {
  id?: string;
  event?: string;
  data: string;
}

export function parseSseChunk(
  buffer: string,
  onFrame: (frame: ParsedSseFrame) => void,
): string {
  const normalized = buffer.replace(/\r\n/g, "\n");
  const blocks = normalized.split("\n\n");
  const remainder = blocks.pop() ?? "";

  for (const block of blocks) {
    if (!block.trim()) continue;
    let id: string | undefined;
    let event: string | undefined;
    const dataLines: string[] = [];

    for (const line of block.split("\n")) {
      if (!line || line.startsWith(":")) continue;
      const sep = line.indexOf(":");
      const field = sep === -1 ? line : line.slice(0, sep);
      const rawVal = sep === -1 ? "" : line.slice(sep + 1);
      const value = rawVal.startsWith(" ") ? rawVal.slice(1) : rawVal;

      if (field === "id") id = value;
      else if (field === "event") event = value;
      else if (field === "data") dataLines.push(value);
    }

    if (dataLines.length > 0) {
      onFrame({ id, event, data: dataLines.join("\n") });
    }
  }

  return remainder;
}

/**
 * Persistent authenticated SSE subscription hook (`GET /admin/stream`).
 *
 * Uses `fetch()` streaming so `Authorization: Bearer <token>` and `Last-Event-ID`
 * stay strictly in HTTP headers (never in URLs), with automatic reconnect + catch-up
 * and micro-batched TanStack Query invalidation for < 100ms live UI updates.
 */
export function useAdminStream() {
  const queryClient = useQueryClient();
  const adminBaseUrl = useGovernorStore((s) => s.adminBaseUrl);
  const adminToken = useGovernorStore((s) => s.adminToken);
  const reconnectNonce = useGovernorStore((s) => s.streamReconnectNonce);

  const lastSeqRef = useRef<number | null>(null);

  useEffect(() => {
    let disposed = false;
    let attempt = 0;
    let abortCtrl: AbortController | null = null;
    let retryTimer: ReturnType<typeof setTimeout> | null = null;

    // Micro-batch query invalidations over 25ms windows so rapid event bursts don't storm REST endpoints.
    const pendingKeys = new Set<string>();
    let flushTimer: ReturnType<typeof setTimeout> | null = null;

    const scheduleInvalidation = (...keys: string[]) => {
      for (const k of keys) pendingKeys.add(k);
      if (flushTimer !== null) return;
      flushTimer = setTimeout(() => {
        flushTimer = null;
        if (disposed) return;
        const keysToFlush = Array.from(pendingKeys);
        pendingKeys.clear();
        if (keysToFlush.includes("*")) {
          void queryClient.invalidateQueries();
          return;
        }
        for (const key of keysToFlush) {
          void queryClient.invalidateQueries({ queryKey: [key] });
        }
      }, 25);
    };

    const handleMessage = (msg: AdminStreamMessage) => {
      const store = useGovernorStore.getState();
      store.recordStreamMessage(msg);

      if ("seq" in msg && typeof msg.seq === "number") {
        lastSeqRef.current =
          lastSeqRef.current === null ? msg.seq : Math.max(lastSeqRef.current, msg.seq);
      } else if ("last_seq" in msg && typeof msg.last_seq === "number") {
        lastSeqRef.current =
          lastSeqRef.current === null ? msg.last_seq : Math.max(lastSeqRef.current, msg.last_seq);
      }

      switch (msg.type) {
        case "sync":
          store.setStreamState({ status: "live", error: null });
          scheduleInvalidation(
            "health",
            "orgSummary",
            "agents",
            "agentDetail",
            "proposals",
            "alerts",
            "effects",
            "revocations",
          );
          break;
        case "resync_required":
          scheduleInvalidation("*");
          break;
        case "event_committed": {
          const toInvalidate = ["health", "events"];
          if (
            msg.kind === "proposal" ||
            msg.kind === "vote" ||
            msg.kind === "proposal_expired" ||
            msg.kind === "juror_replaced" ||
            msg.kind === "emergency_pause" ||
            msg.kind === "emergency_resume"
          ) {
            toInvalidate.push("proposals");
          }
          if (
            msg.kind === "register_agent" ||
            msg.kind === "expel" ||
            msg.kind === "rotate_agent_key" ||
            msg.kind === "lift_sanction" ||
            msg.kind === "reset_strikes" ||
            msg.kind === "human_graph_mutation" ||
            msg.kind === "suspension_lifted" ||
            msg.kind === "vote" ||
            msg.kind === "proposal"
          ) {
            toInvalidate.push("orgSummary", "agents", "agentDetail");
          }
          if (msg.kind === "action_outcome" || msg.kind === "escalate" || msg.kind === "proposal") {
            toInvalidate.push("effects");
          }
          if (msg.kind === "escalate") {
            toInvalidate.push("alerts", "agentDetail");
          }
          scheduleInvalidation(...toInvalidate);
          break;
        }
        case "checkpoint":
          scheduleInvalidation("health", "checkpoints");
          break;
        case "human_alert":
          scheduleInvalidation("alerts", "health");
          break;
        case "revocation":
          scheduleInvalidation("revocations", "orgSummary", "agents", "agentDetail");
          break;
        case "effect_status":
          scheduleInvalidation("effects", "health");
          break;
      }
    };

    const connect = async () => {
      if (disposed) return;
      const store = useGovernorStore.getState();
      store.setStreamState({
        status: attempt === 0 ? "connecting" : "reconnecting",
      });

      abortCtrl = new AbortController();
      const headers: Record<string, string> = {
        Accept: "text/event-stream",
        "Cache-Control": "no-cache",
        ...buildAuthHeaders(adminToken),
      };
      if (lastSeqRef.current !== null) {
        headers["Last-Event-ID"] = String(lastSeqRef.current);
      }

      const url = buildAdminUrl(
        adminBaseUrl,
        "/admin/stream",
        lastSeqRef.current !== null ? { after_seq: lastSeqRef.current } : undefined,
      );

      try {
        const res = await fetch(url, {
          method: "GET",
          headers,
          signal: abortCtrl.signal,
        });

        if (res.status === 401 || res.status === 403) {
          useGovernorStore.getState().setStreamState({
            status: "auth_error",
            error: "Admin bearer token required or invalid (HTTP 401)",
          });
          return;
        }

        if (!res.ok || !res.body) {
          throw new Error(`Stream HTTP ${res.status} ${res.statusText}`);
        }

        attempt = 0;
        useGovernorStore.getState().setStreamState({ status: "live", error: null });

        const reader = res.body.getReader();
        const decoder = new TextDecoder();
        let buffer = "";

        while (!disposed) {
          const { done, value } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          buffer = parseSseChunk(buffer, (frame) => {
            if (frame.id) {
              const parsedId = Number.parseInt(frame.id, 10);
              if (!Number.isNaN(parsedId)) {
                lastSeqRef.current =
                  lastSeqRef.current === null
                    ? parsedId
                    : Math.max(lastSeqRef.current, parsedId);
              }
            }
            try {
              const parsed = JSON.parse(frame.data) as AdminStreamMessage;
              handleMessage(parsed);
            } catch {
              // ignore malformed SSE data frame
            }
          });
        }
      } catch (err) {
        if (disposed || (err instanceof DOMException && err.name === "AbortError")) {
          return;
        }
        const message = err instanceof Error ? err.message : String(err);
        useGovernorStore.getState().setStreamState({
          status: "reconnecting",
          error: message,
        });
      }

      if (!disposed) {
        attempt += 1;
        const delayMs = Math.min(8000, 500 * Math.pow(2, Math.min(attempt - 1, 4)));
        retryTimer = setTimeout(() => {
          void connect();
        }, delayMs);
      }
    };

    lastSeqRef.current = null;
    void connect();

    return () => {
      disposed = true;
      abortCtrl?.abort();
      if (retryTimer !== null) clearTimeout(retryTimer);
      if (flushTimer !== null) clearTimeout(flushTimer);
    };
  }, [adminBaseUrl, adminToken, reconnectNonce, queryClient]);
}
