import { useEffect, useRef } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { ApiError, buildAdminUrl, buildAuthHeaders } from "./client";
import type { AdminStreamMessage } from "./types";
import { useGovernorStore } from "../store/useGovernorStore";

export const MAX_SSE_BUFFER_BYTES = 2 * 1024 * 1024;
export const MAX_SSE_EVENT_ID_LEN = 128;

export function isEventStreamContentType(contentType: string | null | undefined): boolean {
  return (contentType ?? "").toLowerCase().includes("text/event-stream");
}

/**
 * Strictly validate SSE `id:` cursor values (`seq` or composite `seq:alert_id:rev_seq`)
 * before echoing them back in the `Last-Event-ID` HTTP header.
 */
export function isValidSseEventId(id: string | null | undefined): id is string {
  if (typeof id !== "string" || id.length === 0 || id.length > MAX_SSE_EVENT_ID_LEN) {
    return false;
  }
  return /^[0-9]+(?::[0-9]+:[0-9]+)?$/.test(id);
}

function isFiniteNumber(v: unknown): v is number {
  return typeof v === "number" && Number.isFinite(v);
}

export function parseAdminStreamFrame(rawData: string): AdminStreamMessage | null {
  try {
    const parsed: unknown = JSON.parse(rawData);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return null;
    }
    const obj = parsed as Record<string, unknown>;
    if (typeof obj.type !== "string") {
      return null;
    }
    switch (obj.type) {
      case "sync":
        if (!isFiniteNumber(obj.last_seq)) return null;
        if (
          obj.caught_up_from !== undefined &&
          obj.caught_up_from !== null &&
          !isFiniteNumber(obj.caught_up_from)
        ) {
          return null;
        }
        return parsed as AdminStreamMessage;
      case "resync_required":
        if (!isFiniteNumber(obj.last_seq)) return null;
        return parsed as AdminStreamMessage;
      case "event_committed":
        if (
          !isFiniteNumber(obj.seq) ||
          typeof obj.kind !== "string" ||
          typeof obj.author !== "string"
        ) {
          return null;
        }
        return parsed as AdminStreamMessage;
      case "checkpoint":
        if (
          !isFiniteNumber(obj.seq) ||
          !isFiniteNumber(obj.checkpoint_id) ||
          !isFiniteNumber(obj.covers_seq)
        ) {
          return null;
        }
        return parsed as AdminStreamMessage;
      case "human_alert": {
        const alert = obj.alert;
        if (!alert || typeof alert !== "object" || Array.isArray(alert)) return null;
        const a = alert as Record<string, unknown>;
        if (!isFiniteNumber(a.id) || typeof a.code !== "string") return null;
        return parsed as AdminStreamMessage;
      }
      case "revocation": {
        const receipt = obj.receipt;
        if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)) return null;
        const r = receipt as Record<string, unknown>;
        if (typeof r.agent_id !== "string") return null;
        return parsed as AdminStreamMessage;
      }
      case "effect_status":
        if (
          typeof obj.command_id !== "string" ||
          typeof obj.handler_id !== "string" ||
          typeof obj.status !== "string"
        ) {
          return null;
        }
        return parsed as AdminStreamMessage;
      default:
        return null;
    }
  } catch {
    return null;
  }
}

interface ParsedSseFrame {
  id?: string;
  event?: string;
  data: string;
}

export function parseSseChunk(
  buffer: string,
  onFrame: (frame: ParsedSseFrame) => void,
): string {
  // Defer normalizing a single trailing `\r` (not `\r\r`) so a CRLF (`\r\n`) split across
  // stream chunks is never converted to `\n\n` (which would prematurely split a frame or drop `id:`).
  const deferTrailingCr = buffer.endsWith("\r") && !buffer.endsWith("\r\r");
  const head = deferTrailingCr ? buffer.slice(0, -1) : buffer;
  const normalized = head.replace(/\r\n?/g, "\n");
  const blocks = normalized.split("\n\n");
  const remainder = (blocks.pop() ?? "") + (deferTrailingCr ? "\r" : "");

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

      if (field === "id") {
        // Per WHATWG SSE spec, ignore `id:` fields containing NUL.
        if (!value.includes("\0")) {
          id = value;
        }
      } else if (field === "event") {
        event = value;
      } else if (field === "data") {
        dataLines.push(value);
      }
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
  const connectionEpoch = useGovernorStore((s) => s.connectionEpoch);
  const reconnectNonce = useGovernorStore((s) => s.streamReconnectNonce);

  const lastEventIdRef = useRef<string | null>(null);
  const prevEpochRef = useRef<number>(connectionEpoch);
  const prevBaseUrlRef = useRef<string>(adminBaseUrl);

  useEffect(() => {
    // Reset stream cursor only when switching servers/credentials (`connectionEpoch` or
    // `adminBaseUrl` changes), preserving the cursor across manual reconnects to the same server.
    if (prevEpochRef.current !== connectionEpoch || prevBaseUrlRef.current !== adminBaseUrl) {
      lastEventIdRef.current = null;
      prevEpochRef.current = connectionEpoch;
      prevBaseUrlRef.current = adminBaseUrl;
    }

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
            "events",
            "checkpoints",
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
      let reader: ReadableStreamDefaultReader<Uint8Array> | null = null;

      try {
        // Do NOT send `Cache-Control` as a request header (it triggers CORS preflight failures);
        // use fetch's `cache: "no-store"` option instead.
        const headers: Record<string, string> = {
          Accept: "text/event-stream",
          ...buildAuthHeaders(adminToken),
        };
        if (lastEventIdRef.current !== null && isValidSseEventId(lastEventIdRef.current)) {
          headers["Last-Event-ID"] = lastEventIdRef.current;
        }

        const url = buildAdminUrl(adminBaseUrl, "/admin/stream");

        const res = await fetch(url, {
          method: "GET",
          cache: "no-store",
          redirect: "error",
          referrerPolicy: "no-referrer",
          credentials: "omit",
          headers,
          signal: abortCtrl.signal,
        });
        if (disposed) {
          void res.body?.cancel().catch(() => {});
          return;
        }

        if (res.status === 401 || res.status === 403) {
          void res.body?.cancel().catch(() => {});
          useGovernorStore.getState().setStreamState({
            status: "auth_error",
            error: "Admin bearer token required or invalid (HTTP 401)",
          });
          return;
        }

        if (!res.ok || !res.body) {
          void res.body?.cancel().catch(() => {});
          throw new Error(`Stream HTTP ${res.status} ${res.statusText}`);
        }

        const contentType = res.headers.get("content-type") ?? "";
        if (!isEventStreamContentType(contentType)) {
          void res.body.cancel().catch(() => {});
          throw new Error(`Unexpected SSE content-type: ${contentType || "missing"}`);
        }

        reader = res.body.getReader();
        const decoder = new TextDecoder();
        let buffer = "";
        let receivedValidFrame = false;

        while (!disposed) {
          const { done, value } = await reader.read();
          if (disposed || done) break;
          buffer += decoder.decode(value, { stream: true });
          if (buffer.length > MAX_SSE_BUFFER_BYTES) {
            abortCtrl.abort();
            throw new Error("SSE frame buffer exceeded 2 MiB limit");
          }
          buffer = parseSseChunk(buffer, (frame) => {
            if (disposed) return;
            const parsed = parseAdminStreamFrame(frame.data);
            if (!parsed) return;
            if (isValidSseEventId(frame.id)) {
              lastEventIdRef.current = frame.id;
            }
            handleMessage(parsed);
            if (!receivedValidFrame) {
              receivedValidFrame = true;
              attempt = 0;
            }
          });
        }
      } catch (err) {
        if (disposed || (err instanceof DOMException && err.name === "AbortError")) {
          return;
        }
        if (err instanceof ApiError && err.code === "invalid_token") {
          useGovernorStore.getState().setStreamState({
            status: "auth_error",
            error: err.message,
          });
          return;
        }
        if (err instanceof ApiError && err.code === "invalid_base_url") {
          useGovernorStore.getState().setStreamState({
            status: "error",
            error: err.message,
          });
          return;
        }
        const message = err instanceof Error ? err.message : String(err);
        useGovernorStore.getState().setStreamState({
          status: "reconnecting",
          error: message,
        });
      } finally {
        if (reader) {
          void reader.cancel().catch(() => {});
        }
      }

      if (!disposed) {
        attempt += 1;
        const delayMs = Math.min(8000, 500 * Math.pow(2, Math.min(attempt - 1, 4)));
        retryTimer = setTimeout(() => {
          void connect();
        }, delayMs);
      }
    };

    void connect();

    return () => {
      disposed = true;
      abortCtrl?.abort();
      if (retryTimer !== null) clearTimeout(retryTimer);
      if (flushTimer !== null) clearTimeout(flushTimer);
    };
  }, [adminBaseUrl, adminToken, connectionEpoch, reconnectNonce, queryClient]);
}
