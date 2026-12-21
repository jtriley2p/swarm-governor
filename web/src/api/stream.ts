import { adminKey, invalidations, refreshKeys, type Resource } from "./queries";
import { ALL_EVENT_KINDS } from "./types";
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
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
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
    const modeValid = obj.mode === "active" || obj.mode === "paused";
    const optionalString = (v: unknown) => v === undefined || typeof v === "string";
    switch (obj.type) {
      case "sync":
        if (
          !modeValid ||
          !isFiniteNumber(obj.last_checkpoint_id) ||
          !isFiniteNumber(obj.server_time) ||
          (obj.catchup_pending !== undefined && typeof obj.catchup_pending !== "boolean") ||
          obj.caught_up_from === undefined
        )
          return null;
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
        if (
          typeof obj.reason !== "string" ||
          [obj.skipped, obj.after_seq].some((v) => v !== undefined && !isFiniteNumber(v))
        )
          return null;
        if (!isFiniteNumber(obj.last_seq)) return null;
        return parsed as AdminStreamMessage;
      case "event_committed":
        if (
          !modeValid ||
          !ALL_EVENT_KINDS.some((k) => k === obj.kind) ||
          typeof obj.event_hash_hex !== "string" ||
          !isFiniteNumber(obj.timestamp) ||
          !optionalString(obj.proposal_id)
        )
          return null;
        if (
          !isFiniteNumber(obj.seq) ||
          typeof obj.kind !== "string" ||
          typeof obj.author !== "string"
        ) {
          return null;
        }
        return parsed as AdminStreamMessage;
      case "checkpoint":
        if (typeof obj.state_root_hash_hex !== "string" || !isFiniteNumber(obj.timestamp))
          return null;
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
        if (
          typeof a.message !== "string" ||
          !(a.proposal_id === null || typeof a.proposal_id === "string") ||
          !isFiniteNumber(a.seq) ||
          !isFiniteNumber(a.created_at) ||
          !isFiniteNumber(a.id) ||
          typeof a.code !== "string"
        )
          return null;
        return parsed as AdminStreamMessage;
      }
      case "revocation": {
        const receipt = obj.receipt;
        if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)) return null;
        const r = receipt as Record<string, unknown>;
        if (
          !isFiniteNumber(r.revoked_seq) ||
          !isFiniteNumber(r.timestamp) ||
          [r.pubkey_alg, r.pubkey_hex, r.signature_hex].some((v) => typeof v !== "string") ||
          typeof r.agent_id !== "string"
        )
          return null;
        return parsed as AdminStreamMessage;
      }
      case "effect_status":
        if (
          typeof obj.action_type !== "string" ||
          !isFiniteNumber(obj.resolving_seq) ||
          !isFiniteNumber(obj.timestamp) ||
          !optionalString(obj.detail) ||
          !optionalString(obj.proposal_id)
        )
          return null;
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

export function parseSseChunk(buffer: string, onFrame: (frame: ParsedSseFrame) => void): string {
  // Defer normalizing a single trailing `\r` (not `\r\r`) so a CRLF (`\r\n`) split across
  // stream chunks is never converted to `\n\n` (which would prematurely split a frame or drop `id:`).
  const deferTrailingCr = buffer.endsWith("\r") && !buffer.endsWith("\r\r");
  const head = deferTrailingCr ? buffer.slice(0, -1) : buffer;
  const normalized = head.replace(/\r\n?/g, "\n");
  const blocks = normalized.split("\n\n");
  const remainder = (blocks.pop() ?? "") + (deferTrailingCr ? "\r" : "");

  function checkSize(value: string) {
    if (
      value.length > MAX_SSE_BUFFER_BYTES / 3 &&
      new TextEncoder().encode(value).length > MAX_SSE_BUFFER_BYTES
    )
      throw new Error("SSE frame buffer exceeded 2 MiB limit");
  }
  for (const block of blocks) {
    checkSize(block);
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

  checkSize(remainder);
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
    const pendingKeys = new Set<Resource>();
    let refreshAll = false;
    let flushTimer: ReturnType<typeof setTimeout> | null = null;

    // Analytics aggregates the whole selected window. Batch it separately so
    // bursts of votes don't continually cancel and restart the same report.
    let analyticsTimer: ReturnType<typeof setTimeout> | null = null;
    const scheduleInvalidation = (keys: Resource[]) => {
      if (!keys.length) refreshAll = true;
      for (const k of keys) {
        if (k !== "analytics") {
          pendingKeys.add(k);
        } else if (analyticsTimer === null) {
          analyticsTimer = setTimeout(() => {
            analyticsTimer = null;
            if (!disposed)
              void queryClient.invalidateQueries(
                { queryKey: adminKey("analytics", adminBaseUrl, connectionEpoch) },
                { cancelRefetch: false },
              );
          }, 1000);
        }
      }
      if (!refreshAll && !pendingKeys.size) return;
      if (flushTimer !== null) return;
      flushTimer = setTimeout(() => {
        flushTimer = null;
        if (disposed) return;
        const keysToFlush = Array.from(pendingKeys);
        pendingKeys.clear();
        for (const queryKey of refreshKeys(
          adminBaseUrl,
          connectionEpoch,
          refreshAll ? [] : keysToFlush,
        )) {
          void queryClient.invalidateQueries({ queryKey });
        }
        refreshAll = false;
      }, 25);
    };

    const handleMessage = (msg: AdminStreamMessage) => {
      const store = useGovernorStore.getState();
      store.recordStreamMessage(msg);

      if (msg.type === "sync") store.setStreamState({ status: "live", error: null });
      scheduleInvalidation(invalidations(msg));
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
            error: `Admin bearer token required or invalid (HTTP ${res.status})`,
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
          if (disposed) return;
          if (done) throw new Error("Stream closed");
          buffer += decoder.decode(value, { stream: true });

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
      if (analyticsTimer !== null) clearTimeout(analyticsTimer);
    };
  }, [adminBaseUrl, adminToken, connectionEpoch, reconnectNonce, queryClient]);
}
